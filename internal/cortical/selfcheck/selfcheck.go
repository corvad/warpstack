package selfcheck

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func dnsQuery(id uint16, zone string) ([]byte, error) {
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q, id)
	binary.BigEndian.PutUint16(q[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(zone, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("zone name %q cannot be queried", zone)
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 6, 0, 1), nil
}

func DNS(ctx context.Context, server, zone string) error {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	query, err := dnsQuery(id, zone)
	if err != nil {
		return err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := conn.Write(query); err != nil {
		return err
	}
	reply := make([]byte, 1500)
	n, err := conn.Read(reply)
	if err != nil {
		return fmt.Errorf("no DNS answer for %s from %s: %w", zone, server, err)
	}
	if n < 12 || binary.BigEndian.Uint16(reply) != id || reply[2]&0x80 == 0 {
		return fmt.Errorf("malformed DNS answer for %s from %s", zone, server)
	}
	if rcode := reply[3] & 0x0f; rcode != 0 {
		return fmt.Errorf("DNS answer for %s from %s has rcode %d", zone, server, rcode)
	}
	if binary.BigEndian.Uint16(reply[6:]) == 0 {
		return fmt.Errorf("DNS answer for %s from %s has no SOA record", zone, server)
	}
	return nil
}

func Zones(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.zone"))
	if err != nil {
		return nil, err
	}
	zones := make([]string, 0, len(files))
	for _, f := range files {
		zones = append(zones, strings.TrimSuffix(filepath.Base(f), ".zone"))
	}
	return zones, nil
}

type Site struct {
	Host string
	TLS  bool
}

func Sites(webDir, tlsDir string) ([]Site, error) {
	entries, err := os.ReadDir(webDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sites []Site
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if _, err := os.Stat(filepath.Join(webDir, e.Name(), "index.html")); err != nil {
			continue
		}
		_, certErr := os.Stat(filepath.Join(tlsDir, e.Name(), "fullchain.pem"))
		sites = append(sites, Site{Host: e.Name(), TLS: certErr == nil})
	}
	return sites, nil
}

func HTTP(ctx context.Context, site Site, httpAddr, httpsAddr string, roots *tls.Config) error {
	if site.TLS {
		return get(ctx, "https", site.Host, httpsAddr, roots)
	}
	err := get(ctx, "http", site.Host, httpAddr, roots)
	var moved *movedToHTTPS
	if errors.As(err, &moved) {
		return get(ctx, "https", site.Host, httpsAddr, roots)
	}
	return err
}

type movedToHTTPS struct {
	host string
}

func (m *movedToHTTPS) Error() string {
	return "http://" + m.host + "/ redirects to HTTPS"
}

func get(ctx context.Context, scheme, host, addr string, roots *tls.Config) error {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   roots,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s://%s/: %w", scheme, host, err)
	}
	resp.Body.Close()
	if scheme == "http" && resp.StatusCode == http.StatusPermanentRedirect && resp.Header.Get("Location") == "https://"+host+"/" {
		return &movedToHTTPS{host: host}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s://%s/ answers %d, want 200", scheme, host, resp.StatusCode)
	}
	return nil
}
