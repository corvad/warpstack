package selfcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fakeDNS(t *testing.T, answer func(query []byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, src, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if reply := answer(append([]byte(nil), buf[:n]...)); reply != nil {
				conn.WriteTo(reply, src)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestDNS(t *testing.T) {
	var mu sync.Mutex
	var seen []byte
	reply := func(rcode byte, answers uint16, flipID bool) func([]byte) []byte {
		return func(q []byte) []byte {
			mu.Lock()
			seen = q
			mu.Unlock()
			r := append([]byte(nil), q...)
			r[2] |= 0x80
			r[3] = rcode
			binary.BigEndian.PutUint16(r[6:], answers)
			if flipID {
				r[0] ^= 0xff
			}
			return r
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := DNS(ctx, fakeDNS(t, reply(0, 1, false)), "example.org"); err != nil {
		t.Fatalf("good answer: %v", err)
	}
	want := "\x07example\x03org\x00\x00\x06\x00\x01"
	mu.Lock()
	if !strings.HasSuffix(string(seen), want) || binary.BigEndian.Uint16(seen[4:]) != 1 {
		t.Errorf("query = %q", seen)
	}
	mu.Unlock()
	cases := map[string]string{
		"rcode 3":       fakeDNS(t, reply(3, 0, false)),
		"no SOA record": fakeDNS(t, reply(0, 0, false)),
		"malformed":     fakeDNS(t, reply(0, 1, true)),
	}
	for wantErr, server := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := DNS(ctx, server, "example.org")
		cancel()
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("%s: err = %v", wantErr, err)
		}
	}
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := DNS(ctx, fakeDNS(t, func([]byte) []byte { return nil }), "example.org"); err == nil || !strings.Contains(err.Error(), "no DNS answer") {
		t.Errorf("silent server: err = %v", err)
	}
	if err := DNS(context.Background(), "127.0.0.1:1", "bad..name"); err == nil {
		t.Error("an empty label was accepted")
	}
}

func TestZonesAndSites(t *testing.T) {
	dir := t.TempDir()
	write := func(rel string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("zones/example.org.zone")
	write("zones/2.0.192.in-addr.arpa.zone")
	write("zones/notes.txt")
	write("www/example.org/index.html")
	write("www/plain.example/index.html")
	write("www/redirect.example/_redirect")
	write("www/.hidden/index.html")
	write("tls/example.org/fullchain.pem")
	zones, err := Zones(filepath.Join(dir, "zones"))
	if err != nil || len(zones) != 2 {
		t.Fatalf("zones = %v, %v", zones, err)
	}
	sites, err := Sites(filepath.Join(dir, "www"), filepath.Join(dir, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 2 || sites[0] != (Site{"example.org", true}) || sites[1] != (Site{"plain.example", false}) {
		t.Errorf("sites = %+v", sites)
	}
	if sites, err := Sites(filepath.Join(dir, "missing"), dir); err != nil || sites != nil {
		t.Errorf("missing web dir: %v, %v", sites, err)
	}
}

func TestHTTP(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "example.org", "plain.example":
			w.Write([]byte("ok"))
		case "wild.example":
			if r.TLS == nil {
				http.Redirect(w, r, "https://wild.example/", http.StatusPermanentRedirect)
				return
			}
			w.Write([]byte("ok"))
		case "moved.example":
			http.Redirect(w, r, "https://example.org/", http.StatusPermanentRedirect)
		default:
			http.NotFound(w, r)
		}
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewUnstartedServer(handler)
	secure.StartTLS()
	defer secure.Close()
	pool := x509.NewCertPool()
	pool.AddCert(secure.Certificate())
	roots := &tls.Config{RootCAs: pool, ServerName: "example.com"}
	httpAddr, httpsAddr := plain.Listener.Addr().String(), secure.Listener.Addr().String()
	ctx := context.Background()

	if err := HTTP(ctx, Site{"plain.example", false}, httpAddr, httpsAddr, nil); err != nil {
		t.Errorf("plain site: %v", err)
	}
	if err := HTTP(ctx, Site{"example.org", true}, httpAddr, httpsAddr, roots); err != nil {
		t.Errorf("TLS site: %v", err)
	}
	if err := HTTP(ctx, Site{"gone.example", false}, httpAddr, httpsAddr, nil); err == nil || !strings.Contains(err.Error(), "answers 404") {
		t.Errorf("missing site: err = %v", err)
	}
	if err := HTTP(ctx, Site{"moved.example", false}, httpAddr, httpsAddr, nil); err == nil || !strings.Contains(err.Error(), "answers 308") {
		t.Errorf("redirecting site: err = %v", err)
	}
	if err := HTTP(ctx, Site{"wild.example", false}, httpAddr, httpsAddr, roots); err != nil {
		t.Errorf("a site covered by a wildcard certificate elsewhere: %v", err)
	}
	if err := HTTP(ctx, Site{"example.org", true}, httpAddr, httpsAddr, &tls.Config{}); err == nil {
		t.Error("an untrusted certificate was accepted")
	}
}
