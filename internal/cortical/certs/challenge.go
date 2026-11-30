package certs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corvad/warpstack/internal/cortical/release"
)

const (
	challengeLabel  = "_acme-challenge."
	challengeDir    = "challenges"
	challengeMaxAge = time.Hour
	challengeLife   = 45 * time.Minute
	challengeValues = 4
	valueLength     = 43
)

func validValue(v string) bool {
	if len(v) != valueLength {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Store) checkChallenge(c release.Challenge) error {
	if !s.wildcard(c.Domain) {
		return fmt.Errorf("%q is not a wildcard domain of this cluster", c.Domain)
	}
	if len(c.Values) > challengeValues {
		return errors.New("too many challenge values")
	}
	for _, v := range c.Values {
		if !validValue(v) {
			return errors.New("a challenge value is not a base64url SHA-256 digest")
		}
	}
	if len(c.Values) > 0 {
		now := s.Now()
		if expires := time.Unix(c.Expires, 0); !expires.After(now) || expires.After(now.Add(challengeMaxAge)) {
			return errors.New("challenge expiry is in the past or more than an hour away")
		}
	}
	return nil
}

func (s *Store) StageChallenge(c release.Challenge) error {
	if err := s.checkChallenge(c); err != nil {
		return err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.Inbox, challengeDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, c.Domain+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, c.Domain+".json")); err != nil {
		return err
	}
	return os.WriteFile(ReadyPath(s.Inbox), nil, 0o600)
}

func challengeZone(zoneDir, domain string) string {
	return filepath.Join(zoneDir, challengeLabel+domain+".zone")
}

var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.$`)

func parentNS(zoneDir, domain string) ([]string, error) {
	f, err := os.Open(filepath.Join(zoneDir, domain+".zone"))
	if err != nil {
		return nil, fmt.Errorf("a wildcard certificate for %s needs its DNS zone served by this cluster: %w", domain, err)
	}
	defer f.Close()
	var servers []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), ";")
		fields := strings.Fields(strings.ToLower(line))
		if len(fields) < 3 || (fields[0] != "@" && fields[0] != domain+".") {
			continue
		}
		rest := fields[1:]
		if _, err := strconv.Atoi(rest[0]); err == nil {
			rest = rest[1:]
		}
		if len(rest) > 0 && rest[0] == "in" {
			rest = rest[1:]
		}
		if len(rest) != 2 || rest[0] != "ns" {
			continue
		}
		target := rest[1]
		if !strings.HasSuffix(target, ".") {
			target += "." + domain + "."
		}
		if hostnamePattern.MatchString(target) && !slices.Contains(servers, target) {
			servers = append(servers, target)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("found no NS records at the top of the %s zone", domain)
	}
	return servers, nil
}

func zoneText(domain string, c release.Challenge, servers []string, serial int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "; expires %d\n$TTL 30\n", c.Expires)
	fmt.Fprintf(&b, "@ IN SOA %s hostmaster.%s. %d 3600 600 86400 30\n", servers[0], domain, serial)
	for _, ns := range servers {
		fmt.Fprintf(&b, "@ IN NS %s\n", ns)
	}
	for _, v := range c.Values {
		fmt.Fprintf(&b, "@ IN TXT \"%s\"\n", v)
	}
	return b.String()
}

func zoneExpiry(path string) (time.Time, bool) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return time.Time{}, false
	}
	text, ok := strings.CutPrefix(sc.Text(), "; expires ")
	seconds, err := strconv.ParseInt(text, 10, 64)
	if !ok || err != nil {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}

func (s *Store) PublishChallenge(c release.Challenge) (changed bool, err error) {
	if err := s.checkChallenge(c); err != nil {
		return false, err
	}
	path := challengeZone(s.ZoneDir, c.Domain)
	if len(c.Values) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	servers, err := parentNS(s.ZoneDir, c.Domain)
	if err != nil {
		return false, err
	}
	text := zoneText(c.Domain, c, servers, s.Now().Unix())
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

func (s *Store) ApplyChallenges() (changed bool, err error) {
	var failures []error
	dir := filepath.Join(s.Inbox, challengeDir)
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, e := range entries {
		staged := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(staged)
		os.Remove(staged)
		if err != nil || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var c release.Challenge
		if err := json.Unmarshal(data, &c); err != nil {
			failures = append(failures, err)
			continue
		}
		did, err := s.PublishChallenge(c)
		if err != nil {
			failures = append(failures, err)
		}
		changed = changed || did
	}
	zones, err := filepath.Glob(filepath.Join(s.ZoneDir, challengeLabel+"*.zone"))
	if err != nil {
		return changed, errors.Join(append(failures, err)...)
	}
	for _, zone := range zones {
		if expires, ok := zoneExpiry(zone); ok && expires.After(s.Now()) {
			continue
		}
		if err := os.Remove(zone); err != nil {
			failures = append(failures, err)
			continue
		}
		changed = true
	}
	return changed, errors.Join(failures...)
}

type DNSPublisher struct {
	Store   *Store
	Reload  func(ctx context.Context) error
	Client  *http.Client
	Peers   []release.Peer
	Port    uint16
	Servers map[string]string
	Lookup  func(ctx context.Context, server, name string) ([]string, error)
	Wait    time.Duration
	Poll    time.Duration
	Logger  *slog.Logger
}

func LookupTXT(ctx context.Context, server, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
	return resolver.LookupTXT(ctx, name)
}

func (p *DNSPublisher) Publish(ctx context.Context, domain string, values []string) error {
	c := release.Challenge{Domain: domain, Values: values}
	if len(values) > 0 {
		c.Expires = p.Store.Now().Add(challengeLife).Unix()
	}
	changed, err := p.Store.PublishChallenge(c)
	if err != nil {
		return err
	}
	if changed {
		if err := p.Reload(ctx); err != nil {
			return fmt.Errorf("reload the DNS server with the challenge record: %w", err)
		}
	}
	var wg sync.WaitGroup
	for _, peer := range p.Peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			port := peer.Port
			if port == 0 {
				port = p.Port
			}
			if err := release.PostChallenge(ctx, p.Client, peer.Addr, port, c); err != nil {
				p.Logger.Warn("could not hand the DNS challenge to a node", "node", peer.Name, "error", err)
			}
		}()
	}
	wg.Wait()
	if len(values) == 0 {
		return nil
	}
	return p.wait(ctx, domain, values)
}

func (p *DNSPublisher) wait(ctx context.Context, domain string, values []string) error {
	name := challengeLabel + domain + "."
	deadline := p.Store.Now().Add(p.Wait)
	for {
		var missing, silent []string
		for node, server := range p.Servers {
			have, err := p.Lookup(ctx, server, name)
			var dnsErr *net.DNSError
			switch {
			case err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound):
				for _, v := range values {
					if !slices.Contains(have, v) {
						missing = append(missing, node)
						break
					}
				}
			default:
				silent = append(silent, node)
			}
		}
		slices.Sort(missing)
		slices.Sort(silent)
		if len(missing) == 0 && len(silent) == 0 {
			return nil
		}
		if !p.Store.Now().Before(deadline) {
			if len(missing) > 0 {
				return fmt.Errorf("the challenge record for %s is not served by %s", domain, strings.Join(missing, ", "))
			}
			if len(silent) == len(p.Servers) {
				return fmt.Errorf("no node answered DNS for the challenge record of %s", domain)
			}
			p.Logger.Warn("continuing without nodes that do not answer DNS at all", "nodes", strings.Join(silent, ", "))
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}
