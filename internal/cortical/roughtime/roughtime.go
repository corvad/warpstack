package roughtime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corvad/warpstack/internal/cortical/ledger"
	"github.com/corvad/warpstack/internal/cortical/listen"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/ratelimit"
)

const (
	DefaultPort  = 2002
	RFCPort      = 5319
	SecretName   = "roughtime_root_key"
	certLifetime = 48 * time.Hour
	certRenew    = 12 * time.Hour
	certBackdate = time.Hour
	minRadius    = time.Second
	readBuffer   = 4 << 20
)

type Clock func(time.Time) (synced bool, radius time.Duration)

type Config struct {
	Addrs    []netip.Addr
	Ports    []uint16
	StateDir string
	RootKey  ed25519.PrivateKey
	Clock    Clock
}

func ParseKey(secret string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(secret))
	if err != nil {
		return nil, fmt.Errorf("roughtime root key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("roughtime root key: %d bytes, want a %d byte seed", len(seed), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func NewKey() (secret, public string, err error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return "", "", err
	}
	key := ed25519.NewKeyFromSeed(seed)
	return base64.StdEncoding.EncodeToString(seed), PublicKey(key), nil
}

func PublicKey(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

type Server struct {
	logger  *slog.Logger
	root    ed25519.PrivateKey
	clock   Clock
	now     func() time.Time
	limiter *ratelimit.Limiter
	srv     []byte
	local   map[netip.Addr]bool
	online  atomic.Pointer[delegation]
	expires atomic.Int64

	requests  atomic.Uint64
	replies   atomic.Uint64
	limited   atomic.Uint64
	invalid   atomic.Uint64
	unsynced  atomic.Uint64
	tooLarge  atomic.Uint64
	greased   atomic.Uint64
	batches   atomic.Uint64
	dropped   atomic.Uint64
	tcpConns  atomic.Int64
	greaseOne int
	self      atomic.Uint64
	served    atomic.Uint64
	versions  versionCounts
}

func NewServer(logger *slog.Logger, root ed25519.PrivateKey, clock Clock) (*Server, error) {
	s := &Server{logger: logger, root: root, clock: clock, now: time.Now, limiter: ratelimit.Default()}
	s.versions = newVersionCounts()
	s.greaseOne = greaseOneIn
	s.srv = srvValue(root.Public().(ed25519.PublicKey))
	if err := s.renew(); err != nil {
		return nil, err
	}
	return s, nil
}

type certKey struct {
	context string
	time    timeKind
}

type delegation struct {
	key   ed25519.PrivateKey
	certs map[certKey][]byte
}

func (d *delegation) cert(p profile) []byte {
	return d.certs[certKey{p.delegation, p.time}]
}

func (s *Server) renew() error {
	_, online, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := s.now()
	mint, maxt := now.Add(-certBackdate), now.Add(certLifetime)
	d := &delegation{key: online, certs: map[certKey][]byte{}}
	profiles := []profile{google}
	for _, v := range supported {
		p, _ := profileFor(v)
		profiles = append(profiles, p)
	}
	for _, p := range profiles {
		k := certKey{p.delegation, p.time}
		if d.certs[k] != nil {
			continue
		}
		dele := message{
			tagPUBK: online.Public().(ed25519.PublicKey),
			tagMINT: u64(p.stamp(mint)),
			tagMAXT: u64(p.stamp(maxt)),
		}.encode()
		sig := ed25519.Sign(s.root, append([]byte(p.delegation), dele...))
		d.certs[k] = message{tagSIG: sig, tagDELE: dele}.encode()
	}
	s.online.Store(d)
	s.expires.Store(maxt.Unix())
	return nil
}

func (s *Server) renewLoop(ctx context.Context) {
	ticker := time.NewTicker(certRenew)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.renew(); err != nil {
				s.logger.Error("cannot renew the roughtime delegation", "error", err)
			}
		}
	}
}

func (s *Server) Export(reg *metrics.Registry) {
	counter := func(name, help string, v *atomic.Uint64) {
		reg.Collect(metrics.KindCounter, name, help, nil, func() []metrics.Sample {
			return []metrics.Sample{{Value: float64(v.Load())}}
		})
	}
	counter("warpstack_roughtime_requests_total", "Roughtime packets received.", &s.requests)
	counter("warpstack_roughtime_replies_total", "Signed Roughtime replies sent.", &s.replies)
	reg.Collect(metrics.KindCounter, "warpstack_roughtime_served_total", "Roughtime replies sent by this node since it first served, kept across restarts.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.Served())}}
	})
	counter("warpstack_roughtime_rate_limited_total", "Roughtime requests dropped by the per-client rate limit.", &s.limited)
	counter("warpstack_roughtime_invalid_total", "Roughtime packets dropped as malformed, too small or for an unsupported version.", &s.invalid)
	counter("warpstack_roughtime_unsynced_total", "Roughtime requests left unanswered because the clock was not synchronised.", &s.unsynced)
	counter("warpstack_roughtime_self_replies_total", "Roughtime replies to this node's own health checks, not counted as requests.", &s.self)
	counter("warpstack_roughtime_greased_total", "Roughtime replies deliberately greased per RFC 10049 section 7.", &s.greased)
	counter("warpstack_roughtime_signatures_total", "Online-key signatures made; each covers one batch of replies.", &s.batches)
	counter("warpstack_roughtime_queue_dropped_total", "Roughtime requests dropped because the signing queue was full.", &s.dropped)
	reg.Collect(metrics.KindGauge, "warpstack_roughtime_tcp_connections", "Open Roughtime TCP connections.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.tcpConns.Load())}}
	})
	counter("warpstack_roughtime_oversized_total", "Roughtime replies withheld because they were larger than the request.", &s.tooLarge)
	reg.Collect(metrics.KindCounter, "warpstack_roughtime_replies_by_version_total", "Signed Roughtime replies by protocol version.", []string{"version"}, func() []metrics.Sample {
		out := make([]metrics.Sample, 0, len(s.versions.names))
		for _, n := range s.versions.names {
			out = append(out, metrics.Sample{Labels: []string{n}, Value: float64(s.versions.counts[n].Load())})
		}
		return out
	})
	reg.Collect(metrics.KindGauge, "warpstack_roughtime_delegation_expiry_timestamp_seconds", "When the current online key delegation expires.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.expires.Load())}}
	})
}

type versionCounts struct {
	names  []string
	counts map[string]*atomic.Uint64
}

func newVersionCounts() versionCounts {
	vc := versionCounts{counts: map[string]*atomic.Uint64{}}
	add := func(name string) {
		if vc.counts[name] == nil {
			vc.names = append(vc.names, name)
			vc.counts[name] = new(atomic.Uint64)
		}
	}
	add(google.name)
	for _, v := range supported {
		p, _ := profileFor(v)
		add(p.name)
	}
	return vc
}

func (vc versionCounts) add(name string) {
	if c := vc.counts[name]; c != nil {
		c.Add(1)
	}
}

func (s *Server) Served() uint64 {
	return s.served.Load() + s.replies.Load()
}

func Run(ctx context.Context, logger *slog.Logger, cfg Config) error {
	if len(cfg.Addrs) == 0 || len(cfg.Ports) == 0 {
		return errors.New("roughtime: no addresses to serve on")
	}
	srv, err := NewServer(logger, cfg.RootKey, cfg.Clock)
	if err != nil {
		return err
	}
	srv.local = map[netip.Addr]bool{}
	for _, a := range cfg.Addrs {
		srv.local[a.Unmap()] = true
	}
	var wg sync.WaitGroup
	if cfg.StateDir != "" {
		book := ledger.Ledger{Path: filepath.Join(cfg.StateDir, "roughtime-served"), Logger: logger}
		srv.served.Store(book.Load())
		wg.Add(1)
		go func() {
			defer wg.Done()
			book.Run(ctx, srv.Served)
		}()
	}
	srv.Export(metrics.Default())
	logger.Info("roughtime serving", "public_key", PublicKey(cfg.RootKey))
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.renewLoop(ctx)
	}()
	seen := map[netip.AddrPort]bool{}
	for _, a := range cfg.Addrs {
		for _, port := range cfg.Ports {
			ap := netip.AddrPortFrom(a, port)
			if seen[ap] {
				continue
			}
			seen[ap] = true
			wg.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				listen.UDP(ctx, srv.logger.With("service", "roughtime"), ap, srv.Serve)
			}()
			go func() {
				defer wg.Done()
				listen.TCP(ctx, srv.logger.With("service", "roughtime"), ap, srv.ServeTCP)
			}()
		}
	}
	wg.Wait()
	return nil
}
