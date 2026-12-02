package nts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corvad/warpstack/internal/cortical/ledger"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	certReload = 10 * time.Minute
	bindRetry  = 2 * time.Second
	maxKEConns = 256
	certFile   = "fullchain.pem"
	keyFile    = "privkey.pem"
	ServedFile = "nts-served"
)

type Config struct {
	Addrs    []netip.Addr
	Port     uint16
	TLSDir   string
	StateDir string
}

type Server struct {
	logger    *slog.Logger
	jar       *cookieJar
	now       func() time.Time
	tlsConfig *tls.Config
	certs     atomic.Pointer[[]*tls.Certificate]
	local     map[netip.Addr]bool
	slots     chan struct{}

	requests atomic.Uint64
	replies  atomic.Uint64
	naks     atomic.Uint64
	invalid  atomic.Uint64
	keDone   atomic.Uint64
	keFailed atomic.Uint64
	self     atomic.Uint64
	served   atomic.Uint64
}

func NewServer(logger *slog.Logger, secret []byte, local []netip.Addr) *Server {
	s := &Server{logger: logger, jar: newCookieJar(secret), now: time.Now, local: map[netip.Addr]bool{}, slots: make(chan struct{}, maxKEConns)}
	for _, a := range local {
		s.local[a.Unmap()] = true
	}
	s.tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{ALPN},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certs := s.certs.Load()
			if certs == nil || len(*certs) == 0 {
				return nil, errors.New("nts-ke: no certificate loaded")
			}
			for _, c := range *certs {
				if hello.ServerName != "" && c.Leaf.VerifyHostname(hello.ServerName) == nil {
					return c, nil
				}
			}
			return (*certs)[0], nil
		},
	}
	return s
}

func (s *Server) SetCertificates(certs []*tls.Certificate) {
	s.certs.Store(&certs)
}

func loadCerts(dir string) ([]*tls.Certificate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []*tls.Certificate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		c, err := tls.LoadX509KeyPair(filepath.Join(dir, e.Name(), certFile), filepath.Join(dir, e.Name(), keyFile))
		if err != nil {
			continue
		}
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			continue
		}
		if time.Now().After(c.Leaf.NotAfter) {
			continue
		}
		out = append(out, &c)
	}
	if len(out) == 0 {
		return nil, errors.New("no usable certificate in " + dir)
	}
	return out, nil
}

func (s *Server) reloadCerts(ctx context.Context, dir string) {
	warned := false
	for {
		certs, err := loadCerts(dir)
		if err == nil {
			s.SetCertificates(certs)
			warned = false
		} else if !warned {
			s.logger.Warn("nts-ke has no certificate yet", "error", err)
			warned = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(certReload):
		}
	}
}

func (s *Server) Served() uint64 {
	return s.served.Load() + s.replies.Load()
}

func (s *Server) countSelf(src netip.AddrPort) bool {
	return s.local[src.Addr().Unmap()]
}

func (s *Server) HandleNTPFrom(in, out []byte, src netip.AddrPort) (int, bool) {
	if !s.countSelf(src) {
		return s.HandleNTP(in, out)
	}
	n, handled := s.quiet().HandleNTP(in, out)
	if handled && n > 0 {
		s.self.Add(1)
	}
	return n, handled
}

func (s *Server) quiet() *Server {
	return &Server{logger: s.logger, jar: s.jar, now: s.now, tlsConfig: s.tlsConfig}
}

func (s *Server) acceptKE(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
		default:
			conn.Close()
			s.keFailed.Add(1)
			continue
		}
		go func() {
			defer func() { <-s.slots }()
			src, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
			if s.countSelf(src) {
				s.self.Add(1)
				s.quiet().serveKE(ctx, conn)
				return
			}
			s.serveKE(ctx, conn)
		}()
	}
}

func (s *Server) listen(ctx context.Context, addr netip.AddrPort) {
	waiting := false
	for ctx.Err() == nil {
		ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
		if err == nil {
			waiting = false
			s.logger.Info("nts-ke listening", "addr", addr)
			err = s.acceptKE(ctx, ln)
			ln.Close()
			if err != nil {
				s.logger.Warn("nts-ke listener failed, rebinding", "addr", addr, "error", err)
			}
		} else if !waiting {
			waiting = true
			s.logger.Warn("nts-ke cannot bind yet, retrying", "addr", addr, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(bindRetry):
		}
	}
}

func (s *Server) Export(reg *metrics.Registry) {
	counter := func(name, help string, v *atomic.Uint64) {
		reg.Collect(metrics.KindCounter, name, help, nil, func() []metrics.Sample {
			return []metrics.Sample{{Value: float64(v.Load())}}
		})
	}
	counter("warpstack_nts_requests_total", "NTS-protected NTP requests received.", &s.requests)
	counter("warpstack_nts_replies_total", "Authenticated NTS replies sent.", &s.replies)
	reg.Collect(metrics.KindCounter, "warpstack_nts_served_total", "NTS replies sent by this node since it first served, kept across restarts.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.Served())}}
	})
	counter("warpstack_nts_naks_total", "NTS requests answered with NTSN because the cookie or authenticator did not verify.", &s.naks)
	counter("warpstack_nts_invalid_total", "Malformed NTS requests dropped.", &s.invalid)
	counter("warpstack_nts_ke_total", "Completed NTS key exchanges.", &s.keDone)
	counter("warpstack_nts_ke_failed_total", "NTS key exchanges that failed or were refused.", &s.keFailed)
	counter("warpstack_nts_self_total", "NTS exchanges with this node's own health checks, not counted above.", &s.self)
}

func (s *Server) Run(ctx context.Context, cfg Config) error {
	if len(cfg.Addrs) == 0 {
		return errors.New("nts: no addresses to serve on")
	}
	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	if cfg.StateDir != "" {
		book := ledger.Ledger{Path: filepath.Join(cfg.StateDir, ServedFile), Logger: s.logger}
		s.served.Store(book.Load())
		start(func() { book.Run(ctx, s.Served) })
	}
	s.Export(metrics.Default())
	start(func() { s.reloadCerts(ctx, cfg.TLSDir) })
	port := cfg.Port
	if port == 0 {
		port = DefaultKEPort
	}
	seen := map[netip.Addr]bool{}
	for _, a := range cfg.Addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		start(func() { s.listen(ctx, netip.AddrPortFrom(a, port)) })
	}
	wg.Wait()
	return nil
}
