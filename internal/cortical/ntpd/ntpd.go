package ntpd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corvad/warpstack/internal/cortical/geoip"
	"github.com/corvad/warpstack/internal/cortical/listen"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/ratelimit"
)

const (
	DefaultPort    = 123
	DefaultChronyc = "/usr/bin/chronyc"
	statsInterval  = 10 * time.Minute
)

type Config struct {
	Addrs    []netip.Addr
	Port     uint16
	Chronyc  string
	GeoDir   string
	GeoToken string
	StateDir string
	XDP      bool
	NTS      func(in, out []byte, src netip.AddrPort) (int, bool)
	Also     []func(context.Context, func(time.Time) Status)
}

type Server struct {
	logger  *slog.Logger
	status  func(time.Time) Status
	limiter *ratelimit.Limiter
	local   map[netip.Addr]bool
	geo     atomic.Pointer[geoip.DB]
	served  atomic.Uint64
	tally   *tally
	xdp     *xdpFastPath
	nts     func(in, out []byte, src netip.AddrPort) (int, bool)

	self       atomic.Uint64
	requests   atomic.Uint64
	replies    atomic.Uint64
	limited    atomic.Uint64
	invalid    atomic.Uint64
	sendErrors atomic.Uint64
}

func NewServer(logger *slog.Logger, status func(time.Time) Status) *Server {
	return &Server{logger: logger, status: status, limiter: ratelimit.Default(), tally: newTally(time.Now())}
}

func (s *Server) handlePacket(in []byte, src netip.AddrPort, st Status, received, tx time.Time, out []byte, sampleGeo bool, geoWeight uint64) (size int, self bool, req, inv, lim uint64) {
	self = s.local[src.Addr().Unmap()]
	if !self {
		req = 1
	}
	parsed, ok := parseRequest(in)
	if !ok || src.Port() == 0 {
		if !self {
			inv = 1
		}
		return 0, false, req, inv, 0
	}
	if !self && !s.limiter.Allow(src.Addr(), received) {
		return 0, false, req, 0, 1
	}
	buildReply(out, parsed, st, received, tx)
	n := packetSize
	if s.nts != nil && len(in) > packetSize {
		if m, handled := s.nts(in, out, src); handled {
			if m == 0 {
				return 0, false, req, 0, 0
			}
			n = m
		}
	}
	if !self && sampleGeo {
		if db := s.geo.Load(); db != nil {
			if info, ok := db.Lookup(src.Addr()); ok {
				s.tally.addWeighted(info, received, geoWeight)
			}
		}
	}
	return n, self, req, 0, 0
}

func (s *Server) handle(in []byte, src netip.AddrPort, received time.Time, out []byte) (int, bool) {
	n, self, req, inv, lim := s.handlePacket(in, src, s.status(received), received, time.Now(), out, true, 1)
	if req > 0 {
		s.requests.Add(req)
	}
	if inv > 0 {
		s.invalid.Add(inv)
	}
	if lim > 0 {
		s.limited.Add(lim)
	}
	return n, self
}

func (s *Server) serveSimple(ctx context.Context, conn *net.UDPConn) error {
	in := make([]byte, maxPacket)
	out := make([]byte, maxPacket)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(in)
		received := time.Now()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		size, self := s.handle(in[:n], src, received, out)
		if size == 0 {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(out[:size], src); err == nil {
			if self {
				s.self.Add(1)
			} else {
				s.replies.Add(1)
			}
		}
	}
}

func (s *Server) Serve(ctx context.Context, conn *net.UDPConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	tuneSocket(conn, s.logger)
	return s.serve(ctx, conn)
}

func (s *Server) totalReplies() uint64 {
	return s.replies.Load() + s.xdp.stats().replies
}

func (s *Server) Export(reg *metrics.Registry) {
	counter := func(name, help string, fn func() uint64) {
		reg.Collect(metrics.KindCounter, name, help, nil, func() []metrics.Sample {
			return []metrics.Sample{{Value: float64(fn())}}
		})
	}
	counter("warpstack_ntp_requests_total", "NTP packets received.", func() uint64 { return s.requests.Load() + s.xdp.stats().requests })
	counter("warpstack_ntp_replies_total", "NTP replies sent.", s.totalReplies)
	reg.Collect(metrics.KindCounter, "warpstack_ntp_served_total", "NTP replies sent by this node since it first served, kept across restarts.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.served.Load() + s.totalReplies())}}
	})
	counter("warpstack_ntp_rate_limited_total", "NTP requests dropped by the per-client rate limit.", func() uint64 { return s.limited.Load() + s.xdp.stats().limited })
	counter("warpstack_ntp_self_replies_total", "NTP replies to this node's own health checks, not counted as requests.", s.self.Load)
	counter("warpstack_ntp_invalid_total", "NTP packets dropped as malformed or not client requests.", func() uint64 { return s.invalid.Load() + s.xdp.stats().invalid })
	counter("warpstack_ntp_send_errors_total", "NTP replies dropped due to socket send errors.", s.sendErrors.Load)
	reg.Collect(metrics.KindGauge, "warpstack_ntp_xdp_active", "1 while the XDP NTP fast path is attached on this node.", nil, func() []metrics.Sample {
		if s.xdp != nil {
			return []metrics.Sample{{Value: 1}}
		}
		return []metrics.Sample{{Value: 0}}
	})
	gauge := func(name, help string, value func(Status) float64) {
		reg.Collect(metrics.KindGauge, name, help, nil, func() []metrics.Sample {
			return []metrics.Sample{{Value: value(s.status(time.Now()))}}
		})
	}
	gauge("warpstack_ntp_synced", "1 while the system clock is synchronised and NTP replies carry real time.", func(st Status) float64 {
		if st.Synced {
			return 1
		}
		return 0
	})
	gauge("warpstack_ntp_stratum", "Stratum reported by chrony.", func(st Status) float64 { return float64(st.Stratum) })
	gauge("warpstack_ntp_clock_offset_seconds", "Offset of the system clock from NTP time as reported by chrony.", func(st Status) float64 { return st.Offset.Seconds() })
	gauge("warpstack_ntp_root_delay_seconds", "Root delay reported by chrony.", func(st Status) float64 { return st.RootDelay.Seconds() })
	gauge("warpstack_ntp_root_dispersion_seconds", "Root dispersion reported by chrony.", func(st Status) float64 { return st.RootDispersion.Seconds() })
	s.exportGeo(reg)
}

func (s *Server) report(ctx context.Context) {
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	var last uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		requests := s.requests.Load()
		if requests == last {
			continue
		}
		last = requests
		s.logger.Info("ntp totals", "requests", requests, "replies", s.replies.Load(), "rate_limited", s.limited.Load(), "invalid", s.invalid.Load())
	}
}

func Run(ctx context.Context, logger *slog.Logger, cfg Config) error {
	if len(cfg.Addrs) == 0 {
		return errors.New("ntpd: no addresses to serve on")
	}
	tracker := NewTracker(Chronyc(cfg.Chronyc), logger)
	srv := NewServer(logger, tracker.Status)
	srv.local = map[netip.Addr]bool{}
	for _, a := range cfg.Addrs {
		srv.local[a.Unmap()] = true
	}
	srv.nts = cfg.NTS
	if cfg.XDP {
		xdp, err := startXDP(logger, cfg)
		if err != nil {
			logger.Warn("XDP fast path unavailable, using UDP sockets", "error", err)
		} else {
			srv.xdp = xdp
		}
	}
	srv.Export(metrics.Default())
	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	start(func() { tracker.Run(ctx) })
	start(func() { srv.report(ctx) })
	if srv.xdp != nil {
		start(func() { srv.xdp.Run(ctx, srv) })
	}
	for _, f := range cfg.Also {
		start(func() { f(ctx, tracker.Status) })
	}
	if cfg.StateDir != "" {
		ledger := &servedLedger{path: filepath.Join(cfg.StateDir, ServedFile), logger: logger}
		srv.served.Store(ledger.load())
		start(func() { ledger.run(ctx, srv) })
	}
	if cfg.GeoDir != "" {
		u := &GeoUpdater{Dir: cfg.GeoDir, Token: cfg.GeoToken, Logger: logger}
		start(func() { u.Run(ctx, srv) })
	}
	workers := max(1, runtime.GOMAXPROCS(0))
	seen := make(map[netip.Addr]bool, len(cfg.Addrs))
	for _, a := range cfg.Addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		ap := netip.AddrPortFrom(a, cfg.Port)
		if workers > 1 && listen.ReusePortSupported {
			for range workers {
				start(func() { listen.UDPReusePort(ctx, srv.logger, ap, srv.Serve) })
			}
		} else {
			start(func() { listen.UDP(ctx, srv.logger, ap, srv.Serve) })
		}
	}
	wg.Wait()
	return nil
}
