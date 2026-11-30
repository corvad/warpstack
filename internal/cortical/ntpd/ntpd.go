package ntpd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corvad/warpstack/internal/cortical/geoip"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	DefaultPort    = 123
	DefaultChronyc = "/usr/bin/chronyc"
	bindRetry      = 2 * time.Second
	statsInterval  = 10 * time.Minute
)

type Config struct {
	Addrs    []netip.Addr
	Port     uint16
	Chronyc  string
	GeoDir   string
	GeoToken string
	StateDir string
	NTS      func(in, out []byte, src netip.AddrPort) (int, bool)
	Also     []func(context.Context, func(time.Time) Status)
}

type Server struct {
	logger  *slog.Logger
	status  func(time.Time) Status
	limiter *limiter
	geo     atomic.Pointer[geoip.DB]
	served  atomic.Uint64
	tally   *tally
	nts     func(in, out []byte, src netip.AddrPort) (int, bool)

	requests atomic.Uint64
	replies  atomic.Uint64
	limited  atomic.Uint64
	invalid  atomic.Uint64
}

func NewServer(logger *slog.Logger, status func(time.Time) Status) *Server {
	return &Server{logger: logger, status: status, limiter: newLimiter(limitInterval, limitBurst), tally: newTally(time.Now())}
}

func (s *Server) handle(in []byte, src netip.AddrPort, received time.Time, out []byte) int {
	s.requests.Add(1)
	req, ok := parseRequest(in)
	if !ok || src.Port() == 0 {
		s.invalid.Add(1)
		return 0
	}
	if !s.limiter.allow(src.Addr(), received) {
		s.limited.Add(1)
		return 0
	}
	buildReply(out, req, s.status(received), received, time.Now())
	n := packetSize
	if s.nts != nil && len(in) > packetSize {
		if m, handled := s.nts(in, out, src); handled {
			if m == 0 {
				return 0
			}
			n = m
		}
	}
	if db := s.geo.Load(); db != nil {
		if info, ok := db.Lookup(src.Addr()); ok {
			s.tally.add(info, received)
		}
	}
	return n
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
		size := s.handle(in[:n], src, received, out)
		if size == 0 {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(out[:size], src); err == nil {
			s.replies.Add(1)
		}
	}
}

func (s *Server) Serve(ctx context.Context, conn *net.UDPConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	tuneSocket(conn, s.logger)
	return s.serve(ctx, conn)
}

func (s *Server) listen(ctx context.Context, addr netip.AddrPort) {
	waiting := false
	for ctx.Err() == nil {
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
		if err == nil {
			waiting = false
			s.logger.Info("listening", "addr", addr)
			err = s.Serve(ctx, conn)
			conn.Close()
			if err != nil {
				s.logger.Warn("listener failed, rebinding", "addr", addr, "error", err)
			}
		} else if !waiting {
			waiting = true
			s.logger.Warn("cannot bind yet, retrying", "addr", addr, "error", err)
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
	counter("warpstack_ntp_requests_total", "NTP packets received.", &s.requests)
	counter("warpstack_ntp_replies_total", "NTP replies sent.", &s.replies)
	reg.Collect(metrics.KindCounter, "warpstack_ntp_served_total", "NTP replies sent by this node since it first served, kept across restarts.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.served.Load() + s.replies.Load())}}
	})
	counter("warpstack_ntp_rate_limited_total", "NTP requests dropped by the per-client rate limit.", &s.limited)
	counter("warpstack_ntp_invalid_total", "NTP packets dropped as malformed or not client requests.", &s.invalid)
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
	srv.nts = cfg.NTS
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
	seen := make(map[netip.Addr]bool, len(cfg.Addrs))
	for _, a := range cfg.Addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		start(func() { srv.listen(ctx, netip.AddrPortFrom(a, cfg.Port)) })
	}
	wg.Wait()
	return nil
}
