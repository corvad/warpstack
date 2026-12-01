package stund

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

	"github.com/corvad/warpstack/internal/cortical/ledger"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	DefaultPort = 3478
	bindRetry   = 2 * time.Second
	readBuffer  = 4 << 20
)

type Config struct {
	Addrs    []netip.Addr
	Port     uint16
	StateDir string
}

type Server struct {
	logger  *slog.Logger
	limiter *limiter
	local   map[netip.Addr]bool

	self     atomic.Uint64
	served   atomic.Uint64
	requests atomic.Uint64
	replies  atomic.Uint64
	limited  atomic.Uint64
	invalid  atomic.Uint64
}

func NewServer(logger *slog.Logger) *Server {
	return &Server{logger: logger, limiter: newLimiter(limitInterval, limitBurst)}
}

func (s *Server) Serve(ctx context.Context, conn *net.UDPConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadBuffer(readBuffer)
	in := make([]byte, 1500)
	out := make([]byte, maxReply)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(in)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if s.local[src.Addr().Unmap()] {
			if req, ok := parse(in[:n]); ok {
				size := reply(out, req, src)
				if _, err := conn.WriteToUDPAddrPort(out[:size], src); err == nil {
					s.self.Add(1)
				}
			}
			continue
		}
		s.requests.Add(1)
		req, ok := parse(in[:n])
		if !ok || src.Port() == 0 {
			s.invalid.Add(1)
			continue
		}
		if !s.limiter.allow(src.Addr(), time.Now()) {
			s.limited.Add(1)
			continue
		}
		size := reply(out, req, src)
		if _, err := conn.WriteToUDPAddrPort(out[:size], src); err == nil {
			s.replies.Add(1)
		}
	}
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
	counter("warpstack_stun_requests_total", "STUN packets received.", &s.requests)
	counter("warpstack_stun_replies_total", "STUN binding responses sent.", &s.replies)
	reg.Collect(metrics.KindCounter, "warpstack_stun_served_total", "STUN replies sent by this node since it first served, kept across restarts.", nil, func() []metrics.Sample {
		return []metrics.Sample{{Value: float64(s.Served())}}
	})
	counter("warpstack_stun_rate_limited_total", "STUN requests dropped by the per-client rate limit.", &s.limited)
	counter("warpstack_stun_self_replies_total", "STUN replies to this node's own health checks, not counted as requests.", &s.self)
	counter("warpstack_stun_invalid_total", "STUN packets dropped as malformed or not binding requests.", &s.invalid)
}

func (s *Server) Served() uint64 {
	return s.served.Load() + s.replies.Load()
}

func Run(ctx context.Context, logger *slog.Logger, cfg Config) error {
	if len(cfg.Addrs) == 0 {
		return errors.New("stund: no addresses to serve on")
	}
	srv := NewServer(logger)
	srv.local = map[netip.Addr]bool{}
	for _, a := range cfg.Addrs {
		srv.local[a.Unmap()] = true
	}
	var wg sync.WaitGroup
	if cfg.StateDir != "" {
		book := ledger.Ledger{Path: filepath.Join(cfg.StateDir, "served"), Logger: logger}
		srv.served.Store(book.Load())
		wg.Add(1)
		go func() {
			defer wg.Done()
			book.Run(ctx, srv.Served)
		}()
	}
	srv.Export(metrics.Default())
	seen := map[netip.Addr]bool{}
	for _, a := range cfg.Addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.listen(ctx, netip.AddrPortFrom(a, cfg.Port))
		}()
	}
	wg.Wait()
	return nil
}
