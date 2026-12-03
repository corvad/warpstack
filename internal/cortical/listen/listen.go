package listen

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

const retry = 2 * time.Second

func UDP(ctx context.Context, logger *slog.Logger, addr netip.AddrPort, serve func(context.Context, *net.UDPConn) error) {
	loop(ctx, logger, addr, "udp", func() (*net.UDPConn, error) {
		return net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	}, serve)
}

func UDPReusePort(ctx context.Context, logger *slog.Logger, addr netip.AddrPort, serve func(context.Context, *net.UDPConn) error) {
	loop(ctx, logger, addr, "udp", func() (*net.UDPConn, error) {
		return listenUDPReusePort(ctx, addr)
	}, serve)
}

func TCP(ctx context.Context, logger *slog.Logger, addr netip.AddrPort, serve func(context.Context, *net.TCPListener) error) {
	loop(ctx, logger, addr, "tcp", func() (*net.TCPListener, error) {
		return net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	}, serve)
}

func loop[T io.Closer](ctx context.Context, logger *slog.Logger, addr netip.AddrPort, transport string, open func() (T, error), serve func(context.Context, T) error) {
	waiting := false
	for ctx.Err() == nil {
		c, err := open()
		if err == nil {
			waiting = false
			logger.Info("listening", "addr", addr, "transport", transport)
			err = serve(ctx, c)
			c.Close()
			if err != nil {
				logger.Warn("listener failed, rebinding", "addr", addr, "transport", transport, "error", err)
			}
		} else if !waiting {
			waiting = true
			logger.Warn("cannot bind yet, retrying", "addr", addr, "transport", transport, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(retry):
		}
	}
}
