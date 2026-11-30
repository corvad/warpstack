//go:build !(linux && (amd64 || arm64))

package ntpd

import (
	"context"
	"log/slog"
	"net"
)

func tuneSocket(conn *net.UDPConn, logger *slog.Logger) {}

func (s *Server) serve(ctx context.Context, conn *net.UDPConn) error {
	return s.serveSimple(ctx, conn)
}
