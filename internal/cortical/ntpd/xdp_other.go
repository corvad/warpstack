//go:build !(linux && (amd64 || arm64))

package ntpd

import (
	"context"
	"log/slog"
)

type xdpStats struct {
	requests uint64
	replies  uint64
	limited  uint64
	invalid  uint64
}

type xdpFastPath struct{}

func startXDP(_ *slog.Logger, _ Config) (*xdpFastPath, error) { return nil, nil }
func (*xdpFastPath) stats() xdpStats                          { return xdpStats{} }
func (*xdpFastPath) Run(context.Context, *Server)             {}
