package main

import (
	"context"
	"log/slog"

	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/stund"
)

func runSTUN(ctx context.Context, logger *slog.Logger) error {
	addrs, err := ntpAddrs()
	if err != nil {
		return err
	}
	go metrics.ServeLocal(ctx, logger, metrics.Default(), metrics.PortSTUN)
	return stund.Run(ctx, logger, stund.Config{Addrs: addrs, Port: stund.DefaultPort, StateDir: install.STUNStateDir})
}
