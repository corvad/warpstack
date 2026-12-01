package main

import (
	"context"
	"log/slog"

	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/dnsd"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

func runDNS(ctx context.Context, logger *slog.Logger) error {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	metrics.EnableDNS(metrics.Default())
	go metrics.ServeLocal(ctx, logger, metrics.Default(), metrics.PortDNS)
	return dnsd.Run(ctx, logger, dnsd.Config{
		Addr:     ":53",
		ZoneDir:  install.ZoneDir,
		NodeName: node.GetName(),
	})
}
