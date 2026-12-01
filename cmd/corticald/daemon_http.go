package main

import (
	"context"
	"log/slog"

	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/httpd"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

func runHTTP(ctx context.Context, logger *slog.Logger) error {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	go metrics.ServeLocal(ctx, logger, metrics.Default(), metrics.PortHTTP)
	backends := make(map[string][]string)
	for _, e := range node.GetJobEndpoints() {
		backends[e.GetJobId()] = e.GetAddresses()
	}
	return httpd.Run(ctx, logger, httpd.Config{
		HTTPAddr:  ":80",
		HTTPSAddr: ":443",
		WebDir:    install.WebDir,
		TLSDir:    install.TLSDir,
		NodeName:  node.GetName(),

		ACMEThumbprint: node.GetCluster().GetAcmeThumbprint(),
		Backends:       backends,
	})
}
