package main

import (
	"context"
	"log/slog"
	"runtime/debug"
	"strconv"

	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/httpd"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/release"
)

var buildVersion string

func siteVersion() string {
	if buildVersion != "" {
		return buildVersion
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 6 {
				return s.Value[:6]
			}
		}
	}
	if st, err := release.Dir(install.ReleaseDir).Load(); err == nil && st.Version != 0 {
		return strconv.FormatInt(st.Version, 10)
	}
	return ""
}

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
		HTTPAddr:       ":80",
		HTTPSAddr:      ":443",
		WebDir:         install.WebDir,
		TLSDir:         install.TLSDir,
		NodeName:       node.GetName(),
		Version:        siteVersion,
		ACMEThumbprint: node.GetCluster().GetAcmeThumbprint(),
		Backends:       backends,
		SiteDeploy:     siteStore().DeployHandler(),
	})
}
