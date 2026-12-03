package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/ntpd"
	"github.com/corvad/warpstack/internal/cortical/nts"
	"github.com/corvad/warpstack/internal/cortical/roughtime"
	"github.com/corvad/warpstack/internal/cortical/secrets"
)

func ntpAddrs() ([]netip.Addr, error) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, s := range []string{node.GetIpv4(), node.GetIpv6()} {
		if s == "" {
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("node address %q: %w", s, err)
		}
		out = append(out, a)
	}
	for _, svc := range node.GetServices() {
		if svc.GetName() != "ntp" {
			continue
		}
		for _, s := range svc.GetAddresses() {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("service %q address %q: %w", svc.GetName(), s, err)
			}
			out = append(out, a)
		}
	}
	return out, nil
}

func runNTP(ctx context.Context, logger *slog.Logger) error {
	addrs, err := ntpAddrs()
	if err != nil {
		return err
	}
	go metrics.ServeLocal(ctx, logger, metrics.Default(), metrics.PortNTP)
	token := ""
	var also []func(context.Context, func(time.Time) ntpd.Status)
	var ntsHook func(in, out []byte, src netip.AddrPort) (int, bool)
	if sec, err := secrets.Load(install.SecretsPath); err == nil {
		token = sec["ipinfo_token"]
		if raw := sec[roughtime.SecretName]; raw != "" {
			key, err := roughtime.ParseKey(raw)
			if err != nil {
				return err
			}
			also = append(also, func(ctx context.Context, status func(time.Time) ntpd.Status) {
				err := roughtime.Run(ctx, logger, roughtime.Config{
					Addrs:    addrs,
					Ports:    []uint16{roughtime.DefaultPort, roughtime.RFCPort},
					StateDir: install.NTPStateDir,
					RootKey:  key,
					Clock:    roughClock(status),
				})
				if err != nil {
					logger.Error("roughtime stopped", "error", err)
				}
			})
			ntsSrv := nts.NewServer(logger, key.Seed(), addrs)
			ntsHook = ntsSrv.HandleNTPFrom
			also = append(also, func(ctx context.Context, _ func(time.Time) ntpd.Status) {
				if err := ntsSrv.Run(ctx, nts.Config{Addrs: addrs, TLSDir: install.TLSDir, StateDir: install.NTPStateDir}); err != nil {
					logger.Error("nts stopped", "error", err)
				}
			})
		}
	}
	return ntpd.Run(ctx, logger, ntpd.Config{
		Addrs:    addrs,
		Port:     ntpd.DefaultPort,
		Chronyc:  ntpd.DefaultChronyc,
		GeoDir:   install.GeoDir,
		GeoToken: token,
		StateDir: install.NTPStateDir,
		XDP:      true,
		NTS:      ntsHook,
		Also:     also,
	})
}

func roughClock(status func(time.Time) ntpd.Status) roughtime.Clock {
	return func(now time.Time) (bool, time.Duration) {
		st := status(now)
		if !st.Synced {
			return false, 0
		}
		offset := st.Offset
		if offset < 0 {
			offset = -offset
		}
		return true, offset + st.RootDelay/2 + st.RootDispersion
	}
}
