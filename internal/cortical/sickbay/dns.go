package sickbay

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
)

type CheckFunc func(context.Context) error

type Monitor struct {
	check     CheckFunc
	interval  time.Duration
	threshold int
	onChange  func()
	logger    *slog.Logger
	healthy   atomic.Bool
}

type DNS = Monitor

func New(check CheckFunc, interval time.Duration, threshold int, onChange func(), logger *slog.Logger) *Monitor {
	return &Monitor{
		check:     check,
		interval:  interval,
		threshold: threshold,
		onChange:  onChange,
		logger:    logger,
	}
}

func NewDNS(addr string, interval time.Duration, threshold int, logger *slog.Logger) *Monitor {
	return New(func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		m := dns.NewMsg(".", dns.TypeSOA)
		m.RecursionDesired = false
		if _, err := dns.Exchange(ctx, m, "udp", addr); err != nil {
			return fmt.Errorf("dns %s: %w", addr, err)
		}
		return nil
	}, interval, threshold, nil, logger)
}

func (m *Monitor) Name() string {
	return "sickbay"
}

func (m *Monitor) Init(ctx context.Context) error {
	if err := m.check(ctx); err == nil {
		m.healthy.Store(true)
		m.logger.Info("health check passed")
	}
	return nil
}

func (m *Monitor) Healthy() bool {
	return m.healthy.Load()
}

func (m *Monitor) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	failures := 0
	warned := false
	for {
		if err := m.check(ctx); err == nil {
			failures = 0
			warned = false
			if !m.healthy.Swap(true) {
				m.logger.Info("health check passed")
				if m.onChange != nil {
					m.onChange()
				}
			}
		} else if ctx.Err() == nil {
			failures++
			if failures >= m.threshold {
				if m.healthy.Swap(false) {
					warned = true
					m.logger.Warn("health check failed, withdrawing routes", "failures", failures, "error", err)
					if m.onChange != nil {
						m.onChange()
					}
				} else if !warned {
					warned = true
					m.logger.Warn("health check failing, routes stay withdrawn", "failures", failures, "error", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
