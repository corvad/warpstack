package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type Renewer struct {
	TLSDir    string
	WebDir    string
	Wildcards []string
	Rank      int
	Issue     func(ctx context.Context, name string, wildcard bool) (chain, key []byte, err error)
	Roots     *x509.CertPool
	Now       func() time.Time
	Logger    *slog.Logger
}

type Plan struct {
	Host     string
	Wildcard bool
	Current  *Cert
	RenewAt  time.Time
	Due      bool

	since time.Time
}

func (r *Renewer) Plan() ([]Plan, error) {
	sites, err := Hosts(r.WebDir)
	if err != nil {
		return nil, err
	}
	now := r.Now()
	var plans []Plan
	for _, site := range sites {
		host := Name(site, r.Wildcards)
		since := now
		if info, err := os.Stat(filepath.Join(r.WebDir, site)); err == nil {
			since = info.ModTime()
		}
		if i := slices.IndexFunc(plans, func(p Plan) bool { return p.Host == host }); i >= 0 {
			if p := &plans[i]; since.After(p.since) {
				p.since = since
			}
			continue
		}
		current, err := Load(r.TLSDir, host)
		if err != nil {
			r.Logger.Warn("stored certificate is unreadable, treating it as missing", "host", host, "error", err)
			current = nil
		}
		plans = append(plans, Plan{Host: host, Wildcard: slices.Contains(r.Wildcards, host), Current: current, since: since})
	}
	for i := range plans {
		p := &plans[i]
		usable := p.Current
		if p.Wildcard && usable != nil && !usable.Wildcard {
			usable = nil
		}
		p.RenewAt = RenewAt(usable, p.since, r.Rank)
		p.Due = !now.Before(p.RenewAt)
	}
	return plans, nil
}

func (r *Renewer) Run(ctx context.Context, force string) (renewed []string, err error) {
	plans, err := r.Plan()
	if err != nil {
		return nil, err
	}
	var failures []error
	for _, p := range plans {
		if !p.Due && p.Host != force {
			continue
		}
		r.Logger.Info("ordering a certificate", "host", p.Host, "wildcard", p.Wildcard, "rank", r.Rank)
		chain, key, err := r.Issue(ctx, p.Host, p.Wildcard)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		installed, err := Offer(r.TLSDir, p.Host, chain, key, r.Roots, r.Now(), p.Wildcard)
		if err != nil {
			failures = append(failures, fmt.Errorf("new certificate for %s: %w", p.Host, err))
			continue
		}
		if installed {
			renewed = append(renewed, p.Host)
			r.Logger.Info("certificate installed", "host", p.Host)
		}
	}
	return renewed, errors.Join(failures...)
}
