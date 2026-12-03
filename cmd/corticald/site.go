package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/release"
	"github.com/corvad/warpstack/internal/cortical/sites"
)

func siteStore() *sites.Store {
	return &sites.Store{
		WebDir:     install.WebDir,
		ReleaseDir: install.ReleaseDir,
		Hosts: func() []string {
			node, err := config.Load(install.NodeConfigPath)
			if err != nil {
				return nil
			}
			out := make([]string, 0, len(node.GetWebSites()))
			for _, ws := range node.GetWebSites() {
				out = append(out, ws.GetHost())
			}
			return out
		},
		Keys: func(host string) []ed25519.PublicKey {
			node, err := config.Load(install.NodeConfigPath)
			if err != nil {
				return nil
			}
			for _, ws := range node.GetWebSites() {
				if ws.GetHost() != host {
					continue
				}
				var keys []ed25519.PublicKey
				for _, raw := range ws.GetPublicKeys() {
					if k, err := release.ParsePublicKey(raw); err == nil {
						keys = append(keys, k)
					}
				}
				return keys
			}
			return nil
		},
	}
}

type siteGossipAdapter struct {
	s *sites.Store
}

func (a siteGossipAdapter) ListSites() ([]release.SiteInfo, error) {
	list, err := a.s.List()
	if err != nil {
		return nil, err
	}
	out := make([]release.SiteInfo, len(list))
	for i, x := range list {
		out[i] = release.SiteInfo{Host: x.Host, Version: x.Version, SHA256: x.SHA256}
	}
	return out, nil
}

func (a siteGossipAdapter) SiteBundlePath(host string) string { return a.s.BundlePath(host) }
func (a siteGossipAdapter) SiteSigPath(host string) string    { return a.s.SigPath(host) }
func (a siteGossipAdapter) StageSite(host string, sig []byte, body io.Reader) error {
	_, err := a.s.StageFromReader(host, sig, body)
	return err
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("missing --key")
	}
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return release.ParsePrivateKey(string(data))
}

func runSite(ctx context.Context, _ *slog.Logger, args []string) error {
	usage := errors.New("usage: corticald site <keygen|pubkey|pack|push|apply-pending|status> [flags]")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("site keygen", flag.ContinueOnError)
		out := fs.String("out", "", "write private key to this file (0600)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, pub, err := release.GenerateKey()
		if err != nil {
			return err
		}
		if *out != "" {
			if err := os.WriteFile(*out, []byte(priv+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Printf("public key: %s\n", pub)
			return nil
		}
		fmt.Printf("private key: %s\npublic key:  %s\n", priv, pub)
		return nil

	case "pubkey":
		fs := flag.NewFlagSet("site pubkey", flag.ContinueOnError)
		keyPath := fs.String("key", "", "site private key file (or - for stdin)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		fmt.Println(release.PublicOf(priv))
		return nil

	case "pack":
		fs := flag.NewFlagSet("site pack", flag.ContinueOnError)
		host := fs.String("host", "", "target site hostname (e.g. corvaglia.dev)")
		dir := fs.String("dir", "", "directory of static files to pack")
		keyPath := fs.String("key", "", "site private key file (or - for stdin)")
		out := fs.String("out", "site.tar.gz", "output .tar.gz path (signature written to <out>.sig)")
		version := fs.Int64("version", 0, "monotonically increasing version (default: unix seconds)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		m, sig, err := sites.Pack(*dir, *out, *host, *version, priv)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out+".sig", sig, 0o644); err != nil {
			return err
		}
		fmt.Printf("packed %s version %d (%d bytes, sha256 %s)\n", m.Host, m.Version, m.Size, m.SHA256)
		return nil

	case "push":
		fs := flag.NewFlagSet("site push", flag.ContinueOnError)
		host := fs.String("host", "", "target site hostname (e.g. corvaglia.dev)")
		dir := fs.String("dir", "", "directory of static files to deploy")
		keyPath := fs.String("key", "", "site private key file (or - for stdin)")
		endpoint := fs.String("endpoint", "https://deploy.corvaglianetworks.com", "warpstack site deploy HTTPS endpoint")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, err := loadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		m, err := sites.Push(ctx, nil, *endpoint, *host, *dir, priv)
		if err != nil {
			return err
		}
		fmt.Printf("deployed %s version %d (%d bytes, sha256 %s)\n", m.Host, m.Version, m.Size, m.SHA256)
		return nil

	case "apply-pending":
		applied, err := siteStore().ApplyStaged()
		if len(applied) > 0 {
			fmt.Printf("installed external sites: %s\n", strings.Join(applied, ", "))
			err = errors.Join(err, passthrough(ctx, "systemctl", "reload", "warpstack-httpd.service"))
		}
		return err

	case "status":
		list, err := siteStore().List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("no external web_sites configured")
			return nil
		}
		for _, s := range list {
			when := "not deployed yet"
			if s.Version > 0 {
				when = fmt.Sprintf("version %d (%s) sha256=%s", s.Version, time.Unix(s.Version, 0).UTC().Format(time.RFC3339), s.SHA256[:min(12, len(s.SHA256))])
			}
			fmt.Printf("%-30s %s\n", s.Host, when)
		}
		return nil

	default:
		return usage
	}
}
