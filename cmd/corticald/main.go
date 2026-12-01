package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/corvad/warpstack/internal/cortical/addrs"
	"github.com/corvad/warpstack/internal/cortical/bgpd"
	"github.com/corvad/warpstack/internal/cortical/certs"
	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/conntrack"
	"github.com/corvad/warpstack/internal/cortical/drone"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/join"
	"github.com/corvad/warpstack/internal/cortical/mesh"
	"github.com/corvad/warpstack/internal/cortical/netd"
	"github.com/corvad/warpstack/internal/cortical/ntpd"
	"github.com/corvad/warpstack/internal/cortical/nts"
	"github.com/corvad/warpstack/internal/cortical/release"
	"github.com/corvad/warpstack/internal/cortical/roughtime"
	"github.com/corvad/warpstack/internal/cortical/secrets"
	"github.com/corvad/warpstack/internal/cortical/selfcheck"
	"github.com/corvad/warpstack/internal/cortical/sickbay"
	"github.com/corvad/warpstack/internal/cortical/stund"
	"github.com/corvad/warpstack/internal/cortical/supervisor"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: corticald <run|bgpd|dnsd|httpd|ntpd|stund|roughtime|ntpcheck|mesh|gossipd|release|certs|jobs|selfcheck|join> [flags]")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	var err error
	switch os.Args[1] {
	case "run":
		err = runAgent(ctx, logger)
	case "bgpd":
		err = bgpd.Run(ctx, logger, bgpd.DefaultAPIAddress)
	case "dnsd":
		err = runDNS(ctx, logger)
	case "httpd":
		err = runHTTP(ctx, logger)
	case "ntpd":
		err = runNTP(ctx, logger)
	case "stund":
		err = runSTUN(ctx, logger)
	case "roughtime":
		err = runRoughtime(os.Args[2:])
	case "ntpcheck":
		err = runNTPCheck(ctx, os.Args[2:])
	case "mesh":
		err = runMesh(ctx, os.Args[2:])
	case "gossipd":
		err = runGossip(ctx, logger)
	case "release":
		err = runRelease(ctx, logger, os.Args[2:])
	case "certs":
		err = runCerts(ctx, logger, os.Args[2:])
	case "jobs":
		err = runJobs(ctx, os.Args[2:])
	case "selfcheck":
		err = runSelfcheck(ctx, os.Args[2:])
	case "join":
		err = runJoin(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		logger.Error("corticald failed", "command", os.Args[1], "error", err)
		stop()
		os.Exit(1)
	}
}

func runJoin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	var opts join.Options
	fs.StringVar(&opts.Config, "config", "", "cluster config: a file path or an https URL")
	fs.StringVar(&opts.Provider, "provider", "", "provider name from the cluster config")
	fs.StringVar(&opts.Zones, "zones", "", "directory of .zone files to install")
	fs.StringVar(&opts.WWW, "www", "", "directory of static sites to install, one subdirectory per hostname (optional)")
	fs.StringVar(&opts.TLS, "tls", "", "directory of certificates to install, one subdirectory per hostname (optional)")
	bundle := fs.String("bundle", "", "unpacked release directory; replaces every other flag and stdin")
	fs.StringVar(&opts.Mesh, "mesh", "", "mesh inventory file, one \"name address public-key\" per line (optional; without it the current peers are kept)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundle != "" {
		fromBundle, secretsFile, err := join.FromBundle(*bundle)
		if err != nil {
			return err
		}
		defer secretsFile.Close()
		fromBundle.Prints = unitPrints()
		return join.Run(ctx, fromBundle, secretsFile)
	}
	opts.Prints = unitPrints()
	return join.Run(ctx, opts, os.Stdin)
}

func runNTPCheck(ctx context.Context, args []string) error {
	var addrs []netip.Addr
	for _, s := range args {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("address %q: %w", s, err)
		}
		addrs = append(addrs, a)
	}
	if len(addrs) == 0 {
		var err error
		if addrs, err = ntpAddrs(); err != nil {
			return err
		}
	}
	var failed []error
	for _, a := range addrs {
		var r ntpd.Reply
		var err error
		for range 3 {
			if r, err = ntpd.Query(ctx, netip.AddrPortFrom(a, ntpd.DefaultPort), 2*time.Second); err == nil {
				break
			}
		}
		if err != nil {
			fmt.Printf("%s FAIL %v\n", a, err)
			failed = append(failed, fmt.Errorf("%s: %w", a, err))
			continue
		}
		fmt.Printf("%s ok stratum %d offset %v delay %v root distance %v\n", a, r.Stratum, r.Offset.Round(time.Microsecond), r.Delay.Round(time.Microsecond), (r.RootDelay/2 + r.RootDispersion).Round(time.Microsecond))
	}
	return errors.Join(failed...)
}

func releaseCluster() (release.Cluster, error) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return release.Cluster{}, err
	}
	if !node.HasRelease() || !node.HasMesh() {
		return release.Cluster{}, errors.New("releases are not configured on this node")
	}
	key, err := release.ParsePublicKey(node.GetRelease().GetPublicKey())
	if err != nil {
		return release.Cluster{}, err
	}
	addr, err := netip.ParseAddr(node.GetMesh().GetAddress())
	if err != nil {
		return release.Cluster{}, fmt.Errorf("mesh address %q: %w", node.GetMesh().GetAddress(), err)
	}
	c := release.Cluster{
		Name:      node.GetName(),
		Listen:    netip.AddrPortFrom(addr, uint16(node.GetRelease().GetPort())),
		PublicKey: key,
	}
	for _, p := range node.GetMesh().GetPeers() {
		peer, err := netip.ParseAddr(p.GetAddress())
		if err != nil {
			return release.Cluster{}, fmt.Errorf("mesh peer %s: address %q: %w", p.GetName(), p.GetAddress(), err)
		}
		c.Peers = append(c.Peers, release.Peer{Name: p.GetName(), Addr: peer})
	}
	return c, nil
}

func runGossip(ctx context.Context, logger *slog.Logger) error {
	g := &release.Gossip{
		Dir:     release.Dir(install.ReleaseDir),
		Cluster: releaseCluster,
		Round:   release.DefaultRound,
		Fanout:  release.DefaultFanout,
		Logger:  logger,
		Client:  release.NewClient(),
		Certs:   certStore(),
	}
	return g.Run(ctx)
}

func passthrough(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

const acmeKeySecret = "acme_account_key"

func certStore() *certs.Store {
	return &certs.Store{
		TLSDir:  install.TLSDir,
		WebDir:  install.WebDir,
		ZoneDir: install.ZoneDir,
		Inbox:   release.Dir(install.ReleaseDir).Inbox(),
		Now:     time.Now,
		Wildcards: func() []string {
			node, err := config.Load(install.NodeConfigPath)
			if err != nil {
				return nil
			}
			return node.GetCluster().GetWildcardDomains()
		},
	}
}

func applyChallenges(ctx context.Context, store *certs.Store) error {
	changed, err := store.ApplyChallenges()
	if changed {
		err = errors.Join(err, passthrough(ctx, "systemctl", "reload", "warpstack-dnsd.service"))
	}
	return err
}

func reloadHTTP(ctx context.Context, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	fmt.Printf("installed certificates for %s\n", strings.Join(hosts, ", "))
	return passthrough(ctx, "systemctl", "reload", "warpstack-httpd.service")
}

func runCerts(ctx context.Context, logger *slog.Logger, args []string) error {
	usage := errors.New("usage: corticald certs <renew|apply-pending|status> [flags]")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("certs "+args[0], flag.ContinueOnError)
	force := fs.String("force", "", "order a certificate for this host now, whether or not it is due")
	directory := fs.String("directory", certs.DefaultDirectory, "ACME directory URL")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if args[0] == "apply-pending" {
		store := certStore()
		installed, err := store.ApplyStaged()
		return errors.Join(err, reloadHTTP(ctx, installed), applyChallenges(ctx, store))
	}
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	return dnsd.Run(ctx, logger, dnsd.Config{
		Addr:     ":53",
		ZoneDir:  install.ZoneDir,
		NodeName: node.GetName(),
	})
}

func runAgent(ctx context.Context, logger *slog.Logger) error {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	sec, err := secrets.Load(install.SecretsPath)
	if err != nil {
		return err
	}
	password, err := sec.Get(node.GetBgpPasswordSecret())
	if err != nil {
		return err
	}

	var managed []netip.Prefix
	for _, s := range node.GetCluster().GetAnnounce() {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("announce %q: %w", s, err)
		}
		managed = append(managed, p)
	}
	var service []netip.Addr
	for _, svc := range node.GetServices() {
		for _, s := range svc.GetAddresses() {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("service %q address %q: %w", svc.GetName(), s, err)
			}
			service = append(service, a)
		}
	}

	speaker, err := netd.Dial(bgpd.DefaultAPIAddress, 179)
	if err != nil {
		return err
	}
	defer speaker.Close()

	health := sickbay.NewDNS("127.0.0.1:53", 2*time.Second, 3, logger)
	addresses := addrs.New("lo", func() ([]netip.Addr, []netip.Prefix, error) {
		return service, managed, nil
	}, 15*time.Second, logger)
	bgp := netd.New(speaker, func() (netd.Desired, error) {
		return netd.Plan(node, password, health.Healthy())
	}, 5*time.Second, logger)

	opts := supervisor.Options{
		MinBackoff:        time.Second,
		MaxBackoff:        30 * time.Second,
		StableBackoff:     time.Minute,
		BackoffMultiplier: 2,
	}
	s, err := supervisor.New([]supervisor.Spec{
		{Subsystem: addresses, Options: opts},
		{Subsystem: health, Options: opts},
		{Subsystem: bgp, Options: opts},
	})
	if err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.Run(ctx)
}
