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
	"slices"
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
	"github.com/corvad/warpstack/internal/cortical/sysupdate"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: corticald <run|bgpd|dnsd|httpd|ntpd|stund|roughtime|ntpcheck|mesh|gossipd|release|certs|jobs|selfcheck|site|sysupdate|join> [flags]")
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
	case "site":
		err = runSite(ctx, logger, os.Args[2:])
	case "sysupdate":
		err = runSysupdate(ctx, logger, os.Args[2:])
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
	var targets []netip.Addr
	for _, s := range args {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("address %q: %w", s, err)
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		var err error
		if targets, err = ntpAddrs(); err != nil {
			return err
		}
	}
	var failed []error
	for _, a := range targets {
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
	rawKeys := config.ReleasePublicKeys(node.GetRelease())
	if len(rawKeys) == 0 {
		return release.Cluster{}, errors.New("release has no trusted public keys")
	}
	keys := make([]ed25519.PublicKey, 0, len(rawKeys))
	for _, raw := range rawKeys {
		k, err := release.ParsePublicKey(raw)
		if err != nil {
			return release.Cluster{}, err
		}
		keys = append(keys, k)
	}
	addr, err := netip.ParseAddr(node.GetMesh().GetAddress())
	if err != nil {
		return release.Cluster{}, fmt.Errorf("mesh address %q: %w", node.GetMesh().GetAddress(), err)
	}
	c := release.Cluster{
		Name:       node.GetName(),
		Listen:     netip.AddrPortFrom(addr, uint16(node.GetRelease().GetPort())),
		PublicKey:  keys[0],
		PublicKeys: keys,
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
		Sites:   siteGossipAdapter{siteStore()},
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
	var peers []string
	for _, p := range node.GetMesh().GetPeers() {
		peers = append(peers, p.GetName())
	}
	renewer := &certs.Renewer{
		TLSDir:    install.TLSDir,
		WebDir:    install.WebDir,
		Wildcards: node.GetCluster().GetWildcardDomains(),
		Rank:      certs.Rank(node.GetName(), peers),
		Now:       time.Now,
		Logger:    logger,
	}
	switch args[0] {
	case "status":
		plans, err := renewer.Plan()
		if err != nil {
			return err
		}
		fmt.Printf("%s is number %d of %d in the renewal order\n", node.GetName(), renewer.Rank+1, len(peers)+1)
		keyState := "missing from the secrets, automatic renewal is off"
		if sec, err := secrets.Load(install.SecretsPath); err == nil {
			if encoded, ok := sec[acmeKeySecret]; ok {
				keyState = "unreadable"
				if key, err := certs.ParseAccountKey(encoded); err == nil {
					keyState = "ok"
					if thumbprint, _ := certs.Thumbprint(key); thumbprint != node.GetCluster().GetAcmeThumbprint() {
						keyState = "does not match acme_thumbprint in the cluster config"
					}
				}
			}
		}
		fmt.Printf("ACME account key: %s\n", keyState)
		for _, p := range plans {
			name := p.Host
			if p.Wildcard {
				name = "*." + p.Host
			}
			if p.Current == nil {
				fmt.Printf("%-32s no certificate; this node orders one from %s\n", name, p.RenewAt.UTC().Format("2006-01-02 15:04Z"))
				continue
			}
			if p.Wildcard && !p.Current.Wildcard {
				fmt.Printf("%-32s the current certificate covers only %s; this node orders the wildcard from %s\n", name, p.Host, p.RenewAt.UTC().Format("2006-01-02 15:04Z"))
				continue
			}
			fmt.Printf("%-32s expires %s (%d days); this node renews from %s\n", name, p.Current.NotAfter.UTC().Format("2006-01-02"), int(time.Until(p.Current.NotAfter).Hours()/24), p.RenewAt.UTC().Format("2006-01-02 15:04Z"))
		}
		return nil
	case "renew":
		sec, err := secrets.Load(install.SecretsPath)
		if err != nil {
			return err
		}
		encoded, ok := sec[acmeKeySecret]
		if !ok {
			logger.Info("no " + acmeKeySecret + " in the secrets, automatic renewal is off")
			return nil
		}
		key, err := certs.ParseAccountKey(encoded)
		if err != nil {
			return err
		}
		thumbprint, err := certs.Thumbprint(key)
		if err != nil {
			return err
		}
		if want := node.GetCluster().GetAcmeThumbprint(); thumbprint != want {
			return fmt.Errorf("the ACME account key has thumbprint %s but the challenge responder is configured for %s", thumbprint, want)
		}
		store := certStore()
		if err := applyChallenges(ctx, store); err != nil {
			logger.Warn("could not clear old DNS challenge records", "error", err)
		}
		issuer := certs.NewIssuer(key, *directory, logger)
		renewer.Issue = func(ctx context.Context, name string, wildcard bool) ([]byte, []byte, error) {
			if !wildcard {
				return issuer.Issue(ctx, name)
			}
			cluster, err := releaseCluster()
			if err != nil {
				return nil, nil, fmt.Errorf("a wildcard certificate needs the mesh to reach every node's DNS: %w", err)
			}
			servers := map[string]string{node.GetName(): node.GetIpv4()}
			for _, p := range node.GetMesh().GetPeers() {
				servers[p.GetName()] = p.GetEndpoint()
			}
			return issuer.IssueWildcard(ctx, name, &certs.DNSPublisher{
				Store: store,
				Reload: func(ctx context.Context) error {
					return passthrough(ctx, "systemctl", "reload", "warpstack-dnsd.service")
				},
				Client:  release.NewClient(),
				Peers:   cluster.Peers,
				Port:    cluster.Listen.Port(),
				Servers: servers,
				Lookup:  certs.LookupTXT,
				Wait:    4 * time.Minute,
				Poll:    5 * time.Second,
				Logger:  logger,
			})
		}
		renewed, err := renewer.Run(ctx, *force)
		if reloadErr := reloadHTTP(ctx, renewed); reloadErr != nil {
			return errors.Join(err, reloadErr)
		}
		return err
	}
	return usage
}

func desiredWorkloads() ([]drone.Workload, error) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return nil, err
	}
	if len(node.GetJobs()) == 0 {
		return nil, nil
	}
	sec, err := secrets.Load(install.SecretsPath)
	if err != nil {
		return nil, err
	}
	return drone.Plan(node, sec)
}

func runJobs(ctx context.Context, args []string) error {
	if len(args) != 1 || args[0] != "status" {
		return errors.New("usage: corticald jobs status")
	}
	want, err := desiredWorkloads()
	if err != nil {
		return err
	}
	var have []drone.Container
	if _, statErr := os.Stat(drone.Nerdctl); statErr == nil {
		if have, err = drone.List(ctx, drone.Exec); err != nil {
			return err
		}
	}
	if len(want) == 0 && len(have) == 0 {
		fmt.Println("no jobs are placed on this node")
		return nil
	}
	actual := make(map[string]drone.Container, len(have))
	for _, c := range have {
		actual[c.Name] = c
	}
	problems := 0
	for _, w := range want {
		c, ok := actual[w.Name]
		delete(actual, w.Name)
		switch {
		case !ok:
			problems++
			fmt.Printf("%-28s not created yet\n", w.Name)
		case c.Hash != w.Hash:
			problems++
			fmt.Printf("%-28s %-10s outdated, will be replaced   %s\n", w.Name, c.State, c.Image)
		default:
			if c.State != "running" {
				problems++
			}
			fmt.Printf("%-28s %-10s %s\n", w.Name, c.State, c.Image)
		}
	}
	for name, c := range actual {
		fmt.Printf("%-28s %-10s no longer placed here, will be removed\n", name, c.State)
	}
	if problems > 0 {
		return fmt.Errorf("%d of %d containers are not running their current spec; see nerdctl logs <name> and journalctl -u corticald", problems, len(want))
	}
	return nil
}

func releaseUsage() error {
	return errors.New("usage: corticald release <keygen|build|apply|apply-pending|promote|status|fingerprints|daemons> [flags]")
}

func runRelease(ctx context.Context, logger *slog.Logger, args []string) error {
	if len(args) == 0 {
		return releaseUsage()
	}
	dir := release.Dir(install.ReleaseDir)
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "fingerprints":
		return printFingerprints(ctx)
	case "daemons":
		showFingerprints()
		return nil
	case "keygen":
		out := fs.String("out", "", "file to write the private key to")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("release keygen needs --out")
		}
		private, public, err := release.GenerateKey()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(private + "\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Println(public)
		return nil
	case "pubkey":
		key := fs.String("key", "", "release private key file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		data, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		private, err := release.ParsePrivateKey(string(data))
		if err != nil {
			return err
		}
		fmt.Println(release.PublicOf(private))
		return nil
	case "build":
		var in release.Input
		fs.StringVar(&in.ClusterDir, "cluster", "", "cluster directory with cluster.txtpb, zones and www")
		fs.StringVar(&in.Secrets, "secrets", "", "secrets file")
		fs.StringVar(&in.Binary, "binary", "", "linux corticald binary to ship (optional)")
		key := fs.String("key", "", "release private key file")
		out := fs.String("out", "", "directory to write release.tar.gz and release.sig to")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if in.ClusterDir == "" || *key == "" || *out == "" {
			return errors.New("release build needs --cluster, --key and --out")
		}
		keyData, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		private, err := release.ParsePrivateKey(string(keyData))
		if err != nil {
			return err
		}
		clusterData, err := os.ReadFile(filepath.Join(in.ClusterDir, release.ConfigName))
		if err != nil {
			return err
		}
		cluster, err := config.ParseConfig(clusterData)
		if err != nil {
			return err
		}
		if !cluster.HasRelease() {
			return errors.New("the cluster config has no release section")
		}
		if !slices.Contains(config.ReleasePublicKeys(cluster.GetRelease()), release.PublicOf(private)) {
			return errors.New("the release key does not match any public_key in the cluster config")
		}
		if in.Secrets != "" {
			shipped, err := secrets.Load(in.Secrets)
			if err != nil {
				return err
			}
			for _, ref := range config.JobSecrets(cluster) {
				if _, ok := shipped[ref]; !ok {
					return fmt.Errorf("a job needs the secret %q, which is not in %s", ref, in.Secrets)
				}
			}
		}
		bundle := filepath.Join(*out, "release.tar.gz")
		f, err := os.OpenFile(bundle, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := release.Build(f, in); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		sum, size, err := release.HashFile(bundle)
		if err != nil {
			return err
		}
		m := release.Manifest{Version: time.Now().Unix(), SHA256: sum, Size: size}
		if err := os.WriteFile(filepath.Join(*out, "release.sig"), release.Sign(private, m), 0o600); err != nil {
			return err
		}
		fmt.Printf("%d\n", m.Version)
		return nil
	case "apply", "apply-pending":
		hold := fs.Bool("hold", false, "apply here but do not share with other nodes until promoted")
		now := fs.Bool("now", false, "apply a pending release without the random delay")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c, err := releaseCluster()
		if err != nil {
			return err
		}
		if err := dir.Prepare(); err != nil {
			return err
		}
		a := &release.Applier{Dir: dir, PublicKey: c.PublicKey, PublicKeys: c.PublicKeys, Installed: install.BinaryPath, Run: passthrough, Logger: logger, Now: time.Now}
		if args[0] == "apply-pending" {
			var delay time.Duration
			if !*now {
				delay = time.Duration(rand.Int64N(int64(time.Minute)))
			}
			return a.ApplyPending(ctx, delay)
		}
		if fs.NArg() != 2 {
			return errors.New("usage: corticald release apply [--hold] <release.tar.gz> <release.sig>")
		}
		m, err := a.Apply(ctx, fs.Arg(0), fs.Arg(1), *hold)
		if err != nil {
			return err
		}
		fmt.Printf("release %d applied on %s\n", m.Version, c.Name)
		return nil
	case "promote":
		state, err := dir.Promote()
		if err != nil {
			return err
		}
		fmt.Printf("release %d is now shared with the other nodes\n", state.Version)
		return nil
	case "status":
		wait := fs.Duration("wait", 0, "keep checking for this long until every node has this node's release")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		client := release.NewClient()
		deadline := time.Now().Add(*wait)
		for {
			c, err := releaseCluster()
			if err != nil {
				return err
			}
			state, err := dir.Load()
			if err != nil {
				return err
			}
			nodes := release.Collect(ctx, client, c.Peers, c.Listen.Port())
			var behind []string
			if !state.Shareable() {
				behind = append(behind, c.Name)
			}
			for _, n := range nodes {
				if n.Err != nil || n.Info.Version != state.Version || !n.Info.Healthy || n.Info.Held {
					behind = append(behind, n.Name)
				}
			}
			if len(behind) == 0 || !time.Now().Before(deadline) {
				describe := func(version int64, held, healthy bool, note string) string {
					switch {
					case !healthy:
						return fmt.Sprintf("%d UNHEALTHY %s", version, note)
					case held:
						return fmt.Sprintf("%d held", version)
					}
					return fmt.Sprintf("%d ok", version)
				}
				fmt.Printf("%-6s %s (this node)\n", c.Name, describe(state.Version, state.Held, state.Healthy, state.Note))
				for _, n := range nodes {
					if n.Err != nil {
						fmt.Printf("%-6s unreachable: %v\n", n.Name, n.Err)
						continue
					}
					fmt.Printf("%-6s %s\n", n.Name, describe(n.Info.Version, n.Info.Held, n.Info.Healthy, n.Info.Note))
				}
				if len(behind) > 0 {
					return fmt.Errorf("%d of %d nodes are not on release %d: %s", len(behind), len(nodes)+1, state.Version, strings.Join(behind, " "))
				}
				fmt.Printf("all %d nodes are on release %d\n", len(nodes)+1, state.Version)
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
	}
	return releaseUsage()
}

func serviceAddrs(name string) ([]netip.Addr, error) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, svc := range node.GetServices() {
		if svc.GetName() != name {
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

func localServiceProblems(ctx context.Context, targets []netip.Addr) []string {
	var problems []string
	zones, err := selfcheck.Zones(install.ZoneDir)
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, zone := range zones {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		if err := selfcheck.DNS(probe, "127.0.0.1:53", zone); err != nil {
			problems = append(problems, err.Error())
		}
		cancel()
	}
	sites, err := selfcheck.Sites(install.WebDir, install.TLSDir)
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, site := range sites {
		if err := selfcheck.HTTP(ctx, site, "127.0.0.1:80", "127.0.0.1:443", nil); err != nil {
			problems = append(problems, err.Error())
		}
	}
	var roughKey ed25519.PublicKey
	if sec, err := secrets.Load(install.SecretsPath); err == nil && sec[roughtime.SecretName] != "" {
		key, err := roughtime.ParseKey(sec[roughtime.SecretName])
		if err != nil {
			problems = append(problems, "roughtime: "+err.Error())
		} else {
			roughKey = key.Public().(ed25519.PublicKey)
		}
	}
	for _, a := range targets {
		if roughKey != nil {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err := roughtime.Query(rctx, netip.AddrPortFrom(a, roughtime.DefaultPort).String(), roughKey, roughtime.VersionRFC)
			cancel()
			if err != nil {
				problems = append(problems, fmt.Sprintf("roughtime on %s: %v", a, err))
			}
		}
		if _, err := ntpd.Query(ctx, netip.AddrPortFrom(a, ntpd.DefaultPort), 2*time.Second); err != nil {
			problems = append(problems, fmt.Sprintf("ntp on %s: %v", a, err))
		}
		if _, err := stund.Query(ctx, netip.AddrPortFrom(a, stund.DefaultPort), 2*time.Second); err != nil {
			problems = append(problems, fmt.Sprintf("stun on %s: %v", a, err))
		}
		if roughKey != nil {
			if err := checkNTS(ctx, a); err != nil {
				problems = append(problems, fmt.Sprintf("nts on %s: %v", a, err))
			}
		}
	}
	return problems
}

func selfcheckOnce(ctx context.Context) []string {
	var problems []string
	for _, unit := range install.ServiceUnits() {
		if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() != nil {
			problems = append(problems, unit+" is not active")
		}
	}
	targets, err := ntpAddrs()
	if err != nil {
		return append(problems, err.Error())
	}
	problems = append(problems, localServiceProblems(ctx, targets)...)
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return append(problems, err.Error())
	}
	if node.HasMesh() {
		_, meshProblems, err := mesh.Check(ctx, mesh.Exec, mesh.Device, node.GetMesh(), time.Now())
		if err != nil {
			problems = append(problems, "mesh: "+err.Error())
		}
		for _, p := range meshProblems {
			problems = append(problems, "mesh: "+p)
		}
	}
	return problems
}

func checkNTS(ctx context.Context, a netip.Addr) error {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:53")
	}}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	names, err := resolver.LookupAddr(lctx, a.String())
	cancel()
	if err != nil || len(names) == 0 {
		return nil
	}
	host := strings.TrimSuffix(names[0], ".")
	kctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ke, err := nts.Exchange(kctx, netip.AddrPortFrom(a, nts.DefaultKEPort).String(), &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	_, err = nts.Query(kctx, netip.AddrPortFrom(a, ntpd.DefaultPort).String(), ke)
	return err
}

func runSelfcheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	wait := fs.Duration("wait", 0, "keep checking for this long before failing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	deadline := time.Now().Add(*wait)
	for {
		problems := selfcheckOnce(ctx)
		if len(problems) == 0 {
			fmt.Println("selfcheck ok")
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("selfcheck failed: %s", strings.Join(problems, "; "))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func meshUsage() error {
	return errors.New("usage: corticald mesh <key|status|check> [--wait duration] [--peers n]")
}

func formatBytes(n uint64) string {
	const units = "KMGT"
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	value, unit := float64(n)/1024, 0
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %ciB", value, units[unit])
}

func runMesh(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return meshUsage()
	}
	if args[0] == "key" {
		_, public, err := mesh.ReadKey(install.MeshKeyPath)
		if err != nil {
			return err
		}
		fmt.Println(public)
		return nil
	}
	fs := flag.NewFlagSet("mesh "+args[0], flag.ContinueOnError)
	wait := fs.Duration("wait", 0, "keep checking for this long before failing")
	peers := fs.Int("peers", -1, "fail unless exactly this many peers are configured")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	load := func() (*warpstackv1.NodeMesh, error) {
		node, err := config.Load(install.NodeConfigPath)
		if err != nil {
			return nil, err
		}
		if !node.HasMesh() {
			return nil, errors.New("the mesh is not configured on this node")
		}
		return node.GetMesh(), nil
	}
	switch args[0] {
	case "status":
		m, err := load()
		if err != nil {
			return err
		}
		status, err := mesh.Status(ctx, mesh.Exec, mesh.Device, m)
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s  port %d  %d peers\n", mesh.Device, m.GetAddress(), m.GetPort(), len(m.GetPeers()))
		now := time.Now()
		for _, p := range status {
			shake := "never"
			if !p.Handshake.IsZero() {
				shake = now.Sub(p.Handshake).Round(time.Second).String() + " ago"
			}
			fmt.Printf("%-6s %-39s %-22s handshake %-12s rx %-10s tx %s\n", p.Name, p.Address, p.Endpoint, shake, formatBytes(p.Received), formatBytes(p.Sent))
		}
		return nil
	case "check":
		deadline := time.Now().Add(*wait)
		for {
			var problems []string
			m, err := load()
			if err == nil {
				if *peers >= 0 && len(m.GetPeers()) != *peers {
					problems = []string{fmt.Sprintf("node config has %d peers, want %d", len(m.GetPeers()), *peers)}
				} else {
					_, problems, err = mesh.Check(ctx, mesh.Exec, mesh.Device, m, time.Now())
				}
			}
			if err == nil && len(problems) == 0 {
				fmt.Printf("mesh ok: %d peers reachable from %s\n", len(m.GetPeers()), m.GetAddress())
				return nil
			}
			if !time.Now().Before(deadline) {
				if err != nil {
					return err
				}
				return fmt.Errorf("mesh check failed: %s", strings.Join(problems, "; "))
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
	}
	return meshUsage()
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

	var bgp *netd.Netd
	health := sickbay.New(func(ctx context.Context) error {
		probe, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		targets, err := serviceAddrs("ntp")
		if err != nil {
			return err
		}
		if problems := localServiceProblems(probe, targets); len(problems) > 0 {
			return errors.New(strings.Join(problems, "; "))
		}
		return nil
	}, 5*time.Second, 3, func() {
		if bgp != nil {
			bgp.Wake()
		}
	}, logger)
	addresses := addrs.New("lo", func() ([]netip.Addr, []netip.Prefix, error) {
		return service, managed, nil
	}, 15*time.Second, logger)
	bgp = netd.New(speaker, func() (netd.Desired, error) {
		return netd.Plan(node, password, health.Healthy())
	}, 5*time.Second, logger)
	tunnels := mesh.New(mesh.Device, install.MeshKeyPath, func() (*warpstackv1.NodeMesh, error) {
		current, err := config.Load(install.NodeConfigPath)
		if err != nil {
			return nil, err
		}
		if !current.HasMesh() {
			return nil, nil
		}
		return current.GetMesh(), nil
	}, 15*time.Second, logger)

	opts := supervisor.Options{
		MinBackoff:        time.Second,
		MaxBackoff:        30 * time.Second,
		StableBackoff:     time.Minute,
		BackoffMultiplier: 2,
	}
	s, err := supervisor.New([]supervisor.Spec{
		{Subsystem: addresses, Options: opts},
		{Subsystem: conntrack.New([]uint16{53, 123, roughtime.DefaultPort, roughtime.RFCPort, stund.DefaultPort}, 15*time.Second, logger), Options: opts},
		{Subsystem: health, Options: opts},
		{Subsystem: bgp, Options: opts},
		{Subsystem: tunnels, Options: opts},
		{Subsystem: drone.New(desiredWorkloads, 15*time.Second, logger), Options: opts},
		{Subsystem: newExporter(logger, speaker, health.Healthy), Options: opts},
	})
	if err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return s.Run(ctx)
}

func runSysupdate(ctx context.Context, logger *slog.Logger, args []string) error {
	usage := errors.New("usage: corticald sysupdate <run|status> [--dry-run] [--force]")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("sysupdate "+args[0], flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "check schedule and health gate without upgrading or rebooting")
	force := fs.Bool("force", false, "ignore the weekly slot and already-done check")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	var peers []string
	for _, p := range node.GetMesh().GetPeers() {
		peers = append(peers, p.GetName())
	}
	updater := &sysupdate.Updater{
		StatePath: install.SysupdateStatePath,
		MaxDown:   sysupdate.DefaultMaxDown,
		DrainWait: sysupdate.DefaultDrainWait,
		Logger:    logger,
	}
	if node.HasMesh() && len(peers) > 0 {
		nodeMesh := node.GetMesh()
		updater.MeshCheck = func(ctx context.Context, now time.Time) (int, []string, error) {
			ps, problems, err := mesh.Check(ctx, mesh.Exec, mesh.Device, nodeMesh, now)
			return len(ps), problems, err
		}
	}
	switch args[0] {
	case "run":
		return updater.Run(ctx, node.GetName(), peers, sysupdate.Options{DryRun: *dryRun, Force: *force})
	case "status":
		rep := updater.Status(ctx, node.GetName(), peers)
		fmt.Printf("node:          %s (slot %d/%d)\n", rep.Node, rep.Slot, rep.Total)
		fmt.Printf("week:          %s (done: %v)\n", rep.Week, rep.DoneThisWeek)
		fmt.Printf("window (UTC):  %s -> %s (in window: %v)\n",
			rep.WindowStart.Format("Mon 2006-01-02 15:04"),
			rep.WindowEnd.Format("Mon 2006-01-02 15:04"),
			rep.InWindow)
		fmt.Printf("uptime:        %s\n", rep.Uptime.Round(time.Minute))
		fmt.Printf("reboot needed: %v", rep.NeedsReboot)
		if rep.RebootReason != "" {
			fmt.Printf(" (%s)", rep.RebootReason)
		}
		fmt.Println()
		if rep.MeshErr != nil {
			fmt.Printf("mesh gate:     ERROR (%v)\n", rep.MeshErr)
		} else {
			fmt.Printf("mesh gate:     %d/%d peers up (%d down, max %d allowed including self)\n",
				rep.PeersTotal-rep.PeersDown, rep.PeersTotal, rep.PeersDown, updater.MaxDown)
			for _, p := range rep.DownProblems {
				fmt.Printf("  down: %s\n", p)
			}
		}
		if !rep.State.LastUpgrade.IsZero() {
			fmt.Printf("last upgrade:  %s\n", rep.State.LastUpgrade.Format(time.RFC3339))
		}
		if !rep.State.LastReboot.IsZero() {
			fmt.Printf("last reboot:   %s\n", rep.State.LastReboot.Format(time.RFC3339))
		}
		return nil
	default:
		return usage
	}
}
