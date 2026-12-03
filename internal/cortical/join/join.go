package join

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/corvad/warpstack/internal/cortical/certs"
	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/dnsd"
	"github.com/corvad/warpstack/internal/cortical/drone"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/mesh"
	"github.com/corvad/warpstack/internal/cortical/secrets"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

type Options struct {
	Config   string
	Provider string
	Zones    string
	WWW      string
	TLS      string
	Mesh     string
	Prints   map[string]string
}

func FromBundle(dir string) (Options, io.ReadCloser, error) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return Options{}, nil, fmt.Errorf("a release can only be applied to a node that was joined before: %w", err)
	}
	opts := Options{
		Config:   filepath.Join(dir, "cluster.txtpb"),
		Provider: node.GetProvider(),
		Zones:    filepath.Join(dir, "zones"),
		WWW:      filepath.Join(dir, "www"),
	}
	if _, err := os.Stat(filepath.Join(dir, "tls")); err == nil {
		opts.TLS = filepath.Join(dir, "tls")
	}
	if _, err := os.Stat(filepath.Join(dir, "mesh.local")); err == nil {
		opts.Mesh = filepath.Join(dir, "mesh.local")
	}
	secretsPath := filepath.Join(dir, "secrets")
	if _, err := os.Stat(secretsPath); errors.Is(err, os.ErrNotExist) {
		secretsPath = install.SecretsPath
	}
	secretsFile, err := os.Open(secretsPath)
	if err != nil {
		return Options{}, nil, fmt.Errorf("release has no secrets and %s is unavailable: %w", install.SecretsPath, err)
	}
	return opts, secretsFile, nil
}

func readConfig(ctx context.Context, source string) ([]byte, error) {
	if !strings.HasPrefix(source, "https://") {
		return os.ReadFile(source)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", source, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func copyZones(src, dst string) error {
	if _, err := dnsd.LoadDir(src); err != nil {
		return fmt.Errorf("zones in %s are not valid: %w", src, err)
	}
	old, err := filepath.Glob(filepath.Join(dst, "*.zone"))
	if err != nil {
		return err
	}
	for _, path := range old {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove old zone: %w", err)
		}
	}
	files, err := filepath.Glob(filepath.Join(src, "*.zone"))
	if err != nil {
		return err
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read zone: %w", err)
		}
		if err := os.WriteFile(filepath.Join(dst, filepath.Base(path)), data, 0o644); err != nil {
			return fmt.Errorf("write zone: %w", err)
		}
	}
	return nil
}

func planMesh(cfg *warpstackv1.Mesh, name, inventory string, old *warpstackv1.NodeConfig, keyPath string) (*warpstackv1.NodeMesh, error) {
	_, public, err := mesh.LoadOrCreateKey(keyPath)
	if err != nil {
		return nil, err
	}
	var members []mesh.Member
	if inventory != "" {
		data, err := os.ReadFile(inventory)
		if err != nil {
			return nil, fmt.Errorf("read mesh inventory: %w", err)
		}
		if members, err = mesh.ParseInventory(data); err != nil {
			return nil, err
		}
	} else {
		for _, p := range old.GetMesh().GetPeers() {
			endpoint, err := netip.ParseAddr(p.GetEndpoint())
			if err != nil {
				return nil, fmt.Errorf("existing mesh peer %s: endpoint %q: %w", p.GetName(), p.GetEndpoint(), err)
			}
			members = append(members, mesh.Member{Name: p.GetName(), Endpoint: endpoint, PublicKey: p.GetPublicKey()})
		}
	}
	return mesh.Plan(cfg, name, public, members)
}

func sameExceptMesh(a, b *warpstackv1.NodeConfig) bool {
	if a == nil || b == nil {
		return false
	}
	x := proto.Clone(a).(*warpstackv1.NodeConfig)
	y := proto.Clone(b).(*warpstackv1.NodeConfig)
	for _, n := range []*warpstackv1.NodeConfig{x, y} {
		n.ClearMesh()
		n.ClearContainers()
		n.SetJobs(nil)
		if n.HasCluster() {
			n.GetCluster().SetSshAuthorizedKeys(nil)
		}
	}
	return proto.Equal(x, y)
}

func collectSSHKeys(inline []string, sec secrets.Secrets) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	add := func(src, raw string) error {
		line := strings.TrimSpace(raw)
		if line == "" {
			return nil
		}
		if !config.ValidSSHAuthorizedKey(line) {
			return fmt.Errorf("%s: invalid SSH authorized_keys entry", src)
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
		return nil
	}
	for _, k := range inline {
		if err := add("cluster.ssh_authorized_keys", k); err != nil {
			return nil, err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sec)) {
		if name == "ssh_key" || strings.HasPrefix(name, "ssh_key_") {
			if err := add("secret "+name, sec[name]); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func missingJobSecrets(node *warpstackv1.NodeConfig, sec secrets.Secrets) error {
	for _, job := range node.GetJobs() {
		for _, c := range job.GetSpec().GetContainers() {
			for _, e := range c.GetEnv() {
				if !e.HasSecretRef() {
					continue
				}
				if _, ok := sec[e.GetSecretRef()]; !ok {
					return fmt.Errorf("job %s container %s: secret %q is not in the secrets", job.GetId(), c.GetName(), e.GetSecretRef())
				}
			}
		}
	}
	return nil
}

func Run(ctx context.Context, opts Options, secretsIn io.Reader) error {
	if os.Geteuid() != 0 {
		return errors.New("join must run as root")
	}
	if opts.Config == "" || opts.Provider == "" || opts.Zones == "" {
		return errors.New("join needs --config, --provider and --zones")
	}

	data, err := readConfig(ctx, opts.Config)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	cluster, err := config.ParseConfig(data)
	if err != nil {
		return err
	}
	sec, err := secrets.Parse(secretsIn)
	if err != nil {
		return err
	}

	var exclude []netip.Prefix
	for _, s := range cluster.GetCluster().GetAnnounce() {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("announce %q: %w", s, err)
		}
		exclude = append(exclude, p)
	}
	discovered, err := config.Discover(exclude)
	if err != nil {
		return err
	}
	node, err := config.FromCluster(cluster, opts.Provider, discovered)
	if err != nil {
		return err
	}
	if _, err := sec.Get(node.GetBgpPasswordSecret()); err != nil {
		return fmt.Errorf("provider %q: %w", opts.Provider, err)
	}
	if err := missingJobSecrets(node, sec); err != nil {
		return err
	}

	var neighbors []netip.Addr
	for _, n := range node.GetNeighbors() {
		addr, err := netip.ParseAddr(n.GetAddress())
		if err != nil {
			return fmt.Errorf("neighbor %q: %w", n.GetAddress(), err)
		}
		neighbors = append(neighbors, addr)
	}

	if err := install.Dirs(); err != nil {
		return err
	}
	changes := install.Changes{Prints: opts.Prints}
	oldNode, nodeErr := config.Load(install.NodeConfigPath)
	oldSecrets, secretsErr := secrets.Load(install.SecretsPath)
	var meshPeers []netip.Addr
	if cluster.HasMesh() {
		if nodeErr != nil {
			oldNode = nil
		}
		planned, err := planMesh(cluster.GetMesh(), node.GetName(), opts.Mesh, oldNode, install.MeshKeyPath)
		if err != nil {
			return err
		}
		node.SetMesh(planned)
		meshAddrs := map[string]string{node.GetName(): planned.GetAddress()}
		for _, p := range planned.GetPeers() {
			meshAddrs[p.GetName()] = p.GetAddress()
		}
		node.SetJobEndpoints(config.JobEndpoints(cluster, meshAddrs))
		for _, p := range planned.GetPeers() {
			addr, err := netip.ParseAddr(p.GetEndpoint())
			if err != nil {
				return fmt.Errorf("mesh peer %s: endpoint %q: %w", p.GetName(), p.GetEndpoint(), err)
			}
			meshPeers = append(meshPeers, addr)
		}
	}
	changes.Config = nodeErr != nil || secretsErr != nil || !sameExceptMesh(oldNode, node) || !maps.Equal(oldSecrets, sec)
	zonesBefore, err := treeDigest(install.ZoneDir)
	if err != nil {
		return err
	}
	webBefore, err := treeDigest(install.WebDir, install.TLSDir)
	if err != nil {
		return err
	}
	if err := config.Save(install.NodeConfigPath, node); err != nil {
		return err
	}
	if err := secrets.Save(install.SecretsPath, sec); err != nil {
		return err
	}
	sshKeys, err := collectSSHKeys(cluster.GetCluster().GetSshAuthorizedKeys(), sec)
	if err != nil {
		return err
	}
	if err := install.AuthorizedKeys(sshKeys); err != nil {
		return err
	}
	if err := copyZones(opts.Zones, install.ZoneDir); err != nil {
		return err
	}
	_, staleErr := os.Stat(install.WebDir + oldSuffix)
	webSwapped := staleErr == nil
	if opts.WWW != "" {
		var external []string
		for _, ws := range cluster.GetWebSites() {
			external = append(external, ws.GetHost())
		}
		swapped, err := installWeb(opts.WWW, install.WebDir, external...)
		if err != nil {
			return err
		}
		webSwapped = webSwapped || swapped
	}
	if opts.TLS != "" {
		if err := installTLS(opts.TLS, install.TLSDir, time.Now()); err != nil {
			return err
		}
	}
	if opts.WWW != "" {
		served, err := certs.Names(install.WebDir, cluster.GetCluster().GetWildcardDomains())
		if err != nil {
			return err
		}
		if err := certs.Prune(install.TLSDir, served); err != nil {
			return fmt.Errorf("remove certificates of removed sites: %w", err)
		}
	}
	zonesAfter, err := treeDigest(install.ZoneDir)
	if err != nil {
		return err
	}
	webAfter, err := treeDigest(install.WebDir, install.TLSDir)
	if err != nil {
		return err
	}
	changes.Zones = zonesBefore != zonesAfter
	changes.Web = webSwapped || webBefore != webAfter
	if changes.Binary, err = install.Binary(); err != nil {
		return err
	}
	if err := install.Firewalld(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: this node has no host firewall: %v\n", err)
	}
	if node.HasMesh() {
		if err := install.WireGuard(); err != nil {
			return err
		}
		inside := []uint32{config.DefaultMetricsPort}
		if node.HasRelease() {
			inside = append(inside, node.GetRelease().GetPort())
		}
		if err := install.MeshFirewall(mesh.Device, node.GetMesh().GetPort(), meshPeers, inside); err != nil {
			return err
		}
		if len(node.GetJobs()) > 0 {
			overMesh := append(config.JobPorts(cluster), config.DefaultMetricsPort)
			slices.Sort(overMesh)
			if err := install.JobsFirewall(drone.Bridge, []uint32{443, config.DefaultMetricsPort}, overMesh); err != nil {
				return err
			}
		}
	}
	if err := install.Firewall(neighbors); err != nil {
		return err
	}
	if len(node.GetJobs()) > 0 {
		if err := install.Containers(node.GetContainers().GetGvisorRelease(), node.GetContainers().GetGvisorSha512()); err != nil {
			return err
		}
	}
	if err := install.Journal(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: logs will not survive a reboot: %v\n", err)
	}
	if err := install.Chrony(node.GetTimeServers()); err != nil {
		return err
	}
	if err := install.Units(changes); err != nil {
		return err
	}
	if err := os.RemoveAll(install.WebDir + oldSuffix); err != nil {
		return fmt.Errorf("remove the previous site tree: %w", err)
	}
	fmt.Printf("joined as %s (%s): ipv4 %s ipv6 %s\n", node.GetName(), opts.Provider, node.GetIpv4(), node.GetIpv6())
	if node.HasMesh() {
		fmt.Printf("mesh address %s with %d peers\n", node.GetMesh().GetAddress(), len(node.GetMesh().GetPeers()))
	}
	return nil
}
