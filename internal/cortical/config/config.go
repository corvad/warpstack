package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/prototext"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func ParseConfig(data []byte) (*warpstackv1.ClusterConfig, error) {
	c := &warpstackv1.ClusterConfig{}
	if err := prototext.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := Validate(c); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	return c, nil
}

func Validate(c *warpstackv1.ClusterConfig) error {
	if c == nil {
		return errors.New("config is nil")
	}
	if !c.HasCluster() {
		return errors.New("cluster section is missing")
	}
	prefixes, err := validateCluster(c.GetCluster())
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	if err := validateServices(c.GetServices(), prefixes); err != nil {
		return err
	}
	if err := validateProviders(c.GetProviders()); err != nil {
		return err
	}
	if err := validateSites(c.GetSites()); err != nil {
		return err
	}
	if err := validateTimeSources(c.GetTimeSources()); err != nil {
		return err
	}
	if err := validateMesh(c); err != nil {
		return err
	}
	if err := validateRelease(c); err != nil {
		return err
	}
	if err := validateWebSites(c); err != nil {
		return err
	}
	return validateJobs(c)
}

func validateCluster(c *warpstackv1.Cluster) ([]netip.Prefix, error) {
	if c.GetAsn() == 0 {
		return nil, errors.New("asn is missing or zero")
	}
	announce := c.GetAnnounce()
	if len(announce) == 0 {
		return nil, errors.New("announce is empty")
	}
	prefixes := make([]netip.Prefix, 0, len(announce))
	seen := make(map[netip.Prefix]bool, len(announce))
	for _, s := range announce {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("announce %q: %w", s, err)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("announce %q: host bits set, want %s", s, p.Masked())
		}
		if seen[p] {
			return nil, fmt.Errorf("announce %q: duplicate", s)
		}
		seen[p] = true
		prefixes = append(prefixes, p)
	}
	if t := c.GetAcmeThumbprint(); t != "" && !validThumbprint(t) {
		return nil, fmt.Errorf("acme_thumbprint %q: want the base64url SHA-256 thumbprint of the ACME account key", t)
	}
	for i, d := range c.GetWildcardDomains() {
		if _, err := netip.ParseAddr(d); err == nil || !validHostname(d) || slices.Index(c.GetWildcardDomains(), d) != i {
			return nil, fmt.Errorf("wildcard_domains: %q must be a lowercase domain name, listed once", d)
		}
	}
	seenKeys := make(map[string]bool, len(c.GetSshAuthorizedKeys()))
	for _, k := range c.GetSshAuthorizedKeys() {
		line := strings.TrimSpace(k)
		if !ValidSSHAuthorizedKey(line) {
			return nil, fmt.Errorf("ssh_authorized_keys: %q is not a valid SSH authorized_keys entry", k)
		}
		if seenKeys[line] {
			return nil, fmt.Errorf("ssh_authorized_keys: duplicate entry")
		}
		seenKeys[line] = true
	}
	return prefixes, nil
}

func ValidSSHAuthorizedKey(line string) bool {
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return false
	}
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		switch fields[i] {
		case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
			"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
			raw, err := base64.StdEncoding.DecodeString(fields[i+1])
			return err == nil && len(raw) >= 16
		}
	}
	return false
}

func validThumbprint(s string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == sha256.Size
}

func validateServices(services []*warpstackv1.Service, prefixes []netip.Prefix) error {
	names := make(map[string]bool, len(services))
	used := make(map[netip.Addr]string)
	for _, s := range services {
		name := s.GetName()
		if name == "" {
			return errors.New("service: name is missing")
		}
		if names[name] {
			return fmt.Errorf("service %q: duplicate name", name)
		}
		names[name] = true
		if len(s.GetAddresses()) == 0 {
			return fmt.Errorf("service %q: no addresses", name)
		}
		for _, a := range s.GetAddresses() {
			addr, err := netip.ParseAddr(a)
			if err != nil {
				return fmt.Errorf("service %q: address %q: %w", name, a, err)
			}
			if !containsAddr(prefixes, addr) {
				return fmt.Errorf("service %q: address %q is outside all announced prefixes", name, a)
			}
			if other, ok := used[addr]; ok {
				return fmt.Errorf("service %q: address %q already used by service %q", name, a, other)
			}
			used[addr] = name
		}
	}
	return nil
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func validateProviders(providers []*warpstackv1.Provider) error {
	if len(providers) == 0 {
		return errors.New("no providers defined")
	}
	names := make(map[string]bool, len(providers))
	for _, p := range providers {
		name := p.GetName()
		if name == "" {
			return errors.New("provider: name is missing")
		}
		if names[name] {
			return fmt.Errorf("provider %q: duplicate name", name)
		}
		names[name] = true
		if len(p.GetNeighbors()) == 0 {
			return fmt.Errorf("provider %q: no neighbors", name)
		}
		seen := make(map[netip.Addr]bool, len(p.GetNeighbors()))
		for _, n := range p.GetNeighbors() {
			addr, err := netip.ParseAddr(n.GetAddress())
			if err != nil {
				return fmt.Errorf("provider %q: neighbor %q: %w", name, n.GetAddress(), err)
			}
			if seen[addr] {
				return fmt.Errorf("provider %q: neighbor %q: duplicate", name, n.GetAddress())
			}
			seen[addr] = true
			if n.GetAsn() == 0 {
				return fmt.Errorf("provider %q: neighbor %q: asn is missing or zero", name, n.GetAddress())
			}
			if n.GetMultihop() > 255 {
				return fmt.Errorf("provider %q: neighbor %q: multihop %d exceeds 255", name, n.GetAddress(), n.GetMultihop())
			}
		}
	}
	return nil
}

func validateSites(sites []*warpstackv1.Site) error {
	names := make(map[string]bool, len(sites))
	for _, s := range sites {
		name := s.GetName()
		if name == "" {
			return errors.New("site: name is missing")
		}
		if names[name] {
			return fmt.Errorf("site %q: duplicate name", name)
		}
		names[name] = true
		if _, err := ParseCommunities(s.GetCommunities()); err != nil {
			return fmt.Errorf("site %q: %w", name, err)
		}
	}
	return nil
}

func validateTimeSources(groups []*warpstackv1.TimeSources) error {
	sites := make(map[string]bool)
	fallback := false
	for _, g := range groups {
		label := "default time_sources"
		if len(g.GetSites()) > 0 {
			label = fmt.Sprintf("time_sources for %s", strings.Join(g.GetSites(), ", "))
		} else if fallback {
			return errors.New("time_sources: more than one group without sites")
		} else {
			fallback = true
		}
		for _, s := range g.GetSites() {
			if s == "" {
				return errors.New("time_sources: empty site name")
			}
			if sites[s] {
				return fmt.Errorf("time_sources: site %q is in more than one group", s)
			}
			sites[s] = true
		}
		if len(g.GetServers()) == 0 {
			return fmt.Errorf("%s: no servers", label)
		}
		seen := make(map[string]bool, len(g.GetServers()))
		for _, s := range g.GetServers() {
			if !validTimeServer(s) {
				return fmt.Errorf("%s: server %q is not a hostname or address", label, s)
			}
			if seen[s] {
				return fmt.Errorf("%s: server %q: duplicate", label, s)
			}
			seen[s] = true
		}
	}
	return nil
}

func validTimeServer(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return validHostname(s)
}

func validHostname(s string) bool {
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func TimeServers(c *warpstackv1.ClusterConfig, site string) []string {
	var fallback []string
	for _, g := range c.GetTimeSources() {
		if len(g.GetSites()) == 0 {
			fallback = g.GetServers()
			continue
		}
		for _, s := range g.GetSites() {
			if s == site {
				return g.GetServers()
			}
		}
	}
	return fallback
}

const MeshPrefixBits = 48

func validateMesh(c *warpstackv1.ClusterConfig) error {
	if !c.HasMesh() {
		return nil
	}
	m := c.GetMesh()
	prefix, err := netip.ParsePrefix(m.GetPrefix())
	if err != nil {
		return fmt.Errorf("mesh: prefix %q: %w", m.GetPrefix(), err)
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != MeshPrefixBits || prefix != prefix.Masked() {
		return fmt.Errorf("mesh: prefix %q must be an IPv6 /%d", m.GetPrefix(), MeshPrefixBits)
	}
	for _, s := range c.GetCluster().GetAnnounce() {
		announced, err := netip.ParsePrefix(s)
		if err == nil && announced.Overlaps(prefix) {
			return fmt.Errorf("mesh: prefix %s overlaps the announced prefix %s", prefix, announced)
		}
	}
	if m.GetPort() > 65535 {
		return fmt.Errorf("mesh: port %d is out of range", m.GetPort())
	}
	return nil
}

const (
	DefaultReleasePort = 7400
	DefaultMetricsPort = 7401
)

func ReleasePublicKeys(r *warpstackv1.Release) []string {
	if r == nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(r.GetPublicKey())
	for _, k := range r.GetPublicKeys() {
		add(k)
	}
	return out
}

func validateRelease(c *warpstackv1.ClusterConfig) error {
	if !c.HasRelease() {
		return nil
	}
	if !c.HasMesh() {
		return errors.New("release: needs a mesh section, releases travel over the mesh")
	}
	r := c.GetRelease()
	keys := ReleasePublicKeys(r)
	if len(keys) == 0 {
		return errors.New("release: public_key must be a base64 Ed25519 public key")
	}
	for _, k := range keys {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return errors.New("release: public_key must be a base64 Ed25519 public key")
		}
	}
	if r.GetPort() > 65535 {
		return fmt.Errorf("release: port %d is out of range", r.GetPort())
	}
	return nil
}

func validateWebSites(c *warpstackv1.ClusterConfig) error {
	seen := make(map[string]bool, len(c.GetWebSites()))
	for _, ws := range c.GetWebSites() {
		host := ws.GetHost()
		if host == "" || host != strings.ToLower(host) || strings.ContainsAny(host, "/\\ ") || !validTimeServer(host) {
			return fmt.Errorf("web_sites: invalid host %q", host)
		}
		if seen[host] {
			return fmt.Errorf("web_sites: duplicate host %q", host)
		}
		seen[host] = true
		if len(ws.GetPublicKeys()) == 0 {
			return fmt.Errorf("web_sites %q: at least one Ed25519 public_key is required", host)
		}
		for _, k := range ws.GetPublicKeys() {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return fmt.Errorf("web_sites %q: public_key must be a base64 Ed25519 public key", host)
			}
		}
	}
	return nil
}

const (
	DefaultGVisorRelease = "20261116.0"
	DefaultJobMemory     = 128 << 20
	MaxJobFile           = 64 << 10
	DefaultJobCPUMilli   = 250
	maxJobName           = 40
)

var reservedHostPorts = map[uint32]string{22: "ssh", 53: "dns", 80: "http", 123: "ntp", 179: "bgp", 443: "https", DefaultMetricsPort: "metrics"}

func validJobName(s string) bool {
	if s == "" || len(s) > maxJobName || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func validGVisorRelease(s string) bool {
	date, point, _ := strings.Cut(s, ".")
	if len(date) != 8 {
		return false
	}
	for _, c := range date + point {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func validateContainer(job string, c *warpstackv1.Container, ports map[uint32]string) error {
	where := fmt.Sprintf("job %q container %q", job, c.GetName())
	if !validJobName(c.GetName()) {
		return fmt.Errorf("job %q: container name %q must be lowercase letters, digits and dashes", job, c.GetName())
	}
	image := c.GetImage()
	if image == "" || strings.HasPrefix(image, "-") || strings.ContainsAny(image, " \t\n") {
		return fmt.Errorf("%s: image %q is not an image reference", where, image)
	}
	own := make(map[uint32]bool)
	for _, p := range c.GetPorts() {
		port := p.GetPort()
		if port == 0 || port > 65535 {
			return fmt.Errorf("%s: port %d is out of range", where, port)
		}
		if name, reserved := reservedHostPorts[port]; reserved {
			return fmt.Errorf("%s: port %d is reserved for %s on every node", where, port, name)
		}
		if p.GetProtocol() != warpstackv1.Protocol_PROTOCOL_TCP && p.GetProtocol() != warpstackv1.Protocol_PROTOCOL_UDP {
			return fmt.Errorf("%s: port %d needs protocol PROTOCOL_TCP or PROTOCOL_UDP", where, port)
		}
		if other, taken := ports[port]; taken {
			return fmt.Errorf("%s: port %d is already published by %s", where, port, other)
		}
		ports[port] = where
		own[port] = true
	}
	env := make(map[string]bool)
	for _, e := range c.GetEnv() {
		if !validEnvName(e.GetName()) {
			return fmt.Errorf("%s: environment variable name %q is not valid", where, e.GetName())
		}
		if env[e.GetName()] {
			return fmt.Errorf("%s: environment variable %q is set twice", where, e.GetName())
		}
		env[e.GetName()] = true
		if e.HasSecretRef() && e.GetSecretRef() == "" {
			return fmt.Errorf("%s: environment variable %q has an empty secret_ref", where, e.GetName())
		}
	}
	targets := make(map[string]bool)
	for _, m := range c.GetMounts() {
		if !validJobName(m.GetSource()) {
			return fmt.Errorf("%s: mount source %q must be a volume name of lowercase letters, digits and dashes, not a host path", where, m.GetSource())
		}
		if !strings.HasPrefix(m.GetTarget(), "/") || strings.ContainsAny(m.GetTarget(), ":, \t\n") || targets[m.GetTarget()] {
			return fmt.Errorf("%s: mount target %q must be a unique absolute path", where, m.GetTarget())
		}
		targets[m.GetTarget()] = true
	}
	for _, f := range c.GetFiles() {
		p := f.GetPath()
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" || strings.ContainsAny(p, ":, \t\n") || targets[p] {
			return fmt.Errorf("%s: file path %q must be a unique, clean absolute path", where, p)
		}
		if len(f.GetContent()) > MaxJobFile {
			return fmt.Errorf("%s: file %s is larger than %d bytes", where, p, MaxJobFile)
		}
		targets[p] = true
	}
	if c.HasHealth() {
		h := c.GetHealth()
		var port uint32
		switch {
		case h.HasHttp():
			port = h.GetHttp().GetPort()
			if !strings.HasPrefix(h.GetHttp().GetPath(), "/") {
				return fmt.Errorf("%s: health check path %q must start with /", where, h.GetHttp().GetPath())
			}
		case h.HasTcp():
			port = h.GetTcp().GetPort()
		default:
			return fmt.Errorf("%s: health check has no probe", where)
		}
		if !own[port] {
			return fmt.Errorf("%s: health check port %d is not one of the container's ports", where, port)
		}
	}
	return nil
}

func validateJobs(c *warpstackv1.ClusterConfig) error {
	if c.HasContainers() {
		k := c.GetContainers()
		if r := k.GetGvisorRelease(); r != "" && !validGVisorRelease(r) {
			return fmt.Errorf("containers: gvisor_release %q must be a dated release such as %s", r, DefaultGVisorRelease)
		}
		if h := k.GetGvisorSha512(); h != "" && len(h) != 128 {
			return errors.New("containers: gvisor_sha512 must be 128 hex characters")
		}
	}
	if len(c.GetJobs()) > 0 && !c.HasMesh() {
		return errors.New("jobs: need a mesh section, job ports are published on the mesh")
	}
	var release uint32
	if c.HasRelease() {
		if release = c.GetRelease().GetPort(); release == 0 {
			release = DefaultReleasePort
		}
	}
	jobs := make(map[string]map[uint32]string)
	for _, j := range c.GetJobs() {
		id := j.GetId()
		if !validJobName(id) {
			return fmt.Errorf("job id %q must be lowercase letters, digits and dashes", id)
		}
		if _, dup := jobs[id]; dup {
			return fmt.Errorf("job %q is defined twice", id)
		}
		if len(j.GetSpec().GetContainers()) == 0 {
			return fmt.Errorf("job %q has no containers", id)
		}
		ports := make(map[uint32]string)
		names := make(map[string]bool)
		for _, ctr := range j.GetSpec().GetContainers() {
			if names[ctr.GetName()] {
				return fmt.Errorf("job %q: container %q is defined twice", id, ctr.GetName())
			}
			names[ctr.GetName()] = true
			if err := validateContainer(id, ctr, ports); err != nil {
				return err
			}
			if where, clash := ports[release]; clash {
				return fmt.Errorf("%s: port %d is reserved for release gossip on every node", where, release)
			}
		}
		jobs[id] = ports
	}
	placed := make(map[string]bool)
	onNode := make(map[string]map[uint32]string)
	for _, p := range c.GetPlacements() {
		id := p.GetJobId()
		ports, ok := jobs[id]
		if !ok {
			return fmt.Errorf("placement: job %q is not defined", id)
		}
		if placed[id] {
			return fmt.Errorf("placement: job %q is placed twice", id)
		}
		placed[id] = true
		if len(p.GetNodes()) == 0 {
			return fmt.Errorf("placement: job %q names no nodes", id)
		}
		seen := make(map[string]bool)
		for _, n := range p.GetNodes() {
			if !validJobName(n) || seen[n] {
				return fmt.Errorf("placement: job %q has a bad or repeated node name %q", id, n)
			}
			seen[n] = true
			if onNode[n] == nil {
				onNode[n] = make(map[uint32]string)
			}
			for port, owner := range ports {
				if other, taken := onNode[n][port]; taken {
					return fmt.Errorf("placement: on node %s, port %d is published by both %s and %s", n, port, other, owner)
				}
				onNode[n][port] = owner
			}
		}
	}
	return nil
}

func JobsFor(c *warpstackv1.ClusterConfig, node string) []*warpstackv1.Job {
	var out []*warpstackv1.Job
	for _, p := range c.GetPlacements() {
		if !slices.Contains(p.GetNodes(), node) {
			continue
		}
		for _, j := range c.GetJobs() {
			if j.GetId() == p.GetJobId() {
				out = append(out, j)
			}
		}
	}
	return out
}

func JobPorts(c *warpstackv1.ClusterConfig) []uint32 {
	seen := make(map[uint32]bool)
	var out []uint32
	for _, j := range c.GetJobs() {
		for _, ctr := range j.GetSpec().GetContainers() {
			for _, p := range ctr.GetPorts() {
				if p.GetProtocol() == warpstackv1.Protocol_PROTOCOL_TCP && !seen[p.GetPort()] {
					seen[p.GetPort()] = true
					out = append(out, p.GetPort())
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func JobEndpoints(c *warpstackv1.ClusterConfig, addresses map[string]string) []*warpstackv1.JobEndpoint {
	var out []*warpstackv1.JobEndpoint
	for _, p := range c.GetPlacements() {
		var addrs []string
		for _, node := range p.GetNodes() {
			if a := addresses[node]; a != "" && !slices.Contains(addrs, a) {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) == 0 {
			continue
		}
		e := &warpstackv1.JobEndpoint{}
		e.SetJobId(p.GetJobId())
		e.SetAddresses(addrs)
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b *warpstackv1.JobEndpoint) int { return strings.Compare(a.GetJobId(), b.GetJobId()) })
	return out
}

func JobSecrets(c *warpstackv1.ClusterConfig) []string {
	var out []string
	for _, j := range c.GetJobs() {
		for _, ctr := range j.GetSpec().GetContainers() {
			for _, e := range ctr.GetEnv() {
				if e.HasSecretRef() && !slices.Contains(out, e.GetSecretRef()) {
					out = append(out, e.GetSecretRef())
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
