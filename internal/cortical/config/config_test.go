package config

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

const valid = `
cluster {
  asn: 64500
  announce: "192.0.2.0/24"
  announce: "2001:db8::/48"
}
services {
  name: "dns"
  addresses: "192.0.2.53"
  addresses: "2001:db8::53"
}
providers {
  name: "vultr"
  bgp_password_secret: "vultr_bgp"
  neighbors { address: "169.254.169.254" asn: 64515 multihop: 2 }
  neighbors { address: "2001:19f0:ffff::1" asn: 64515 multihop: 2 }
}
`

func TestParseConfigValid(t *testing.T) {
	c, err := ParseConfig([]byte(valid))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if got := c.GetCluster().GetAsn(); got != 64500 {
		t.Errorf("asn = %d, want 64500", got)
	}
	if got := len(c.GetCluster().GetAnnounce()); got != 2 {
		t.Errorf("announce count = %d, want 2", got)
	}
	if got := len(c.GetProviders()[0].GetNeighbors()); got != 2 {
		t.Errorf("neighbor count = %d, want 2", got)
	}
}

func TestParseConfigInvalid(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"zero asn", "asn: 64500", "asn: 0", "asn is missing or zero"},
		{"bad prefix", `"192.0.2.0/24"`, `"192.0.2.0/33"`, `announce "192.0.2.0/33"`},
		{"host bits", `"192.0.2.0/24"`, `"192.0.2.1/24"`, "host bits set"},
		{"duplicate prefix", `"2001:db8::/48"`, `"192.0.2.0/24"`, "duplicate"},
		{"service outside prefixes", `"192.0.2.53"`, `"198.51.100.53"`, "outside all announced prefixes"},
		{"bad service address", `"192.0.2.53"`, `"not-an-ip"`, `address "not-an-ip"`},
		{"missing service name", `name: "dns"`, `name: ""`, "service: name is missing"},
		{"missing provider name", `name: "vultr"`, `name: ""`, "provider: name is missing"},
		{"zero neighbor asn", `"169.254.169.254" asn: 64515`, `"169.254.169.254" asn: 0`, `neighbor "169.254.169.254": asn is missing or zero`},
		{"multihop too large", "multihop: 2", "multihop: 300", "exceeds 255"},
		{"duplicate neighbor", `"2001:19f0:ffff::1"`, `"169.254.169.254"`, "duplicate"},
		{"unknown field", "asn: 64500", "asn: 64500\n  bogus: 1", "parse config"},
		{"short thumbprint", "asn: 64500", "asn: 64500\n  acme_thumbprint: \"abc\"", "acme_thumbprint"},
		{"wildcard with a star", "asn: 64500", "asn: 64500\n  wildcard_domains: \"*.example.org\"", "wildcard_domains"},
		{"wildcard listed twice", "asn: 64500", "asn: 64500\n  wildcard_domains: \"example.org\"\n  wildcard_domains: \"example.org\"", "wildcard_domains"},
		{"wildcard that is an address", "asn: 64500", "asn: 64500\n  wildcard_domains: \"192.0.2.1\"", "wildcard_domains"},
		{"wildcard without a dot", "asn: 64500", "asn: 64500\n  wildcard_domains: \"org\"", "wildcard_domains"},
		{"thumbprint not base64url", "asn: 64500", "asn: 64500\n  acme_thumbprint: \"6fXAG9VyG0IahirPEU2ZerUtItW2DHzDzD9wZaEKpq+\"", "acme_thumbprint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := strings.Replace(valid, tt.old, tt.new, 1)
			if in == valid {
				t.Fatalf("replacement %q did not apply", tt.old)
			}
			_, err := ParseConfig([]byte(in))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseConfigThumbprint(t *testing.T) {
	const thumbprint = "6fXAG9VyG0IahirPEU2ZerUtItW2DHzDzD9wZaEKpqd"
	in := strings.Replace(valid, "asn: 64500", "asn: 64500\n  acme_thumbprint: \""+thumbprint+"\"", 1)
	c, err := ParseConfig([]byte(in))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	n, err := FromCluster(c, "vultr", discovered())
	if err != nil {
		t.Fatalf("FromCluster: %v", err)
	}
	if got := n.GetCluster().GetAcmeThumbprint(); got != thumbprint {
		t.Errorf("node acme_thumbprint = %q, want %q", got, thumbprint)
	}
}

func TestParseConfigMissingSections(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"no cluster", `providers { name: "vultr" neighbors { address: "169.254.169.254" asn: 64515 } }`, "cluster section is missing"},
		{"no providers", `cluster { asn: 64500 announce: "192.0.2.0/24" }`, "no providers defined"},
		{"no announce", `cluster { asn: 64500 }`, "announce is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tt.in))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestTimeSources(t *testing.T) {
	const groups = `
time_sources { servers: "time.example.net" servers: "192.0.2.123" }
time_sources { sites: "ewr" sites: "dfw" servers: "a.example.org" servers: "b.example.org" }
`
	c, err := ParseConfig([]byte(valid + groups))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	n, err := FromCluster(c, "vultr", discovered())
	if err != nil {
		t.Fatalf("FromCluster: %v", err)
	}
	if got := strings.Join(n.GetTimeServers(), " "); got != "a.example.org b.example.org" {
		t.Errorf("time servers for a listed site = %q", got)
	}
	if got := strings.Join(TimeServers(c, "syd"), " "); got != "time.example.net 192.0.2.123" {
		t.Errorf("time servers for an unlisted site = %q", got)
	}
	plain, err := ParseConfig([]byte(valid))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if got := TimeServers(plain, "ewr"); len(got) != 0 {
		t.Errorf("time servers without any group = %q, want none", got)
	}

	invalid := []struct {
		name string
		add  string
		want string
	}{
		{"no servers", `time_sources { sites: "ewr" }`, "no servers"},
		{"two defaults", `time_sources { servers: "a.example.org" } time_sources { servers: "b.example.org" }`, "more than one group without sites"},
		{"site twice", `time_sources { sites: "ewr" servers: "a.example.org" } time_sources { sites: "ewr" servers: "b.example.org" }`, "more than one group"},
		{"bad server", `time_sources { servers: "a.example.org iburst" }`, "not a hostname or address"},
		{"option injection", `time_sources { servers: "a.example.org\nallow all" }`, "not a hostname or address"},
		{"bare word", `time_sources { servers: "localhost" }`, "not a hostname or address"},
		{"duplicate server", `time_sources { servers: "a.example.org" servers: "a.example.org" }`, "duplicate"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(valid + tt.add))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestMeshValidation(t *testing.T) {
	c, err := ParseConfig([]byte(valid + `mesh { prefix: "2001:db8:f::/48" port: 51820 }`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	if !c.HasMesh() || c.GetMesh().GetPrefix() != "2001:db8:f::/48" {
		t.Errorf("mesh = %v", c.GetMesh())
	}
	if plain, err := ParseConfig([]byte(valid)); err != nil || plain.HasMesh() {
		t.Errorf("config without mesh: HasMesh %v, err %v", plain.HasMesh(), err)
	}
	invalid := []struct {
		name string
		add  string
		want string
	}{
		{"ipv4", `mesh { prefix: "10.0.0.0/8" }`, "must be an IPv6 /48"},
		{"wrong length", `mesh { prefix: "2001:db8:f::/64" }`, "must be an IPv6 /48"},
		{"host bits", `mesh { prefix: "2001:db8:f::1/48" }`, "must be an IPv6 /48"},
		{"missing prefix", `mesh { port: 51820 }`, "mesh: prefix"},
		{"overlaps announce", `mesh { prefix: "2001:db8::/48" }`, "overlaps the announced prefix"},
		{"port", `mesh { prefix: "2001:db8:f::/48" port: 70000 }`, "out of range"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(valid + tt.add))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestReleaseValidation(t *testing.T) {
	const mesh = `mesh { prefix: "2001:db8:f::/48" }`
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	c, err := ParseConfig([]byte(valid + mesh + `release { public_key: "` + key + `" }`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	n, err := FromCluster(c, "vultr", discovered())
	if err != nil {
		t.Fatalf("FromCluster: %v", err)
	}
	if n.GetRelease().GetPublicKey() != key || n.GetRelease().GetPort() != DefaultReleasePort {
		t.Errorf("node release = %v", n.GetRelease())
	}
	if plain, _ := ParseConfig([]byte(valid)); plain.HasRelease() {
		t.Error("config without a release section has one")
	}
	invalid := []struct {
		name string
		add  string
		want string
	}{
		{"no mesh", `release { public_key: "` + key + `" }`, "needs a mesh section"},
		{"bad key", mesh + `release { public_key: "abc" }`, "base64 Ed25519 public key"},
		{"missing key", mesh + `release { port: 7400 }`, "base64 Ed25519 public key"},
		{"port", mesh + `release { public_key: "` + key + `" port: 70000 }`, "out of range"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(valid + tt.add))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

const meshForJobs = `mesh { prefix: "2001:db8:f::/48" }
`

const grafanaJob = `
jobs {
  id: "grafana"
  spec {
    containers {
      name: "web"
      image: "docker.io/grafana/grafana:11.3.0"
      ports { name: "http" port: 3000 protocol: PROTOCOL_TCP }
      env { name: "GF_SERVER_ROOT_URL" literal: "https://metrics.example.org" }
      env { name: "GF_SECURITY_ADMIN_PASSWORD" secret_ref: "grafana_admin" }
      mounts { source: "data" target: "/var/lib/grafana" }
      resources { cpu_milli: 500 mem_bytes: 268435456 }
      health { http { path: "/api/health" port: 3000 } interval_s: 30 }
    }
  }
}
`

func TestJobs(t *testing.T) {
	c, err := ParseConfig([]byte(valid + meshForJobs + grafanaJob + `placements { job_id: "grafana" nodes: "ewr" nodes: "fra" }`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	n, err := FromCluster(c, "vultr", discovered())
	if err != nil {
		t.Fatalf("FromCluster: %v", err)
	}
	if len(n.GetJobs()) != 1 || n.GetJobs()[0].GetId() != "grafana" || n.GetContainers().GetGvisorRelease() != DefaultGVisorRelease {
		t.Errorf("node jobs = %v, containers = %v", n.GetJobs(), n.GetContainers())
	}
	if got := JobsFor(c, "syd"); len(got) != 0 {
		t.Errorf("jobs for a node that is not in the placement: %v", got)
	}
	unplaced, err := ParseConfig([]byte(valid + meshForJobs + grafanaJob))
	if err != nil {
		t.Fatalf("a job without a placement should be valid: %v", err)
	}
	if n, _ := FromCluster(unplaced, "vultr", discovered()); len(n.GetJobs()) != 0 || n.HasContainers() {
		t.Errorf("an unplaced job reached a node: %v", n.GetJobs())
	}
	pinned, err := ParseConfig([]byte(valid + meshForJobs + grafanaJob + `placements { job_id: "grafana" nodes: "ewr" } containers { gvisor_release: "20261123.2" }`))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := FromCluster(pinned, "vultr", discovered()); n.GetContainers().GetGvisorRelease() != "20261123.2" {
		t.Errorf("gvisor release = %q", n.GetContainers().GetGvisorRelease())
	}

	job := func(body string) string {
		return `jobs { id: "j" spec { containers { name: "c" image: "example.org/app:1" ` + body + ` } } }`
	}
	invalid := []struct {
		name string
		add  string
		want string
	}{
		{"no mesh", grafanaJob, "need a mesh section"},
		{"bad id", meshForJobs + `jobs { id: "Bad_Id" spec { containers { name: "c" image: "x" } } }`, "job id"},
		{"duplicate job", meshForJobs + job("") + job(""), "defined twice"},
		{"no containers", meshForJobs + `jobs { id: "j" spec {} }`, "no containers"},
		{"image option injection", meshForJobs + `jobs { id: "j" spec { containers { name: "c" image: "--privileged" } } }`, "not an image reference"},
		{"image with spaces", meshForJobs + `jobs { id: "j" spec { containers { name: "c" image: "app --net=host" } } }`, "not an image reference"},
		{"reserved port", meshForJobs + job(`ports { port: 443 protocol: PROTOCOL_TCP }`), "reserved for https"},
		{"metrics port", meshForJobs + job(`ports { port: 7401 protocol: PROTOCOL_TCP }`), "reserved for metrics"},
		{"release port", meshForJobs + `release { public_key: "` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `" port: 7600 }` + job(`ports { port: 7600 protocol: PROTOCOL_TCP }`), "reserved for release gossip"},
		{"no protocol", meshForJobs + job(`ports { port: 3000 }`), "needs protocol"},
		{"port twice", meshForJobs + job(`ports { port: 3000 protocol: PROTOCOL_TCP } ports { port: 3000 protocol: PROTOCOL_UDP }`), "already published"},
		{"bad env name", meshForJobs + job(`env { name: "A=B" literal: "x" }`), "not valid"},
		{"empty secret ref", meshForJobs + job(`env { name: "A" secret_ref: "" }`), "empty secret_ref"},
		{"host path mount", meshForJobs + job(`mounts { source: "/etc" target: "/host" }`), "not a host path"},
		{"relative mount target", meshForJobs + job(`mounts { source: "data" target: "data" }`), "absolute path"},
		{"mount option injection", meshForJobs + job(`mounts { source: "data" target: "/data:exec" }`), "absolute path"},
		{"relative file path", meshForJobs + job(`files { path: "etc/app.yaml" content: "x" }`), "clean absolute path"},
		{"file path escapes", meshForJobs + job(`files { path: "/etc/../app.yaml" content: "x" }`), "clean absolute path"},
		{"file option injection", meshForJobs + job(`files { path: "/etc/app.yaml:rw" content: "x" }`), "clean absolute path"},
		{"file over a mount", meshForJobs + job(`mounts { source: "data" target: "/data" } files { path: "/data" content: "x" }`), "clean absolute path"},
		{"health port not published", meshForJobs + job(`ports { port: 3000 protocol: PROTOCOL_TCP } health { tcp { port: 9 } }`), "not one of the container's ports"},
		{"placement of unknown job", meshForJobs + `placements { job_id: "ghost" nodes: "ewr" }`, "is not defined"},
		{"placement without nodes", meshForJobs + job("") + `placements { job_id: "j" }`, "names no nodes"},
		{"two jobs, one port, one node", meshForJobs + job(`ports { port: 3000 protocol: PROTOCOL_TCP }`) + `jobs { id: "k" spec { containers { name: "c" image: "x" ports { port: 3000 protocol: PROTOCOL_TCP } } } } placements { job_id: "j" nodes: "ewr" } placements { job_id: "k" nodes: "ewr" }`, "published by both"},
		{"gvisor latest", `containers { gvisor_release: "latest" }`, "dated release"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(valid + tt.add))
			if err == nil {
				t.Fatal("ParseConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestJobPorts(t *testing.T) {
	c, err := ParseConfig([]byte(valid + meshForJobs + grafanaJob + `
jobs { id: "store" spec { containers { name: "db" image: "example.org/db:1"
  ports { port: 8428 protocol: PROTOCOL_TCP } ports { port: 3000 protocol: PROTOCOL_TCP } ports { port: 8125 protocol: PROTOCOL_UDP } } } }`))
	if err != nil {
		t.Fatal(err)
	}
	if got := JobSecrets(c); !slices.Equal(got, []string{"grafana_admin"}) {
		t.Errorf("job secrets = %v", got)
	}
	if got := JobPorts(c); !slices.Equal(got, []uint32{3000, 8428}) {
		t.Errorf("job ports = %v, want the TCP ports once each, sorted", got)
	}
}

func TestJobEndpoints(t *testing.T) {
	c, err := ParseConfig([]byte(valid + meshForJobs + grafanaJob + `
jobs { id: "store" spec { containers { name: "db" image: "example.org/db:1" files { path: "/etc/db.yaml" content: "a: 1\n" } } } }
placements { job_id: "store" nodes: "sjc" nodes: "ewr" nodes: "nowhere" }
placements { job_id: "grafana" nodes: "ewr" }`))
	if err != nil {
		t.Fatal(err)
	}
	got := JobEndpoints(c, map[string]string{"ewr": "2001:db8:f::1", "sjc": "2001:db8:f::2"})
	if len(got) != 2 || got[0].GetJobId() != "grafana" || got[1].GetJobId() != "store" {
		t.Fatalf("endpoints = %v", got)
	}
	if !slices.Equal(got[0].GetAddresses(), []string{"2001:db8:f::1"}) || !slices.Equal(got[1].GetAddresses(), []string{"2001:db8:f::2", "2001:db8:f::1"}) {
		t.Errorf("addresses = %v, %v", got[0].GetAddresses(), got[1].GetAddresses())
	}
	if got := JobEndpoints(c, nil); len(got) != 0 {
		t.Errorf("without mesh addresses there are no endpoints: %v", got)
	}
}
