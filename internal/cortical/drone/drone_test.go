package drone

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/prototext"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

const nodeText = `
name: "ewr"
router_id: "192.0.2.1"
mesh { address: "2001:db8:f::a" prefix: "2001:db8:f::/48" port: 51820 }
containers { gvisor_release: "20261116.0" }
job_endpoints { job_id: "grafana" addresses: "2001:db8:f::a" }
job_endpoints { job_id: "store" addresses: "2001:db8:f::b" addresses: "2001:db8:f::c" }
jobs {
  id: "grafana"
  spec {
    restart_policy: RESTART_POLICY_ON_FAILURE
    containers {
      name: "web"
      image: "docker.io/grafana/grafana:11.3.0"
      args: "--config"
      args: "/etc/grafana.ini"
      ports { name: "http" port: 3000 protocol: PROTOCOL_TCP }
      ports { name: "stats" port: 8125 protocol: PROTOCOL_UDP }
      env { name: "GF_SERVER_ROOT_URL" literal: "https://metrics.example.org" }
      env { name: "GF_SECURITY_ADMIN_PASSWORD" secret_ref: "grafana_admin" }
      mounts { source: "data" target: "/var/lib/grafana" }
      mounts { source: "conf" target: "/etc/grafana" read_only: true }
      files { path: "/etc/grafana/provisioning/datasources/store.yaml" content: "apiVersion: 1\n" }
      files { path: "/etc/extra.ini" content: "[a]\n" }
      resources { cpu_milli: 500 mem_bytes: 268435456 }
      health { http { path: "/api/health" port: 3000 } interval_s: 30 failure_threshold: 2 }
    }
  }
}
jobs {
  id: "echo"
  spec { containers { name: "srv" image: "example.org/echo:1" } }
}
`

func testNode(t *testing.T) *warpstackv1.NodeConfig {
	t.Helper()
	n := &warpstackv1.NodeConfig{}
	if err := prototext.Unmarshal([]byte(nodeText), n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPlan(t *testing.T) {
	node := testNode(t)
	secrets := map[string]string{"grafana_admin": "s3cret value"}
	plan, err := Plan(node, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 2 || plan[0].Name != "ws-grafana-web" || plan[1].Name != "ws-echo-srv" {
		t.Fatalf("plan = %+v", plan)
	}
	w := plan[0]
	line := strings.Join(w.Args, " ")
	for _, want := range []string{
		"--cgroup-manager cgroupfs run --detach --name ws-grafana-web",
		"--runtime /usr/local/bin/runsc",
		"--log-opt max-size=10m --log-opt max-file=3",
		"--network warpstack",
		"--restart no",
		"--security-opt no-new-privileges",
		"--memory 268435456",
		"--cpus 0.500",
		"--pids-limit 256",
		"--publish [2001:db8:f::a]:3000:3000/tcp",
		"--publish [2001:db8:f::a]:8125:8125/udp",
		"--volume ws-grafana-data:/var/lib/grafana",
		"--volume ws-grafana-conf:/etc/grafana:ro",
		"--volume /var/lib/warpstack/jobs/ws-grafana-web/0-store.yaml:/etc/grafana/provisioning/datasources/store.yaml:ro",
		"--volume /var/lib/warpstack/jobs/ws-grafana-web/1-extra.ini:/etc/extra.ini:ro",
		"--add-host mesh.internal:2001:db8:f::a",
		"--add-host grafana.mesh.internal:2001:db8:f::a",
		"--add-host store.mesh.internal:2001:db8:f::b",
		"--env GF_SERVER_ROOT_URL=https://metrics.example.org",
		"--env GF_SECURITY_ADMIN_PASSWORD ",
		"--label warpstack.managed=true",
		"--label warpstack.job=grafana",
		"--label warpstack.image=docker.io/grafana/grafana:11.3.0",
		"--label warpstack.spec=" + w.Hash,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("arguments lack %q:\n%s", want, line)
		}
	}
	if !strings.HasSuffix(line, " docker.io/grafana/grafana:11.3.0 --config /etc/grafana.ini") {
		t.Errorf("image and its arguments must come last:\n%s", line)
	}
	if strings.Contains(line, "s3cret") {
		t.Error("a secret value is on the command line")
	}
	for _, banned := range []string{"--privileged", "--network host", "--net=host", "--pid ", "--pid=", "--cap-add", "--device", "--replace", "label=disable"} {
		if strings.Contains(line, banned) {
			t.Errorf("arguments contain %q", banned)
		}
	}
	if len(w.Files) != 2 || w.Files[0].Path != "/var/lib/warpstack/jobs/ws-grafana-web/0-store.yaml" || w.Files[0].Content != "apiVersion: 1\n" {
		t.Errorf("files = %+v", w.Files)
	}
	moved := testNode(t)
	moved.GetJobEndpoints()[1].SetAddresses([]string{"2001:db8:f::d"})
	if again, _ := Plan(moved, secrets); again[0].Hash == w.Hash {
		t.Error("a job that moved to another node must restart the containers that reach it by name")
	}
	edited := testNode(t)
	edited.GetJobs()[0].GetSpec().GetContainers()[0].GetFiles()[1].SetContent("[b]\n")
	if again, _ := Plan(edited, secrets); again[0].Hash == w.Hash {
		t.Error("a changed file must restart the container")
	}
	if len(w.Env) != 1 || w.Env[0] != "GF_SECURITY_ADMIN_PASSWORD=s3cret value" {
		t.Errorf("process environment = %q", w.Env)
	}
	if w.Policy != warpstackv1.RestartPolicy_RESTART_POLICY_ON_FAILURE || w.Health == nil {
		t.Errorf("policy %v, health %v", w.Policy, w.Health)
	}
	small := strings.Join(plan[1].Args, " ")
	if !strings.Contains(small, "--memory 134217728") || !strings.Contains(small, "--cpus 0.250") {
		t.Errorf("a job without resources has no default limits:\n%s", small)
	}

	again, _ := Plan(testNode(t), secrets)
	if again[0].Hash != w.Hash {
		t.Error("the spec hash is not stable")
	}
	rotated, _ := Plan(testNode(t), map[string]string{"grafana_admin": "new"})
	if rotated[0].Hash == w.Hash {
		t.Error("a changed secret does not change the spec hash")
	}
	if rotated[1].Hash != plan[1].Hash {
		t.Error("a secret change touched a container that does not use it")
	}
	changed := testNode(t)
	changed.GetJobs()[0].GetSpec().GetContainers()[0].SetImage("docker.io/grafana/grafana:11.4.0")
	if next, _ := Plan(changed, secrets); next[0].Hash == w.Hash || next[1].Hash != plan[1].Hash {
		t.Error("an image change must change exactly that container's hash")
	}
	if _, err := Plan(node, nil); err == nil || !strings.Contains(err.Error(), `secret "grafana_admin"`) {
		t.Errorf("missing secret: err = %v", err)
	}
	empty := &warpstackv1.NodeConfig{}
	if plan, err := Plan(empty, nil); err != nil || plan != nil {
		t.Errorf("node without jobs: %v, %v", plan, err)
	}
}

type fakeEngine struct {
	ps     string
	calls  []string
	envs   [][]string
	fail   string
	writes []string
}

func (f *fakeEngine) run(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
	line := strings.Join(args, " ")
	if name != Nerdctl {
		return nil, errors.New("unexpected program " + name)
	}
	if strings.HasPrefix(line, "ps ") {
		if f.ps == "" || f.ps == "[]" {
			return nil, nil
		}
		return []byte("id1\nid2\n"), nil
	}
	if strings.HasPrefix(line, "inspect --mode dockercompat ") {
		return []byte(f.ps), nil
	}
	f.calls = append(f.calls, line)
	f.envs = append(f.envs, env)
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return nil, errors.New("nerdctl failed")
	}
	return nil, nil
}

func psEntry(name, state, hash string, exit int) string {
	return `{"Id":"id-` + name + `","Name":"` + name + `","State":{"Status":"` + state + `","Running":false,"ExitCode":` + string(rune('0'+exit)) + `},"Config":{"Labels":{"warpstack.managed":"true","warpstack.spec":"` + hash + `","warpstack.job":"j","warpstack.image":"img"}}}`
}

func testManager(t *testing.T) (*Manager, *fakeEngine, []Workload, *time.Time) {
	t.Helper()
	plan, err := Plan(testNode(t), map[string]string{"grafana_admin": "pw"})
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeEngine{}
	now := time.Unix(1796054400, 0)
	m := New(func() ([]Workload, error) { return plan, nil }, 15*time.Second, quiet())
	m.run = host.run
	m.exists = func(string) bool { return true }
	m.check = func(context.Context, Workload) error { return nil }
	m.now = func() time.Time { return now }
	m.netconf = filepath.Join(t.TempDir(), "net.d", "warpstack.conflist")
	files := t.TempDir()
	m.write = func(path, content string) error {
		host.writes = append(host.writes, path)
		return writeFile(filepath.Join(files, filepath.Base(path)), content)
	}
	return m, host, plan, &now
}

func TestSyncStartsReplacesAndRemoves(t *testing.T) {
	m, host, plan, _ := testManager(t)
	ctx := context.Background()
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 2 || !strings.HasPrefix(host.calls[0], "--cgroup-manager cgroupfs run --detach --name ws-grafana-web") || !strings.HasPrefix(host.calls[1], "--cgroup-manager cgroupfs run --detach --name ws-echo-srv") {
		t.Fatalf("first sync ran %q", host.calls)
	}
	if len(host.envs[0]) != 1 || len(host.envs[1]) != 0 {
		t.Errorf("environments = %q", host.envs)
	}
	if len(host.writes) != 2 || host.writes[0] != "/var/lib/warpstack/jobs/ws-grafana-web/0-store.yaml" {
		t.Errorf("job files written: %q", host.writes)
	}
	written, err := os.ReadFile(m.netconf)
	if err != nil || string(written) != networkConf {
		t.Fatalf("container network file: %v", err)
	}
	if err := os.WriteFile(m.netconf, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	host.calls = nil
	host.ps = "[" + psEntry("ws-grafana-web", "running", plan[0].Hash, 0) + "," + psEntry("ws-echo-srv", "running", plan[1].Hash, 0) + "]"
	if err := m.Sync(ctx); err != nil || len(host.calls) != 0 {
		t.Errorf("a converged sync ran %q, err %v", host.calls, err)
	}
	if repaired, _ := os.ReadFile(m.netconf); string(repaired) != networkConf {
		t.Error("a damaged container network file was not rewritten")
	}

	host.ps = "[" + psEntry("ws-grafana-web", "running", "stale", 0) + "," + psEntry("ws-echo-srv", "running", plan[1].Hash, 0) + "," + psEntry("ws-old-job", "running", "x", 0) + "]"
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 3 || host.calls[0] != "rm --force id-ws-grafana-web" || !strings.HasPrefix(host.calls[1], "--cgroup-manager cgroupfs run --detach --name ws-grafana-web") || host.calls[2] != "rm --force id-ws-old-job" {
		t.Errorf("after a spec change and a removed job sync ran %q", host.calls)
	}
}

func TestSyncRestartPolicy(t *testing.T) {
	m, host, plan, now := testManager(t)
	ctx := context.Background()
	state := func(grafana string, grafanaExit int, echo string, echoExit int) {
		host.calls = nil
		host.ps = "[" + psEntry("ws-grafana-web", grafana, plan[0].Hash, grafanaExit) + "," + psEntry("ws-echo-srv", echo, plan[1].Hash, echoExit) + "]"
	}
	state("exited", 0, "exited", 0)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 1 || host.calls[0] != "start id-ws-echo-srv" {
		t.Errorf("clean exits: ran %q (on-failure must stay down, always must restart)", host.calls)
	}
	state("exited", 1, "running", 0)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 1 || host.calls[0] != "start id-ws-grafana-web" {
		t.Errorf("failed exit: ran %q", host.calls)
	}
	state("exited", 1, "running", 0)
	if err := m.Sync(ctx); err != nil || len(host.calls) != 0 {
		t.Errorf("a container that just failed again was restarted without waiting: %q, %v", host.calls, err)
	}
	*now = now.Add(31 * time.Second)
	if err := m.Sync(ctx); err != nil || len(host.calls) != 1 {
		t.Errorf("after the back-off: ran %q, %v", host.calls, err)
	}
	*now = now.Add(31 * time.Second)
	state("exited", 1, "running", 0)
	if err := m.Sync(ctx); err != nil || len(host.calls) != 0 {
		t.Errorf("the back-off did not grow: ran %q", host.calls)
	}
	state("running", 0, "running", 0)
	m.Sync(ctx)
	state("exited", 1, "running", 0)
	if err := m.Sync(ctx); err != nil || len(host.calls) != 1 {
		t.Errorf("after running again the back-off should reset: ran %q", host.calls)
	}
}

func TestSyncHealthCheck(t *testing.T) {
	m, host, plan, now := testManager(t)
	ctx := context.Background()
	host.ps = "[" + psEntry("ws-grafana-web", "running", plan[0].Hash, 0) + "," + psEntry("ws-echo-srv", "running", plan[1].Hash, 0) + "]"
	healthy := false
	probed := 0
	m.check = func(_ context.Context, w Workload) error {
		probed++
		if w.Name != "ws-grafana-web" {
			t.Errorf("probed %s, which has no health check", w.Name)
		}
		if healthy {
			return nil
		}
		return errors.New("connection refused")
	}
	if err := m.Sync(ctx); err != nil || len(host.calls) != 0 || probed != 1 {
		t.Fatalf("first failed probe: ran %q, probed %d, err %v", host.calls, probed, err)
	}
	if err := m.Sync(ctx); err != nil || probed != 1 {
		t.Errorf("probed again before the interval passed: %d", probed)
	}
	*now = now.Add(31 * time.Second)
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 1 || host.calls[0] != "restart --time 10 id-ws-grafana-web" {
		t.Errorf("after two failed probes ran %q", host.calls)
	}
	host.calls = nil
	healthy = true
	*now = now.Add(31 * time.Second)
	m.Sync(ctx)
	healthy = false
	*now = now.Add(31 * time.Second)
	m.Sync(ctx)
	if len(host.calls) != 0 {
		t.Errorf("one failure after a success restarted the container: %q", host.calls)
	}
}

func TestSyncWithoutTools(t *testing.T) {
	m, host, _, _ := testManager(t)
	m.exists = func(string) bool { return false }
	if err := m.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "containerd is not installed") || len(host.calls) != 0 {
		t.Errorf("jobs without containerd: err %v, ran %q", err, host.calls)
	}
	m.desired = func() ([]Workload, error) { return nil, nil }
	if err := m.Sync(context.Background()); err != nil || len(host.calls) != 0 {
		t.Errorf("no jobs and no containerd must be a quiet no-op: %v, %q", err, host.calls)
	}
	m.exists = func(path string) bool { return path == Nerdctl }
	m.desired = func() ([]Workload, error) { return []Workload{{Name: "ws-a-b"}}, nil }
	if err := m.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "runsc is not installed") || len(host.calls) != 0 {
		t.Errorf("jobs without gVisor: err %v, ran %q", err, host.calls)
	}
	m.desired = func() ([]Workload, error) { return nil, nil }
	host.ps = "[" + psEntry("ws-left-over", "running", "x", 0) + "]"
	if err := m.Sync(context.Background()); err != nil || len(host.calls) != 1 || host.calls[0] != "rm --force id-ws-left-over" {
		t.Errorf("leftover container with no jobs placed: %v, %q", err, host.calls)
	}
}

func TestSyncReportsFailuresAndBacksOff(t *testing.T) {
	m, host, _, now := testManager(t)
	ctx := context.Background()
	host.fail = "--cgroup-manager cgroupfs run --detach --name ws-grafana-web"
	if err := m.Sync(ctx); err == nil {
		t.Fatal("a failed start was not reported")
	}
	if len(host.calls) != 2 {
		t.Errorf("a failing container blocked the others: %q", host.calls)
	}
	host.calls = nil
	host.ps = "[" + psEntry("ws-echo-srv", "running", "whatever", 0) + "]"
	if err := m.Sync(ctx); err != nil && strings.Contains(err.Error(), "grafana") {
		t.Errorf("the failed start was retried at once: %v", err)
	}
	*now = now.Add(31 * time.Second)
	host.calls = nil
	m.Sync(ctx)
	if !strings.Contains(strings.Join(host.calls, "\n"), "ws-grafana-web") {
		t.Errorf("the failed start was never retried: %q", host.calls)
	}
}

func TestParseInspect(t *testing.T) {
	got, err := parseInspect([]byte(`[
		{"Id":"a","Name":"ws-a-b","State":{"Status":"exited","ExitCode":3},"Config":{"Labels":{"warpstack.managed":"true","warpstack.spec":"abc","warpstack.job":"a","warpstack.image":"example.org/a:1"}}},
		{"Id":"b","Name":"/ws-c-d","State":{"Status":"running","ExitCode":0},"Config":{"Labels":{"warpstack.managed":"true","warpstack.spec":"def","warpstack.job":"c"}}},
		{"Id":"c","Name":"someone-elses","State":{"Status":"running"},"Config":{"Labels":{}}}
	]`))
	if err != nil || len(got) != 2 {
		t.Fatalf("parseInspect = %+v, %v", got, err)
	}
	if got[0] != (Container{ID: "a", Name: "ws-a-b", State: "exited", ExitCode: 3, Image: "example.org/a:1", Hash: "abc", Job: "a"}) {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].Name != "ws-c-d" || got[1].State != "running" {
		t.Errorf("second = %+v", got[1])
	}
	if _, err := parseInspect([]byte("FATA[0000] no such container")); err == nil {
		t.Error("garbage was accepted")
	}
}

func TestListWithNoContainersSkipsInspect(t *testing.T) {
	var calls []string
	run := func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return []byte("\n"), nil
	}
	got, err := List(context.Background(), run)
	if err != nil || got != nil || len(calls) != 1 || calls[0] != "ps --all --quiet --no-trunc --filter label=warpstack.managed=true" {
		t.Errorf("List = %v, %v, ran %q", got, err, calls)
	}
}

func TestNetworkConf(t *testing.T) {
	var conf struct {
		Name    string `json:"name"`
		Plugins []struct {
			Type    string `json:"type"`
			Bridge  string `json:"bridge"`
			Backend string `json:"backend"`
			IPAM    struct {
				Ranges [][]struct {
					Subnet  string `json:"subnet"`
					Gateway string `json:"gateway"`
				} `json:"ranges"`
				Routes []struct {
					Dst string `json:"dst"`
				} `json:"routes"`
			} `json:"ipam"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal([]byte(networkConf), &conf); err != nil {
		t.Fatal(err)
	}
	if conf.Name != Network || len(conf.Plugins) != 5 || conf.Plugins[0].Type != "bridge" || conf.Plugins[0].Bridge != Bridge {
		t.Fatalf("unexpected network: %+v", conf)
	}
	ipam := conf.Plugins[0].IPAM
	if len(ipam.Ranges) != 2 || len(ipam.Routes) != 2 || ipam.Routes[0].Dst != "0.0.0.0/0" || ipam.Routes[1].Dst != "::/0" {
		t.Errorf("containers need a default route for both families: %+v", ipam)
	}
	for _, r := range ipam.Ranges {
		subnet, err := netip.ParsePrefix(r[0].Subnet)
		if err != nil {
			t.Fatal(err)
		}
		gateway, err := netip.ParseAddr(r[0].Gateway)
		if err != nil || !subnet.Contains(gateway) {
			t.Errorf("gateway %s is outside %s", r[0].Gateway, subnet)
		}
	}
	if conf.Plugins[4].Type != "loopback" {
		t.Error("gVisor only gives the sandbox a loopback device when the namespace's own is up")
	}
	if conf.Plugins[2].Type != "firewall" || conf.Plugins[2].Backend != "iptables" {
		t.Error("the firewall plugin must not fall back to firewalld's trusted zone")
	}
}

func entry(id, name, state, hash string) string {
	return `{"Id":"` + id + `","Name":"` + name + `","State":{"Status":"` + state + `","ExitCode":0},"Config":{"Labels":{"warpstack.managed":"true","warpstack.spec":"` + hash + `","warpstack.job":"j","warpstack.image":"img"}}}`
}

func TestSyncCleansUpDuplicatesAndHalfCreatedContainers(t *testing.T) {
	m, host, plan, _ := testManager(t)
	ctx := context.Background()
	echo := entry("e1", "ws-echo-srv", "running", plan[1].Hash)

	host.ps = "[" + entry("a1", "ws-grafana-web", "created", "old") + "," + entry("a2", "ws-grafana-web", "created", "older") + "," + echo + "]"
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 3 || host.calls[0] != "rm --force a1" || host.calls[1] != "rm --force a2" || !strings.HasPrefix(host.calls[2], "--cgroup-manager cgroupfs run --detach --name ws-grafana-web") {
		t.Fatalf("two leftovers with one name: ran %q", host.calls)
	}

	host.calls = nil
	host.ps = "[" + entry("a3", "ws-grafana-web", "created", plan[0].Hash) + "," + echo + "]"
	m.starts = map[string]*attempt{}
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 2 || host.calls[0] != "rm --force a3" || !strings.HasPrefix(host.calls[1], "--cgroup-manager cgroupfs run") {
		t.Errorf("a container that never started (or lost its task in a reboot) must be recreated, ran %q", host.calls)
	}

	host.calls = nil
	host.ps = "[" + entry("a4", "ws-grafana-web", "exited", plan[0].Hash) + "," + entry("a5", "ws-grafana-web", "running", plan[0].Hash) + "," + entry("a6", "ws-grafana-web", "running", "old") + "," + echo + "]"
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if len(host.calls) != 2 || host.calls[0] != "rm --force a4" || host.calls[1] != "rm --force a6" {
		t.Errorf("the running container with the current spec must be kept and the others removed, ran %q", host.calls)
	}

	host.calls = nil
	host.fail = "rm --force a7"
	host.ps = "[" + entry("a7", "ws-grafana-web", "running", "old") + "," + echo + "]"
	if err := m.Sync(ctx); err == nil || !strings.Contains(err.Error(), "a7") || len(host.calls) != 1 {
		t.Errorf("a failed removal must be reported and must not be followed by a start: %v, %q", err, host.calls)
	}
}

func TestHiddenFailure(t *testing.T) {
	quietOutput := "time=\"2026-12-01T00:00:00Z\" level=warning msg=\"something minor\"\n"
	if got := hiddenFailure(quietOutput); got != "" {
		t.Errorf("a warning is not a failure: %q", got)
	}
	loud := quietOutput + "time=\"2026-12-01T00:55:15Z\" level=error msg=\"1 errors:\\nmultiple IDs found with provided prefix: ws-whoami-web\"\n"
	if got := hiddenFailure(loud); !strings.Contains(got, "multiple IDs found") {
		t.Errorf("an error logged by a command that exits 0 was missed: %q", got)
	}
}
