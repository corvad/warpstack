package install

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAuthorizedKeys(t *testing.T) {
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "warpstack", "authorized_keys")
	dropinDir := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dropinPath := filepath.Join(dropinDir, "99-warpstack-keys.conf")
	reloads := 0
	reload := func() error { reloads++; return nil }

	key1 := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILJfQDXJgVKsfcpe92PLMGJZV70j/jbhRGQIb6cJqR4r k1"
	key2 := "restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILJfQDXJgVKsfcpe92PLMGJZV70j/jbhRGQIb6cJqR4r k2"

	if err := authorizedKeys(keysPath, dropinPath, []string{key1, key2}, reload); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 {
		t.Fatalf("reloads = %d, want 1", reloads)
	}
	st, err := os.Stat(keysPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("keysPath stat: %v mode %v", err, st)
	}
	got, _ := os.ReadFile(keysPath)
	if string(got) != key1+"\n"+key2+"\n" {
		t.Fatalf("keys content = %q", string(got))
	}
	dropin, _ := os.ReadFile(dropinPath)
	if !strings.Contains(string(dropin), ".ssh/authorized_keys") || !strings.Contains(string(dropin), AuthorizedKeysPath) {
		t.Fatalf("dropin = %q", string(dropin))
	}

	// Second call with same keys does not reload sshd again.
	if err := authorizedKeys(keysPath, dropinPath, []string{key1, key2}, reload); err != nil {
		t.Fatal(err)
	}
	if reloads != 1 {
		t.Fatalf("reloads after idempotent call = %d, want 1", reloads)
	}

	// Empty list removes the warpstack keys file without error.
	if err := authorizedKeys(keysPath, dropinPath, nil, reload); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keysPath); !os.IsNotExist(err) {
		t.Fatalf("expected keysPath removed, err=%v", err)
	}
}

func TestUnitAction(t *testing.T) {
	const (
		bgpd  = "warpstack-bgpd.service"
		dnsd  = "warpstack-dnsd.service"
		httpd = "warpstack-httpd.service"
		ntpd  = "warpstack-ntpd.service"
		agent = "corticald.service"
	)
	tests := []struct {
		name      string
		unit      string
		ch        Changes
		rewritten bool
		inactive  bool
		running   string
		want      string
	}{
		{"nothing changed", bgpd, Changes{}, false, false, "", ""},
		{"nothing changed agent", agent, Changes{}, false, false, "", ""},
		{"new binary restarts bgpd", bgpd, Changes{Binary: true}, false, false, "", "restart"},
		{"new binary restarts httpd", httpd, Changes{Binary: true}, false, false, "", "restart"},
		{"rewritten unit", dnsd, Changes{}, true, false, "", "restart"},
		{"stopped unit is started", bgpd, Changes{}, false, true, "", "restart"},
		{"zones reload dnsd", dnsd, Changes{Zones: true}, false, false, "", "reload"},
		{"zones leave bgpd", bgpd, Changes{Zones: true, Web: true, Config: true}, false, false, "", ""},
		{"zones leave httpd", httpd, Changes{Zones: true}, false, false, "", ""},
		{"zones leave agent", agent, Changes{Zones: true, Web: true}, false, false, "", ""},
		{"web reloads httpd", httpd, Changes{Web: true}, false, false, "", "reload"},
		{"web leaves dnsd", dnsd, Changes{Web: true}, false, false, "", ""},
		{"config restarts agent", agent, Changes{Config: true}, false, false, "", "restart"},
		{"config restarts dnsd", dnsd, Changes{Config: true, Zones: true}, false, false, "", "restart"},
		{"config restarts httpd", httpd, Changes{Config: true, Web: true}, false, false, "", "restart"},
		{"config restarts ntpd", ntpd, Changes{Config: true}, false, false, "", "restart"},
		{"zones and web leave ntpd", ntpd, Changes{Zones: true, Web: true}, false, false, "", ""},
		{"new binary restarts ntpd", ntpd, Changes{Binary: true}, false, false, "", "restart"},
		{"config leaves gossip", "warpstack-gossip.service", Changes{Config: true, Zones: true, Web: true}, false, false, "", ""},
		{"new binary restarts gossip", "warpstack-gossip.service", Changes{Binary: true}, false, false, "", "restart"},
		{"config leaves the inbox watcher", "warpstack-apply.path", Changes{Config: true}, false, false, "", ""},
		{"web changes leave the renewal timer", "warpstack-certs.timer", Changes{Config: true, Web: true}, false, false, "", ""},
		{"a stopped renewal timer is started", "warpstack-certs.timer", Changes{}, false, true, "", "restart"},
		{"same build leaves bgpd", bgpd, Changes{Binary: true, Prints: map[string]string{bgpd: "abc"}}, false, false, "abc", ""},
		{"same build leaves httpd but web reloads it", httpd, Changes{Binary: true, Web: true, Prints: map[string]string{httpd: "abc"}}, false, false, "abc", "reload"},
		{"same build still restarts ntpd on config", ntpd, Changes{Binary: true, Config: true, Prints: map[string]string{ntpd: "abc"}}, false, false, "abc", "restart"},
		{"changed build restarts dnsd", dnsd, Changes{Binary: true, Prints: map[string]string{dnsd: "new"}}, false, false, "abc", "restart"},
		{"unknown running build restarts", bgpd, Changes{Binary: true, Prints: map[string]string{bgpd: "abc"}}, false, false, "", "restart"},
		{"build without prints restarts", bgpd, Changes{Binary: true}, false, false, "abc", "restart"},
		{"prints never spare the agent", agent, Changes{Binary: true, Prints: map[string]string{agent: "abc"}}, false, false, "abc", "restart"},
		{"same build but rewritten unit", bgpd, Changes{Binary: true, Prints: map[string]string{bgpd: "abc"}}, true, false, "abc", "restart"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unitAction(tt.unit, tt.ch, tt.rewritten, !tt.inactive, tt.running); got != tt.want {
				t.Errorf("unitAction = %q, want %q", got, tt.want)
			}
		})
	}
	if got := strings.Join(ServiceUnits(), " "); strings.Contains(got, ".path") || strings.Contains(got, "warpstack-apply.service") || !strings.Contains(got, "warpstack-gossip.service") {
		t.Errorf("ServiceUnits = %s", got)
	}
	for _, name := range unitOrder {
		if _, ok := units[name]; !ok {
			t.Errorf("unit %s is ordered but not defined", name)
		}
	}
}

func TestChronyConf(t *testing.T) {
	got := chronyConf([]string{"time.example.net", "192.0.2.123"})
	for _, want := range []string{"server time.example.net iburst minpoll 6 maxpoll 6\n", "server 192.0.2.123 iburst minpoll 6 maxpoll 6\n", "\nport 0\n", "\ndriftfile /var/lib/chrony/drift\n", "\nmakestep 1.0 3\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("chrony config lacks %q:\n%s", want, got)
		}
	}
	for _, banned := range []string{"pool ", "allow"} {
		if strings.Contains(got, banned) {
			t.Errorf("chrony config contains %q:\n%s", banned, got)
		}
	}
}

type fakeFirewall struct {
	sets, entries, rules, zones, bound, ports string
	calls                                     []string
}

func (f *fakeFirewall) run(args ...string) (string, error) {
	line := strings.Join(args, " ")
	switch {
	case line == "--permanent --get-ipsets":
		return f.sets, nil
	case strings.HasSuffix(line, "--get-entries"):
		return f.entries, nil
	case line == "--permanent --list-rich-rules":
		return f.rules, nil
	case line == "--permanent --get-zones":
		return f.zones, nil
	case strings.HasSuffix(line, "--list-interfaces"):
		return f.bound, nil
	case strings.HasSuffix(line, "--list-ports"):
		return f.ports, nil
	}
	f.calls = append(f.calls, line)
	return "success\n", nil
}

func TestMeshFirewall(t *testing.T) {
	peers := []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
	fresh := &fakeFirewall{sets: "\n", rules: "\n", zones: "block dmz drop public trusted\n"}
	if err := meshFirewall(fresh.run, "warp0", 51820, peers, []uint32{7400}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--permanent --new-ipset=warpstack-mesh --type=hash:ip",
		"--permanent --ipset=warpstack-mesh --add-entry=192.0.2.2",
		"--permanent --ipset=warpstack-mesh --add-entry=192.0.2.3",
		`--permanent --add-rich-rule=rule family="ipv4" source ipset="warpstack-mesh" port port="51820" protocol="udp" accept`,
		"--permanent --new-zone=warpstack-mesh",
		"--permanent --zone=warpstack-mesh --add-interface=warp0",
		"--permanent --zone=warpstack-mesh --add-port=7400/tcp",
	}
	if got := strings.Join(fresh.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("fresh host ran:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	settled := &fakeFirewall{
		sets:    "warpstack-mesh\n",
		entries: "192.0.2.2\n192.0.2.3\n",
		rules:   `rule family="ipv4" source address="198.51.100.1" port port="179" protocol="tcp" accept` + "\n" + meshRule(51820) + "\n",
		zones:   "public warpstack-mesh\n",
		bound:   "warp0\n",
		ports:   "7400/tcp\n",
	}
	if err := meshFirewall(settled.run, "warp0", 51820, peers, []uint32{7400}); err != nil {
		t.Fatal(err)
	}
	if len(settled.calls) != 0 {
		t.Errorf("a settled host ran %v", settled.calls)
	}

	changed := &fakeFirewall{
		sets:    "warpstack-mesh\n",
		entries: "192.0.2.2\n192.0.2.9\n",
		rules:   `rule family="ipv4" source address="198.51.100.1" port port="179" protocol="tcp" accept` + "\n" + meshRule(4000) + "\n",
		zones:   "public warpstack-mesh\n",
		bound:   "warp0\n",
		ports:   "7400/tcp 9000/tcp\n",
	}
	if err := meshFirewall(changed.run, "warp0", 51820, peers, []uint32{7400, 7500}); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"--permanent --ipset=warpstack-mesh --add-entry=192.0.2.3",
		"--permanent --ipset=warpstack-mesh --remove-entry=192.0.2.9",
		"--permanent --remove-rich-rule=" + meshRule(4000),
		"--permanent --add-rich-rule=" + meshRule(51820),
		"--permanent --zone=warpstack-mesh --add-port=7500/tcp",
		"--permanent --zone=warpstack-mesh --remove-port=9000/tcp",
	}
	if got := strings.Join(changed.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("changed host ran:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

type fakePolicies struct {
	state map[string]string
	calls []string
}

func (f *fakePolicies) run(args ...string) (string, error) {
	line := strings.Join(args, " ")
	if out, ok := f.state[line]; ok {
		return out, nil
	}
	if strings.Contains(line, "--list-") || strings.Contains(line, "--get-") {
		return "\n", nil
	}
	f.calls = append(f.calls, line)
	return "success\n", nil
}

func TestJobsFirewall(t *testing.T) {
	fresh := &fakePolicies{state: map[string]string{
		"--get-default-zone":                             "public\n",
		"--permanent --get-zones":                        "public warpstack-mesh\n",
		"--permanent --policy=ws-jobs-out --get-target":  "CONTINUE\n",
		"--permanent --policy=ws-jobs-mesh --get-target": "CONTINUE\n",
	}}
	if err := jobsFirewall(fresh.run, "wsbr0", []uint32{7401}, []uint32{3000, 7401, 8428}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--permanent --new-zone=warpstack-jobs",
		"--permanent --zone=warpstack-jobs --add-interface=wsbr0",
		"--permanent --zone=warpstack-jobs --add-port=7401/tcp",
		"--permanent --new-policy=ws-jobs-out",
		"--permanent --policy=ws-jobs-out --add-ingress-zone=warpstack-jobs",
		"--permanent --policy=ws-jobs-out --add-egress-zone=public",
		"--permanent --policy=ws-jobs-out --set-target=ACCEPT",
		"--permanent --new-policy=ws-jobs-mesh",
		"--permanent --policy=ws-jobs-mesh --add-ingress-zone=warpstack-jobs",
		"--permanent --policy=ws-jobs-mesh --add-egress-zone=warpstack-mesh",
		"--permanent --policy=ws-jobs-mesh --add-port=3000/tcp",
		"--permanent --policy=ws-jobs-mesh --add-port=7401/tcp",
		"--permanent --policy=ws-jobs-mesh --add-port=8428/tcp",
	}
	if got := strings.Join(fresh.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("fresh host ran:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	for _, call := range fresh.calls {
		if strings.Contains(call, "7400") {
			t.Errorf("the release port must never be opened to containers: %s", call)
		}
	}

	settled := map[string]string{
		"--get-default-zone":                                     "public\n",
		"--permanent --get-zones":                                "public warpstack-jobs warpstack-mesh\n",
		"--permanent --zone=warpstack-jobs --list-interfaces":    "wsbr0\n",
		"--permanent --zone=warpstack-jobs --list-ports":         "7401/tcp\n",
		"--permanent --get-policies":                             "allow-host-ipv6 ws-jobs-mesh ws-jobs-out\n",
		"--permanent --policy=ws-jobs-out --list-ingress-zones":  "warpstack-jobs\n",
		"--permanent --policy=ws-jobs-out --list-egress-zones":   "public\n",
		"--permanent --policy=ws-jobs-out --get-target":          "ACCEPT\n",
		"--permanent --policy=ws-jobs-mesh --list-ingress-zones": "warpstack-jobs\n",
		"--permanent --policy=ws-jobs-mesh --list-egress-zones":  "warpstack-mesh\n",
		"--permanent --policy=ws-jobs-mesh --get-target":         "CONTINUE\n",
		"--permanent --policy=ws-jobs-mesh --list-ports":         "3000/tcp 7401/tcp 8428/tcp\n",
	}
	done := &fakePolicies{state: settled}
	if err := jobsFirewall(done.run, "wsbr0", []uint32{7401}, []uint32{3000, 7401, 8428}); err != nil || len(done.calls) != 0 {
		t.Errorf("a settled host ran %v, err %v", done.calls, err)
	}

	settled["--permanent --policy=ws-jobs-mesh --list-ports"] = "3000/tcp 7400/tcp 7401/tcp\n"
	settled["--permanent --policy=ws-jobs-out --list-egress-zones"] = "public warpstack-mesh\n"
	changed := &fakePolicies{state: settled}
	if err := jobsFirewall(changed.run, "wsbr0", []uint32{7401}, []uint32{3000, 7401, 8428}); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"--permanent --policy=ws-jobs-out --remove-egress-zone=warpstack-mesh",
		"--permanent --policy=ws-jobs-mesh --add-port=8428/tcp",
		"--permanent --policy=ws-jobs-mesh --remove-port=7400/tcp",
	}
	if got := strings.Join(changed.calls, "\n"); got != strings.Join(want, "\n") {
		t.Errorf("changed host ran:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	odd := &fakePolicies{state: map[string]string{"--get-default-zone": "warpstack-mesh\n"}}
	if err := jobsFirewall(odd.run, "wsbr0", nil, nil); err == nil || len(odd.calls) != 0 {
		t.Errorf("a default zone that is the mesh must be refused: %v, %v", err, odd.calls)
	}
}

func TestFirewalld(t *testing.T) {
	var calls []string
	record := func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	if err := firewalld(func() bool { return true }, func(string) bool { return false }, record); err != nil || len(calls) != 0 {
		t.Fatalf("a running firewall must be left alone: %v %v", err, calls)
	}
	if err := firewalld(func() bool { return false }, func(string) bool { return false }, record); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"dnf -y install firewalld",
		"firewall-offline-cmd --add-service=ssh",
		"firewall-offline-cmd --add-service=dns",
		"firewall-offline-cmd --add-service=http",
		"firewall-offline-cmd --add-service=https",
		"firewall-offline-cmd --add-service=ntp",
		"systemctl enable --now firewalld.service",
	}
	if !slices.Equal(calls, want) {
		t.Errorf("calls %q, want %q", calls, want)
	}
	calls = nil
	if err := firewalld(func() bool { return false }, func(string) bool { return true }, record); err != nil || calls[0] != want[1] {
		t.Errorf("an installed firewall must not be reinstalled: %v %v", err, calls)
	}
	failing := func(name string, args ...string) error {
		if name == "firewall-offline-cmd" {
			return errors.New("refused")
		}
		return record(name, args...)
	}
	calls = nil
	if err := firewalld(func() bool { return false }, func(string) bool { return true }, failing); err == nil || len(calls) != 0 {
		t.Errorf("the firewall must not start before its services are allowed: %v %v", err, calls)
	}
}
