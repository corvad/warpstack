package install

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	BinaryPath         = "/usr/local/bin/corticald"
	ConfigDir          = "/etc/warpstack"
	NodeConfigPath     = ConfigDir + "/node.txtpb"
	SecretsPath        = ConfigDir + "/secrets"
	StateDir           = "/var/lib/warpstack"
	ZoneDir            = StateDir + "/zones"
	pendingPath        = StateDir + "/restart-pending"
	WebDir             = StateDir + "/www"
	ReleaseDir         = StateDir + "/release"
	GeoDir             = StateDir + "/geoip"
	NTPStateDir        = StateDir + "/ntp"
	STUNStateDir       = StateDir + "/stun"
	PrintDir           = StateDir + "/daemons"
	SysupdateStatePath = StateDir + "/sysupdate.json"
	TLSDir             = ConfigDir + "/tls"
	unitDir            = "/etc/systemd/system"
	chronyConfPath     = "/etc/chrony.conf"
	AuthorizedKeysPath = ConfigDir + "/authorized_keys"
	sshdDropinPath     = "/etc/ssh/sshd_config.d/99-warpstack-keys.conf"
	MeshKeyPath        = "/etc/warpstack/mesh.key"
	meshIPSet          = "warpstack-mesh"
	meshZone           = "warpstack-mesh"
)

var unitOrder = []string{
	"warpstack-bgpd.service",
	"warpstack-dnsd.service",
	"warpstack-httpd.service",
	"warpstack-ntpd.service",
	"warpstack-stund.service",
	"warpstack-gossip.service",
	"warpstack-apply.path",
	"warpstack-certs.path",
	"warpstack-certs.timer",
	"warpstack-sites.path",
	"warpstack-sysupdate.timer",
	"corticald.service",
}

var units = map[string]string{
	"warpstack-bgpd.service": `[Unit]
Description=warpstack BGP speaker
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald bgpd
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`,
	"warpstack-dnsd.service": `[Unit]
Description=warpstack authoritative DNS
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald dnsd
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`,
	"warpstack-httpd.service": `[Unit]
Description=warpstack static web server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald httpd
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=/var/lib/warpstack/release/sites-staging /var/lib/warpstack/release/inbox
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
`,
	"warpstack-ntpd.service": `[Unit]
Description=warpstack NTP server
After=network-online.target chronyd.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald ntpd
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN
ProtectSystem=strict
ReadWritePaths=/var/lib/warpstack/geoip /var/lib/warpstack/ntp
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
`,
	"warpstack-stund.service": `[Unit]
Description=warpstack STUN server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald stund
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=/var/lib/warpstack/stun
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
`,
	"warpstack-gossip.service": `[Unit]
Description=warpstack release gossip
After=network-online.target corticald.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald gossipd
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=/var/lib/warpstack/release
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes

[Install]
WantedBy=multi-user.target
`,
	"warpstack-apply.path": `[Unit]
Description=warpstack release inbox

[Path]
PathExists=/var/lib/warpstack/release/inbox/pending.sig

[Install]
WantedBy=multi-user.target
`,
	"warpstack-apply.service": `[Unit]
Description=warpstack release apply

[Service]
Type=oneshot
ExecStart=/usr/local/bin/corticald release apply-pending
`,
	"warpstack-certs.path": `[Unit]
Description=warpstack certificate inbox

[Path]
PathExists=/var/lib/warpstack/release/inbox/certs.ready
Unit=warpstack-certs-apply.service

[Install]
WantedBy=multi-user.target
`,
	"warpstack-certs-apply.service": `[Unit]
Description=warpstack certificate install

[Service]
Type=oneshot
ExecStart=/usr/local/bin/corticald certs apply-pending
`,
	"warpstack-sites.path": `[Unit]
Description=warpstack external site inbox

[Path]
PathExists=/var/lib/warpstack/release/inbox/sites.ready
Unit=warpstack-sites-apply.service

[Install]
WantedBy=multi-user.target
`,
	"warpstack-sites-apply.service": `[Unit]
Description=warpstack external site install

[Service]
Type=oneshot
ExecStart=/usr/local/bin/corticald site apply-pending
`,
	"warpstack-certs.timer": `[Unit]
Description=warpstack certificate renewal check

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
RandomizedDelaySec=10min
Unit=warpstack-certs-renew.service

[Install]
WantedBy=timers.target
`,
	"warpstack-certs-renew.service": `[Unit]
Description=warpstack certificate renewal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/corticald certs renew
`,
	"warpstack-sysupdate.timer": `[Unit]
Description=warpstack weekly OS upgrade and staggered reboot check

[Timer]
OnCalendar=hourly
RandomizedDelaySec=5min
Persistent=true
Unit=warpstack-sysupdate.service

[Install]
WantedBy=timers.target
`,
	"warpstack-sysupdate.service": `[Unit]
Description=warpstack weekly OS upgrade and health-gated reboot
After=network-online.target corticald.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/corticald sysupdate run
`,
	"corticald.service": `[Unit]
Description=warpstack node agent
After=network-online.target warpstack-bgpd.service warpstack-dnsd.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/corticald run
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`,
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func Dirs() error {
	if err := os.MkdirAll(ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", ConfigDir, err)
	}
	if err := os.MkdirAll(ZoneDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", ZoneDir, err)
	}
	if err := os.MkdirAll(WebDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", WebDir, err)
	}
	if err := os.MkdirAll(TLSDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", TLSDir, err)
	}
	for _, dir := range []string{GeoDir, NTPStateDir, STUNStateDir, PrintDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(ReleaseDir, "inbox"), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", ReleaseDir, err)
	}
	for _, sub := range []string{"sites", "sites-staging"} {
		if err := os.MkdirAll(filepath.Join(ReleaseDir, sub), 0o755); err != nil {
			return fmt.Errorf("create %s/%s: %w", ReleaseDir, sub, err)
		}
	}
	return nil
}

type Changes struct {
	Binary bool
	Config bool
	Zones  bool
	Web    bool
	Prints map[string]string
}

var printedUnits = []string{"warpstack-bgpd.service", "warpstack-dnsd.service", "warpstack-httpd.service", "warpstack-ntpd.service", "warpstack-stund.service"}

func RunningPrints() map[string]string {
	out := map[string]string{}
	for _, unit := range printedUnits {
		if data, err := os.ReadFile(filepath.Join(PrintDir, unit)); err == nil {
			out[unit] = strings.TrimSpace(string(data))
		}
	}
	return out
}

func recordPrint(unit, print string) error {
	path := filepath.Join(PrintDir, unit)
	if print == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, []byte(print+"\n"), 0o644)
}

func fileDigest(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func restartPending() bool {
	_, err := os.Stat(pendingPath)
	return err == nil
}

func Binary() (bool, error) {
	self, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("locate running binary: %w", err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return false, fmt.Errorf("resolve running binary: %w", err)
	}
	if self == BinaryPath {
		return restartPending(), nil
	}
	want, err := fileDigest(self)
	if err != nil {
		return false, fmt.Errorf("hash running binary: %w", err)
	}
	have, err := fileDigest(BinaryPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("hash installed binary: %w", err)
	}
	if err == nil && bytes.Equal(want, have) {
		return restartPending(), nil
	}
	src, err := os.Open(self)
	if err != nil {
		return false, fmt.Errorf("open running binary: %w", err)
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(BinaryPath), ".corticald-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temp binary: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return false, fmt.Errorf("copy binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return false, fmt.Errorf("chmod binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close binary: %w", err)
	}
	if err := os.WriteFile(pendingPath, nil, 0o644); err != nil {
		return false, fmt.Errorf("mark restart pending: %w", err)
	}
	if err := os.Rename(tmp.Name(), BinaryPath); err != nil {
		return false, fmt.Errorf("install binary: %w", err)
	}
	return true, nil
}

var seededServices = []string{"ssh", "dns", "http", "https", "ntp"}

func FirewallActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "firewalld").Run() == nil
}

func firewalld(active func() bool, have func(string) bool, run func(name string, args ...string) error) error {
	if active() {
		return nil
	}
	if !have("firewall-offline-cmd") {
		if err := run("dnf", "-y", "install", "firewalld"); err != nil {
			return err
		}
	}
	for _, service := range seededServices {
		if err := run("firewall-offline-cmd", "--add-service="+service); err != nil {
			return err
		}
	}
	return run("systemctl", "enable", "--now", "firewalld.service")
}

func Firewalld() error {
	return firewalld(FirewallActive, func(tool string) bool {
		_, err := exec.LookPath(tool)
		return err == nil
	}, run)
}

func Firewall(neighbors []netip.Addr) error {
	if !FirewallActive() {
		return nil
	}
	for _, service := range []string{"dns", "http", "https", "ntp"} {
		if err := run("firewall-cmd", "--permanent", "--add-service="+service); err != nil {
			return err
		}
	}
	for _, port := range []string{"2002/udp", "2002/tcp", "5319/udp", "5319/tcp", "3478/udp", "4460/tcp"} {
		if err := run("firewall-cmd", "--permanent", "--add-port="+port); err != nil {
			return err
		}
	}
	for _, n := range neighbors {
		family := "ipv4"
		if n.Is6() {
			family = "ipv6"
		}
		rule := fmt.Sprintf(`rule family="%s" source address="%s" port port="179" protocol="tcp" accept`, family, n)
		if err := run("firewall-cmd", "--permanent", "--add-rich-rule="+rule); err != nil {
			return err
		}
	}
	return run("firewall-cmd", "--reload")
}

func unitAction(name string, ch Changes, rewritten, active bool, running string) string {
	if rewritten || !active {
		return "restart"
	}
	if ch.Binary {
		if !slices.Contains(printedUnits, name) || ch.Prints[name] == "" || ch.Prints[name] != running {
			return "restart"
		}
	}
	switch name {
	case "warpstack-dnsd.service":
		if ch.Config {
			return "restart"
		}
		if ch.Zones {
			return "reload"
		}
	case "warpstack-httpd.service":
		if ch.Config {
			return "restart"
		}
		if ch.Web {
			return "reload"
		}
	case "warpstack-ntpd.service", "corticald.service":
		if ch.Config {
			return "restart"
		}
	}
	return ""
}

func chronyConf(servers []string) string {
	var b strings.Builder
	b.WriteString("# written by corticald join from time_sources in the cluster config\n")
	for _, s := range servers {
		fmt.Fprintf(&b, "server %s iburst minpoll 6 maxpoll 6\n", s)
	}
	b.WriteString("driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\nport 0\n")
	return b.String()
}

func Chrony(servers []string) error {
	if len(servers) == 0 {
		return nil
	}
	if _, err := os.Stat("/usr/sbin/chronyd"); err != nil {
		if err := run("dnf", "-y", "install", "chrony"); err != nil {
			return err
		}
	}
	want := chronyConf(servers)
	old, err := os.ReadFile(chronyConfPath)
	changed := err != nil || string(old) != want
	if changed {
		if err == nil {
			if _, statErr := os.Stat(chronyConfPath + ".dist"); errors.Is(statErr, fs.ErrNotExist) {
				if err := os.WriteFile(chronyConfPath+".dist", old, 0o644); err != nil {
					return fmt.Errorf("keep the original chrony config: %w", err)
				}
			}
		}
		if err := os.WriteFile(chronyConfPath, []byte(want), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", chronyConfPath, err)
		}
	}
	if err := run("systemctl", "enable", "chronyd.service"); err != nil {
		return err
	}
	if changed || exec.Command("systemctl", "is-active", "--quiet", "chronyd.service").Run() != nil {
		return run("systemctl", "restart", "chronyd.service")
	}
	return nil
}

func ServiceUnits() []string {
	var out []string
	for _, name := range unitOrder {
		if strings.HasSuffix(name, ".service") {
			out = append(out, name)
		}
	}
	return out
}

func Units(ch Changes) error {
	rewritten := make(map[string]bool, len(units))
	names := slices.Sorted(maps.Keys(units))
	for _, name := range names {
		path := filepath.Join(unitDir, name)
		if old, err := os.ReadFile(path); err == nil && string(old) == units[name] {
			continue
		}
		if err := os.WriteFile(path, []byte(units[name]), 0o644); err != nil {
			return fmt.Errorf("write unit %s: %w", name, err)
		}
		rewritten[name] = true
	}
	if len(rewritten) > 0 {
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	running := RunningPrints()
	for _, name := range unitOrder {
		if err := run("systemctl", "enable", name); err != nil {
			return err
		}
		active := exec.Command("systemctl", "is-active", "--quiet", name).Run() == nil
		action := unitAction(name, ch, rewritten[name], active, running[name])
		if action == "" {
			continue
		}
		if err := run("systemctl", action, name); err != nil {
			return err
		}
		if action == "restart" && slices.Contains(printedUnits, name) {
			if err := recordPrint(name, ch.Prints[name]); err != nil {
				return fmt.Errorf("record build of %s: %w", name, err)
			}
		}
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("clear restart marker: %w", err)
	}
	return nil
}

func WireGuard() error {
	if _, err := os.Stat("/usr/bin/wg"); err != nil {
		if err := run("dnf", "-y", "install", "wireguard-tools"); err != nil {
			if epelErr := run("dnf", "-y", "install", "epel-release"); epelErr != nil {
				return err
			}
			if err := run("dnf", "-y", "install", "wireguard-tools"); err != nil {
				return err
			}
		}
	}
	if err := run("modprobe", "wireguard"); err != nil {
		release, unameErr := exec.Command("uname", "-r").Output()
		if unameErr != nil {
			return err
		}
		if extraErr := run("dnf", "-y", "install", "kernel-modules-extra-"+strings.TrimSpace(string(release))); extraErr != nil {
			return fmt.Errorf("the wireguard kernel module is not available: %w", err)
		}
		return run("modprobe", "wireguard")
	}
	return nil
}

type commander func(args ...string) (string, error)

func firewallCmd(args ...string) (string, error) {
	out, err := exec.Command("firewall-cmd", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("firewall-cmd %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func meshRule(port uint32) string {
	return fmt.Sprintf(`rule family="ipv4" source ipset="%s" port port="%d" protocol="udp" accept`, meshIPSet, port)
}

func meshFirewall(fw commander, device string, port uint32, peers []netip.Addr, inside []uint32) error {
	sets, err := fw("--permanent", "--get-ipsets")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(sets), meshIPSet) {
		if _, err := fw("--permanent", "--new-ipset="+meshIPSet, "--type=hash:ip"); err != nil {
			return err
		}
	}
	entries, err := fw("--permanent", "--ipset="+meshIPSet, "--get-entries")
	if err != nil {
		return err
	}
	have := strings.Fields(entries)
	want := make([]string, 0, len(peers))
	for _, p := range peers {
		want = append(want, p.String())
	}
	for _, e := range want {
		if !slices.Contains(have, e) {
			if _, err := fw("--permanent", "--ipset="+meshIPSet, "--add-entry="+e); err != nil {
				return err
			}
		}
	}
	for _, e := range have {
		if !slices.Contains(want, e) {
			if _, err := fw("--permanent", "--ipset="+meshIPSet, "--remove-entry="+e); err != nil {
				return err
			}
		}
	}

	rules, err := fw("--permanent", "--list-rich-rules")
	if err != nil {
		return err
	}
	rule := meshRule(port)
	present := false
	for _, r := range strings.Split(rules, "\n") {
		r = strings.TrimSpace(r)
		switch {
		case r == rule:
			present = true
		case strings.Contains(r, `ipset="`+meshIPSet+`"`):
			if _, err := fw("--permanent", "--remove-rich-rule="+r); err != nil {
				return err
			}
		}
	}
	if !present {
		if _, err := fw("--permanent", "--add-rich-rule="+rule); err != nil {
			return err
		}
	}

	zones, err := fw("--permanent", "--get-zones")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(zones), meshZone) {
		if _, err := fw("--permanent", "--new-zone="+meshZone); err != nil {
			return err
		}
	}
	bound, err := fw("--permanent", "--zone="+meshZone, "--list-interfaces")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(bound), device) {
		if _, err := fw("--permanent", "--zone="+meshZone, "--add-interface="+device); err != nil {
			return err
		}
	}

	open, err := fw("--permanent", "--zone="+meshZone, "--list-ports")
	if err != nil {
		return err
	}
	havePorts := strings.Fields(open)
	wantPorts := make([]string, 0, len(inside))
	for _, p := range inside {
		wantPorts = append(wantPorts, fmt.Sprintf("%d/tcp", p))
	}
	for _, p := range wantPorts {
		if !slices.Contains(havePorts, p) {
			if _, err := fw("--permanent", "--zone="+meshZone, "--add-port="+p); err != nil {
				return err
			}
		}
	}
	for _, p := range havePorts {
		if !slices.Contains(wantPorts, p) {
			if _, err := fw("--permanent", "--zone="+meshZone, "--remove-port="+p); err != nil {
				return err
			}
		}
	}
	return nil
}

const sshdDropinContent = "Match User root\n    AuthorizedKeysFile .ssh/authorized_keys " + AuthorizedKeysPath + "\n"

func authorizedKeys(keysPath, dropinPath string, keys []string, reload func() error) error {
	var b strings.Builder
	for _, k := range keys {
		line := strings.TrimSpace(k)
		if line != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	want := b.String()
	if want == "" {
		if err := os.Remove(keysPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", keysPath, err)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(keysPath), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(keysPath), err)
	}
	if have, err := os.ReadFile(keysPath); err != nil || string(have) != want {
		tmp, err := os.CreateTemp(filepath.Dir(keysPath), ".authorized_keys-*.tmp")
		if err != nil {
			return fmt.Errorf("create temp %s: %w", keysPath, err)
		}
		defer os.Remove(tmp.Name())
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			return fmt.Errorf("chmod %s: %w", keysPath, err)
		}
		if _, err := tmp.WriteString(want); err != nil {
			tmp.Close()
			return fmt.Errorf("write %s: %w", keysPath, err)
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return fmt.Errorf("sync %s: %w", keysPath, err)
		}
		if err := tmp.Close(); err != nil {
			return fmt.Errorf("close %s: %w", keysPath, err)
		}
		if err := os.Rename(tmp.Name(), keysPath); err != nil {
			return fmt.Errorf("install %s: %w", keysPath, err)
		}
	}
	if _, err := os.Stat(filepath.Dir(dropinPath)); err != nil {
		return nil
	}
	if have, err := os.ReadFile(dropinPath); err == nil && string(have) == sshdDropinContent {
		return nil
	}
	if err := os.WriteFile(dropinPath, []byte(sshdDropinContent), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", dropinPath, err)
	}
	if reload != nil {
		return reload()
	}
	return nil
}

func AuthorizedKeys(keys []string) error {
	return authorizedKeys(AuthorizedKeysPath, sshdDropinPath, keys, func() error {
		return run("systemctl", "reload", "sshd")
	})
}

func MeshFirewall(device string, port uint32, peers []netip.Addr, inside []uint32) error {
	if !FirewallActive() {
		return nil
	}
	return meshFirewall(firewallCmd, device, port, peers, inside)
}

const (
	jobsZone       = "warpstack-jobs"
	jobsOutPolicy  = "ws-jobs-out"
	jobsMeshPolicy = "ws-jobs-mesh"
)

func syncPorts(fw commander, scope string, want []uint32) error {
	open, err := fw("--permanent", scope, "--list-ports")
	if err != nil {
		return err
	}
	have := strings.Fields(open)
	wanted := make([]string, 0, len(want))
	for _, p := range want {
		wanted = append(wanted, fmt.Sprintf("%d/tcp", p))
	}
	for _, p := range wanted {
		if !slices.Contains(have, p) {
			if _, err := fw("--permanent", scope, "--add-port="+p); err != nil {
				return err
			}
		}
	}
	for _, p := range have {
		if !slices.Contains(wanted, p) {
			if _, err := fw("--permanent", scope, "--remove-port="+p); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensurePolicy(fw commander, policies []string, name, ingress, egress, target string) error {
	scope := "--policy=" + name
	if !slices.Contains(policies, name) {
		if _, err := fw("--permanent", "--new-policy="+name); err != nil {
			return err
		}
	}
	for _, side := range []struct{ kind, zone string }{{"ingress", ingress}, {"egress", egress}} {
		listed, err := fw("--permanent", scope, "--list-"+side.kind+"-zones")
		if err != nil {
			return err
		}
		have := strings.Fields(listed)
		if !slices.Contains(have, side.zone) {
			if _, err := fw("--permanent", scope, "--add-"+side.kind+"-zone="+side.zone); err != nil {
				return err
			}
		}
		for _, z := range have {
			if z != side.zone {
				if _, err := fw("--permanent", scope, "--remove-"+side.kind+"-zone="+z); err != nil {
					return err
				}
			}
		}
	}
	current, err := fw("--permanent", scope, "--get-target")
	if err != nil {
		return err
	}
	if strings.TrimSpace(current) != target {
		if _, err := fw("--permanent", scope, "--set-target="+target); err != nil {
			return err
		}
	}
	return nil
}

func jobsFirewall(fw commander, bridge string, local, overMesh []uint32) error {
	uplink, err := fw("--get-default-zone")
	if err != nil {
		return err
	}
	uplink = strings.TrimSpace(uplink)
	if uplink == "" || uplink == jobsZone || uplink == meshZone {
		return fmt.Errorf("firewalld default zone %q cannot carry container traffic to the internet", uplink)
	}
	zones, err := fw("--permanent", "--get-zones")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(zones), jobsZone) {
		if _, err := fw("--permanent", "--new-zone="+jobsZone); err != nil {
			return err
		}
	}
	bound, err := fw("--permanent", "--zone="+jobsZone, "--list-interfaces")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(bound), bridge) {
		if _, err := fw("--permanent", "--zone="+jobsZone, "--add-interface="+bridge); err != nil {
			return err
		}
	}
	if err := syncPorts(fw, "--zone="+jobsZone, local); err != nil {
		return err
	}
	listed, err := fw("--permanent", "--get-policies")
	if err != nil {
		return err
	}
	policies := strings.Fields(listed)
	if err := ensurePolicy(fw, policies, jobsOutPolicy, jobsZone, uplink, "ACCEPT"); err != nil {
		return err
	}
	if err := ensurePolicy(fw, policies, jobsMeshPolicy, jobsZone, meshZone, "CONTINUE"); err != nil {
		return err
	}
	return syncPorts(fw, "--policy="+jobsMeshPolicy, overMesh)
}

func JobsFirewall(bridge string, local, overMesh []uint32) error {
	if !FirewallActive() {
		return nil
	}
	return jobsFirewall(firewallCmd, bridge, local, overMesh)
}

const (
	journalDir  = "/var/log/journal"
	journalConf = "/etc/systemd/journald.conf.d/warpstack.conf"
	journalText = "[Journal]\nStorage=persistent\nSystemMaxUse=300M\n"
)

func Journal() error {
	if have, err := os.ReadFile(journalConf); err == nil && string(have) == journalText {
		return nil
	}
	if err := os.MkdirAll(journalDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(journalConf), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(journalConf, []byte(journalText), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "restart", "systemd-journald.service"); err != nil {
		return err
	}
	return run("journalctl", "--flush")
}
