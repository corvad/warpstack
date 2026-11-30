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
	BinaryPath     = "/usr/local/bin/corticald"
	ConfigDir      = "/etc/warpstack"
	NodeConfigPath = ConfigDir + "/node.txtpb"
	SecretsPath    = ConfigDir + "/secrets"
	StateDir       = "/var/lib/warpstack"
	ZoneDir        = StateDir + "/zones"
	pendingPath    = StateDir + "/restart-pending"
	WebDir         = StateDir + "/www"
	ReleaseDir     = StateDir + "/release"
	GeoDir         = StateDir + "/geoip"
	NTPStateDir    = StateDir + "/ntp"
	STUNStateDir   = StateDir + "/stun"
	PrintDir       = StateDir + "/daemons"
	TLSDir         = ConfigDir + "/tls"
	unitDir        = "/etc/systemd/system"
	chronyConfPath = "/etc/chrony.conf"
	MeshKeyPath    = "/etc/warpstack/mesh.key"
	meshIPSet      = "warpstack-mesh"
	meshZone       = "warpstack-mesh"
)

var unitOrder = []string{"warpstack-bgpd.service", "warpstack-dnsd.service", "warpstack-httpd.service", "warpstack-ntpd.service", "warpstack-stund.service", "warpstack-gossip.service", "warpstack-apply.path", "warpstack-certs.path", "warpstack-certs.timer", "corticald.service"}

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
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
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
		if err := run("systemctl", "restart", name); err != nil {
			return err
		}
	}
	return nil
}
