package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

const (
	Device        = "warp0"
	keepalive     = 25
	blackholePref = "4096"
)

type Runner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

func Exec(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

type DesiredFunc func() (*warpstackv1.NodeMesh, error)

type Manager struct {
	device   string
	keyPath  string
	desired  DesiredFunc
	interval time.Duration
	logger   *slog.Logger
	run      Runner

	applied [sha256.Size]byte
	synced  bool
}

func New(device, keyPath string, desired DesiredFunc, interval time.Duration, logger *slog.Logger) *Manager {
	return &Manager{device: device, keyPath: keyPath, desired: desired, interval: interval, logger: logger, run: Exec}
}

func (m *Manager) Name() string {
	return "mesh"
}

func (m *Manager) Init(ctx context.Context) error {
	return nil
}

func (m *Manager) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		if err := m.Sync(ctx); err != nil && ctx.Err() == nil {
			m.logger.Warn("mesh sync failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type link struct {
	up    bool
	addrs []netip.Prefix
}

func parseLink(data []byte) (link, error) {
	var links []struct {
		Flags    []string `json:"flags"`
		AddrInfo []struct {
			Local     string `json:"local"`
			PrefixLen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(data, &links); err != nil {
		return link{}, fmt.Errorf("parse ip output: %w", err)
	}
	var l link
	for _, entry := range links {
		l.up = l.up || slices.Contains(entry.Flags, "UP")
		for _, info := range entry.AddrInfo {
			if a, err := netip.ParseAddr(info.Local); err == nil {
				l.addrs = append(l.addrs, netip.PrefixFrom(a, info.PrefixLen))
			}
		}
	}
	return l, nil
}

func (m *Manager) Sync(ctx context.Context) error {
	want, err := m.desired()
	if err != nil {
		return fmt.Errorf("desired mesh: %w", err)
	}
	out, showErr := m.run(ctx, "", "ip", "-j", "addr", "show", "dev", m.device)
	exists := showErr == nil
	if want == nil {
		if exists {
			if _, err := m.run(ctx, "", "ip", "link", "del", "dev", m.device); err != nil {
				return err
			}
			m.logger.Info("mesh removed", "device", m.device)
		}
		m.synced = false
		return nil
	}
	prefix, err := netip.ParsePrefix(want.GetPrefix())
	if err != nil {
		return fmt.Errorf("mesh prefix %q: %w", want.GetPrefix(), err)
	}
	addr, err := netip.ParseAddr(want.GetAddress())
	if err != nil {
		return fmt.Errorf("mesh address %q: %w", want.GetAddress(), err)
	}
	private, _, err := ReadKey(m.keyPath)
	if err != nil {
		return fmt.Errorf("mesh key: %w", err)
	}

	var have link
	if exists {
		if have, err = parseLink(out); err != nil {
			return err
		}
	} else {
		if _, err := m.run(ctx, "", "ip", "link", "add", "dev", m.device, "type", "wireguard"); err != nil {
			return err
		}
		m.synced = false
		m.logger.Info("mesh device created", "device", m.device)
	}

	conf := Render(private, want)
	sum := sha256.Sum256([]byte(conf))
	if !m.synced || sum != m.applied {
		if _, err := m.run(ctx, conf, "wg", "syncconf", m.device, "/dev/stdin"); err != nil {
			return err
		}
		m.logger.Info("mesh peers applied", "device", m.device, "peers", len(want.GetPeers()), "port", want.GetPort())
	}

	own := netip.PrefixFrom(addr, NodeBits)
	present := false
	for _, p := range have.addrs {
		switch {
		case p == own:
			present = true
		case prefix.Contains(p.Addr()):
			if _, err := m.run(ctx, "", "ip", "addr", "del", p.String(), "dev", m.device); err != nil {
				return err
			}
			m.logger.Info("mesh address removed", "address", p)
		}
	}
	if !present {
		if _, err := m.run(ctx, "", "ip", "addr", "add", own.String(), "dev", m.device); err != nil {
			return err
		}
		m.logger.Info("mesh address added", "address", own)
	}
	if !have.up {
		if _, err := m.run(ctx, "", "ip", "link", "set", "dev", m.device, "up"); err != nil {
			return err
		}
	}
	if !m.synced {
		if _, err := m.run(ctx, "", "ip", "-6", "route", "replace", "unreachable", prefix.String(), "metric", blackholePref); err != nil {
			return err
		}
	}
	m.applied, m.synced = sum, true
	return nil
}

type PeerStatus struct {
	Name      string
	Address   string
	Endpoint  string
	Handshake time.Time
	Received  uint64
	Sent      uint64
}

func ParseDump(data []byte, m *warpstackv1.NodeMesh) ([]PeerStatus, error) {
	names := make(map[string]*warpstackv1.MeshPeer, len(m.GetPeers()))
	for _, p := range m.GetPeers() {
		names[p.GetPublicKey()] = p
	}
	var out []PeerStatus
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, line := range lines {
		if i == 0 || line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 8 {
			return nil, fmt.Errorf("wg dump line %d has %d fields, want 8", i+1, len(f))
		}
		s := PeerStatus{Name: "unknown", Endpoint: f[2]}
		if p, ok := names[f[0]]; ok {
			s.Name, s.Address = p.GetName(), p.GetAddress()
			delete(names, f[0])
		}
		seconds, err := strconv.ParseInt(f[4], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("wg dump line %d: handshake %q: %w", i+1, f[4], err)
		}
		if seconds > 0 {
			s.Handshake = time.Unix(seconds, 0)
		}
		s.Received, _ = strconv.ParseUint(f[5], 10, 64)
		s.Sent, _ = strconv.ParseUint(f[6], 10, 64)
		out = append(out, s)
	}
	for _, p := range names {
		out = append(out, PeerStatus{Name: p.GetName(), Address: p.GetAddress(), Endpoint: "not configured"})
	}
	slices.SortFunc(out, func(a, b PeerStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func Status(ctx context.Context, run Runner, device string, m *warpstackv1.NodeMesh) ([]PeerStatus, error) {
	out, err := run(ctx, "", "wg", "show", device, "dump")
	if err != nil {
		return nil, err
	}
	return ParseDump(out, m)
}

const MaxHandshakeAge = 3 * time.Minute

func Check(ctx context.Context, run Runner, device string, m *warpstackv1.NodeMesh, now time.Time) ([]PeerStatus, []string, error) {
	peers, err := Status(ctx, run, device, m)
	if err != nil {
		return nil, nil, err
	}
	var problems []string
	for _, p := range peers {
		switch {
		case p.Address == "":
			problems = append(problems, fmt.Sprintf("%s: peer on the device is not in the node config", p.Endpoint))
		case p.Endpoint == "not configured":
			problems = append(problems, fmt.Sprintf("%s: not on the device yet", p.Name))
		case p.Handshake.IsZero():
			problems = append(problems, fmt.Sprintf("%s: no handshake", p.Name))
		case now.Sub(p.Handshake) > MaxHandshakeAge:
			problems = append(problems, fmt.Sprintf("%s: last handshake %s ago", p.Name, now.Sub(p.Handshake).Round(time.Second)))
		default:
			if _, err := run(ctx, "", "ping", "-6", "-n", "-q", "-c", "1", "-W", "2", p.Address); err != nil {
				problems = append(problems, fmt.Sprintf("%s: handshake ok but no ping reply from %s", p.Name, p.Address))
			}
		}
	}
	return peers, problems, nil
}
