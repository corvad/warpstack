package conntrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	Table      = "warpstack_untracked"
	MinEntries = 131072
	MinBuckets = 32768
	MinRecvMax = 16 << 20
	MinSendMax = 16 << 20
	MinBacklog = 16384

	countFile   = "proc/sys/net/netfilter/nf_conntrack_count"
	maxFile     = "proc/sys/net/netfilter/nf_conntrack_max"
	bucketsFile = "sys/module/nf_conntrack/parameters/hashsize"
	udpFile     = "proc/net/snmp"
	rmemFile    = "proc/sys/net/core/rmem_max"
	wmemFile    = "proc/sys/net/core/wmem_max"
	backlogFile = "proc/sys/net/core/netdev_max_backlog"
)

type Runner func(ctx context.Context, stdin string, args ...string) ([]byte, error)

func Exec(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

type Manager struct {
	ports    []uint16
	interval time.Duration
	logger   *slog.Logger
	root     string
	nft      Runner
}

func New(ports []uint16, interval time.Duration, logger *slog.Logger) *Manager {
	return &Manager{ports: ports, interval: interval, logger: logger, root: "/", nft: Exec}
}

func (m *Manager) Name() string {
	return "conntrack"
}

func (m *Manager) Init(ctx context.Context) error {
	return nil
}

func (m *Manager) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		if err := m.Sync(ctx); err != nil && ctx.Err() == nil {
			m.logger.Warn("conntrack sync failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func portSet(ports []uint16) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.FormatUint(uint64(p), 10)
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func Tag(ports []uint16) string {
	sum := sha256.Sum256([]byte("v1 " + portSet(ports)))
	return "ws-" + hex.EncodeToString(sum[:6])
}

func Ruleset(ports []uint16) string {
	set := portSet(ports)
	return "table inet " + Table + "\n" +
		"delete table inet " + Table + "\n" +
		"table inet " + Table + " {\n" +
		"\tchain prerouting {\n" +
		"\t\ttype filter hook prerouting priority raw; policy accept;\n" +
		"\t\tfib daddr type local udp dport " + set + " notrack comment \"" + Tag(ports) + "\"\n" +
		"\t}\n" +
		"\tchain output {\n" +
		"\t\ttype filter hook output priority raw; policy accept;\n" +
		"\t\tudp sport " + set + " notrack\n" +
		"\t}\n" +
		"}\n"
}

func readInt(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func (m *Manager) raise(file string, want int) error {
	path := filepath.Join(m.root, file)
	have, err := readInt(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if have >= want {
		return nil
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(want)+"\n"), 0o644); err != nil {
		return err
	}
	m.logger.Info("conntrack limit raised", "file", "/"+file, "from", have, "to", want)
	return nil
}

func (m *Manager) Sync(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(m.root, maxFile)); err != nil {
		return nil
	}
	sizeErr := errors.Join(
		m.raise(bucketsFile, MinBuckets),
		m.raise(maxFile, MinEntries),
		m.raise(rmemFile, MinRecvMax),
		m.raise(wmemFile, MinSendMax),
		m.raise(backlogFile, MinBacklog),
	)
	if len(m.ports) == 0 {
		return sizeErr
	}
	if out, err := m.nft(ctx, "", "list", "table", "inet", Table); err == nil && bytes.Contains(out, []byte(Tag(m.ports))) {
		return sizeErr
	}
	if _, err := m.nft(ctx, Ruleset(m.ports), "-f", "-"); err != nil {
		return errors.Join(sizeErr, err)
	}
	m.logger.Info("untracked rules applied", "table", Table, "udp_ports", portSet(m.ports))
	return sizeErr
}

type Stats struct {
	Entries int
	Max     int
}

func Read(root string) (Stats, bool) {
	entries, err := readInt(filepath.Join(root, countFile))
	if err != nil {
		return Stats{}, false
	}
	limit, err := readInt(filepath.Join(root, maxFile))
	if err != nil {
		return Stats{}, false
	}
	return Stats{Entries: entries, Max: limit}, true
}

func udpStat(root, field string) (uint64, bool) {
	data, err := os.ReadFile(filepath.Join(root, udpFile))
	if err != nil {
		return 0, false
	}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "Udp:" {
			continue
		}
		if names == nil {
			names = fields
			continue
		}
		for i, name := range names {
			if name == field && i < len(fields) {
				v, err := strconv.ParseUint(fields[i], 10, 64)
				return v, err == nil
			}
		}
	}
	return 0, false
}

func UDPReceiveErrors(root string) (uint64, bool) {
	return udpStat(root, "RcvbufErrors")
}

func UDPSendErrors(root string) (uint64, bool) {
	return udpStat(root, "SndbufErrors")
}
