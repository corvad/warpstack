// Package sysupdate coordinates weekly OS package upgrades and staggered
// reboots across the warpstack fleet. Each node is assigned a deterministic
// non-overlapping weekly maintenance window derived from the sorted cluster
// membership, and reboots are gated on WireGuard mesh health so at most
// MaxDown nodes (including self) are unavailable simultaneously.
package sysupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxDown is the maximum number of nodes allowed to be down
	// simultaneously (including this node) before a reboot is refused.
	DefaultMaxDown = 2

	// DefaultDrainWait is how long to wait after stopping warpstack-bgpd
	// so BGP route withdrawals propagate before rebooting.
	DefaultDrainWait = 10 * time.Second

	// weeklyRebootAge triggers a clean weekly reboot inside the node's
	// slot even if dnf needs-restarting reports no pending kernel/library
	// updates.
	weeklyRebootAge = 6 * 24 * time.Hour

	weekDuration = 7 * 24 * time.Hour
	maxWindow    = 6 * time.Hour
)

// Runner executes a system command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// MeshCheckFn returns the total number of configured mesh peers and a list of
// currently unhealthy/unreachable peer descriptions.
type MeshCheckFn func(ctx context.Context, now time.Time) (peerCount int, problems []string, err error)

// Exec runs a command via os/exec.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ProcUptime reads system uptime from /proc/uptime.
func ProcUptime() (time.Duration, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("empty /proc/uptime")
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/uptime: %w", err)
	}
	return time.Duration(secs * float64(time.Second)), nil
}

// State records the most recent completed maintenance run on disk.
type State struct {
	Week        string    `json:"week,omitempty"`
	LastUpgrade time.Time `json:"last_upgrade,omitempty"`
	LastReboot  time.Time `json:"last_reboot,omitempty"`
}

// Options controls a single Run invocation.
type Options struct {
	DryRun bool
	Force  bool
}

// Report describes a node's maintenance schedule and current readiness.
type Report struct {
	Node         string
	Slot         int
	Total        int
	Week         string
	WindowStart  time.Time
	WindowEnd    time.Time
	InWindow     bool
	DoneThisWeek bool
	Uptime       time.Duration
	NeedsReboot  bool
	RebootReason string
	PeersTotal   int
	PeersDown    int
	DownProblems []string
	MeshErr      error
	State        State
}

// Updater executes weekly OS upgrades and health-gated reboots.
type Updater struct {
	StatePath string
	MaxDown   int
	DrainWait time.Duration
	RunCmd    Runner
	MeshCheck MeshCheckFn
	Uptime    func() (time.Duration, error)
	Now       func() time.Time
	Sleep     func(ctx context.Context, d time.Duration) error
	Logger    *slog.Logger
}

func (u *Updater) initDefaults() {
	if u.MaxDown <= 0 {
		u.MaxDown = DefaultMaxDown
	}
	if u.DrainWait == 0 {
		u.DrainWait = DefaultDrainWait
	}
	if u.RunCmd == nil {
		u.RunCmd = Exec
	}
	if u.Uptime == nil {
		u.Uptime = ProcUptime
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.Sleep == nil {
		u.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	if u.Logger == nil {
		u.Logger = slog.Default()
	}
}

// Slot returns the deterministic 0-based index of self in the sorted unique set
// of cluster members (self + peers).
func Slot(self string, peers []string) (index, total int) {
	seen := make(map[string]struct{}, len(peers)+1)
	members := make([]string, 0, len(peers)+1)
	if self != "" {
		seen[self] = struct{}{}
		members = append(members, self)
	}
	for _, p := range peers {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			members = append(members, p)
		}
	}
	slices.Sort(members)
	idx := slices.Index(members, self)
	if idx < 0 {
		idx = 0
	}
	return idx, max(len(members), 1)
}

// WeekStart returns Sunday 00:00:00 UTC of the week containing t.
func WeekStart(t time.Time) time.Time {
	u := t.UTC()
	days := int(u.Weekday())
	return time.Date(u.Year(), u.Month(), u.Day()-days, 0, 0, 0, 0, time.UTC)
}

// Window returns the maintenance window [start, end) and week key for slot out
// of total nodes for the week containing now. Each slot is spaced evenly across
// the 168-hour week and capped to at most half the slot spacing (and max 6h) so
// adjacent nodes never overlap.
func Window(now time.Time, slot, total int) (start, end time.Time, weekKey string) {
	if total < 1 {
		total = 1
	}
	if slot < 0 || slot >= total {
		slot = 0
	}
	ws := WeekStart(now)
	spacing := weekDuration / time.Duration(total)
	dur := min(maxWindow, spacing/2)
	if dur < 30*time.Minute {
		dur = 30 * time.Minute
	}
	start = ws.Add(time.Duration(slot) * spacing)
	end = start.Add(dur)
	return start, end, ws.Format(time.DateOnly)
}

func (u *Updater) loadState() State {
	if u.StatePath == "" {
		return State{}
	}
	data, err := os.ReadFile(u.StatePath)
	if err != nil {
		return State{}
	}
	var st State
	_ = json.Unmarshal(data, &st)
	return st
}

func (u *Updater) saveState(st State) error {
	if u.StatePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(u.StatePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := u.StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, u.StatePath)
}

// needsRestarting runs `dnf needs-restarting -r`. Exit status 1 means a reboot
// is required; exit status 0 means no reboot is required.
func (u *Updater) needsRestarting(ctx context.Context) (bool, error) {
	_, err := u.RunCmd(ctx, "dnf", "needs-restarting", "-r")
	if err == nil {
		return false, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return true, nil
	}
	return false, err
}

func (u *Updater) rebootDecision(ctx context.Context) (needed bool, reason string, uptime time.Duration) {
	if up, err := u.Uptime(); err == nil {
		uptime = up
	}
	if nr, err := u.needsRestarting(ctx); err == nil && nr {
		return true, "dnf needs-restarting -r", uptime
	}
	if uptime >= weeklyRebootAge {
		return true, fmt.Sprintf("weekly reboot (uptime %s)", uptime.Round(time.Minute)), uptime
	}
	return false, "", uptime
}

// Status inspects this node's weekly slot, reboot readiness, and mesh health
// without mutating system state.
func (u *Updater) Status(ctx context.Context, self string, peers []string) Report {
	u.initDefaults()
	now := u.Now().UTC()
	slot, total := Slot(self, peers)
	start, end, weekKey := Window(now, slot, total)
	st := u.loadState()
	needsReboot, reason, uptime := u.rebootDecision(ctx)
	rep := Report{
		Node:         self,
		Slot:         slot,
		Total:        total,
		Week:         weekKey,
		WindowStart:  start,
		WindowEnd:    end,
		InWindow:     !now.Before(start) && now.Before(end),
		DoneThisWeek: st.Week == weekKey,
		Uptime:       uptime,
		NeedsReboot:  needsReboot,
		RebootReason: reason,
		State:        st,
	}
	if u.MeshCheck != nil {
		n, problems, err := u.MeshCheck(ctx, now)
		rep.PeersTotal = n
		rep.PeersDown = len(problems)
		rep.DownProblems = problems
		rep.MeshErr = err
	}
	return rep
}

// Run performs the weekly OS upgrade and, if needed and permitted by the
// max-2-down mesh health gate, drains BGP and reboots the node.
func (u *Updater) Run(ctx context.Context, self string, peers []string, opts Options) error {
	u.initDefaults()
	now := u.Now().UTC()
	slot, total := Slot(self, peers)
	start, end, weekKey := Window(now, slot, total)
	st := u.loadState()

	if !opts.Force && st.Week == weekKey {
		u.Logger.Info("sysupdate already completed this week", "node", self, "week", weekKey)
		return nil
	}
	if !opts.Force && (now.Before(start) || !now.Before(end)) {
		u.Logger.Debug("outside weekly maintenance window", "node", self, "slot", slot, "total", total, "start", start, "end", end)
		return nil
	}

	u.Logger.Info("starting weekly OS upgrade", "node", self, "slot", slot, "total", total, "week", weekKey, "dry_run", opts.DryRun)
	if !opts.DryRun {
		out, err := u.RunCmd(ctx, "dnf", "upgrade", "-y", "--refresh")
		if err != nil {
			return fmt.Errorf("dnf upgrade: %w: %s", err, strings.TrimSpace(string(out)))
		}
		st.LastUpgrade = now
		if err := u.saveState(st); err != nil {
			return fmt.Errorf("save upgrade state: %w", err)
		}
	}

	needed, reason, _ := u.rebootDecision(ctx)
	if !needed {
		u.Logger.Info("no reboot required after upgrade", "node", self, "week", weekKey)
		if !opts.DryRun {
			st.Week = weekKey
			return u.saveState(st)
		}
		return nil
	}

	// Enforce max-N-down mesh health gate (fail-closed) before draining or rebooting.
	if u.MeshCheck != nil {
		peerCount, problems, err := u.MeshCheck(ctx, now)
		if err != nil {
			return fmt.Errorf("reboot blocked: mesh health check failed: %w", err)
		}
		if len(problems) >= u.MaxDown {
			return fmt.Errorf("reboot blocked: %d/%d mesh peers already down (max %d allowed including self): %s",
				len(problems), peerCount, u.MaxDown, strings.Join(problems, "; "))
		}
		u.Logger.Info("mesh health gate passed", "peers_total", peerCount, "peers_down", len(problems), "max_down", u.MaxDown)
	}

	if opts.DryRun {
		u.Logger.Info("dry-run: would drain BGP and reboot", "node", self, "reason", reason)
		return nil
	}

	u.Logger.Info("draining BGP before reboot", "node", self, "reason", reason, "wait", u.DrainWait)
	if out, err := u.RunCmd(ctx, "systemctl", "stop", "warpstack-bgpd.service"); err != nil {
		u.Logger.Warn("failed to stop warpstack-bgpd before reboot", "error", err, "output", strings.TrimSpace(string(out)))
	}
	if u.DrainWait > 0 {
		if err := u.Sleep(ctx, u.DrainWait); err != nil {
			return err
		}
	}

	st.Week = weekKey
	st.LastReboot = u.Now().UTC()
	if err := u.saveState(st); err != nil {
		return fmt.Errorf("save reboot state: %w", err)
	}

	u.Logger.Info("rebooting node", "node", self, "reason", reason)
	out, err := u.RunCmd(ctx, "systemctl", "reboot")
	if err != nil {
		return fmt.Errorf("systemctl reboot: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
