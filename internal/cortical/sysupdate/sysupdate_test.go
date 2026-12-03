package sysupdate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func exitError(code int) error {
	cmd := exec.Command("sh", "-c", "exit "+string(rune('0'+code)))
	return cmd.Run()
}

func TestSlotAndNonOverlappingWindows(t *testing.T) {
	nodes := []string{"bom", "del", "dfw", "ewr", "fra", "gru", "icn", "jnb", "lax", "mad", "mex", "mia", "nrt", "scl", "sin", "sjc", "syd", "tlv", "tyo", "waw"}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) // Thursday
	var prevEnd time.Time
	for i, name := range nodes {
		idx, total := Slot(name, nodes)
		if idx != i || total != len(nodes) {
			t.Fatalf("Slot(%s) = (%d, %d), want (%d, %d)", name, idx, total, i, len(nodes))
		}
		start, end, wk := Window(now, idx, total)
		if wk != "2026-11-29" {
			t.Fatalf("week key = %q, want 2026-11-29", wk)
		}
		if !end.After(start) {
			t.Fatalf("invalid window for %s: %v..%v", name, start, end)
		}
		if i > 0 && start.Before(prevEnd) {
			t.Fatalf("window overlap between %s (ends %v) and %s (starts %v)", nodes[i-1], prevEnd, name, start)
		}
		prevEnd = end
	}
}

func TestRunOutsideWindowIsNoop(t *testing.T) {
	var ran []string
	u := &Updater{
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		Now:       func() time.Time { return time.Date(2026, 11, 29, 1, 0, 0, 0, time.UTC) }, // slot 0's window
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		Logger: quiet(),
	}
	if err := u.Run(t.Context(), "ewr", []string{"bom", "del", "dfw", "ewr"}, Options{}); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 0 {
		t.Fatalf("expected no commands outside window, ran: %v", ran)
	}
}

func TestRunHappyPathDrainsBGPAndReboots(t *testing.T) {
	var ran []string
	statePath := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 11, 29, 0, 30, 0, 0, time.UTC) // inside slot 0's window
	u := &Updater{
		StatePath: statePath,
		DrainWait: time.Millisecond,
		Now:       func() time.Time { return now },
		Uptime:    func() (time.Duration, error) { return 2 * time.Hour, nil },
		MeshCheck: func(_ context.Context, _ time.Time) (int, []string, error) {
			return 19, []string{"lax: last handshake 4m ago"}, nil // 1 peer down -> total 2 including self -> allowed
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			ran = append(ran, cmd)
			if cmd == "dnf needs-restarting -r" {
				return nil, exitError(1)
			}
			return nil, nil
		},
		Sleep:  func(_ context.Context, _ time.Duration) error { return nil },
		Logger: quiet(),
	}
	if err := u.Run(t.Context(), "bom", []string{"bom", "del", "dfw", "ewr"}, Options{}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"dnf upgrade -y --refresh",
		"dnf needs-restarting -r",
		"systemctl stop warpstack-bgpd.service",
		"systemctl reboot",
	}
	if strings.Join(ran, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran:\n%s\nwant:\n%s", strings.Join(ran, "\n"), strings.Join(want, "\n"))
	}

	// Second run in the same week must be a no-op.
	ran = nil
	if err := u.Run(t.Context(), "bom", []string{"bom", "del", "dfw", "ewr"}, Options{}); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 0 {
		t.Fatalf("second run in same week ran commands: %v", ran)
	}
}

func TestRunBlocksRebootWhenTwoPeersDown(t *testing.T) {
	var ran []string
	statePath := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 11, 29, 0, 30, 0, 0, time.UTC)
	u := &Updater{
		StatePath: statePath,
		Now:       func() time.Time { return now },
		Uptime:    func() (time.Duration, error) { return 8 * 24 * time.Hour, nil },
		MeshCheck: func(_ context.Context, _ time.Time) (int, []string, error) {
			return 19, []string{"lax: no handshake", "syd: no handshake"}, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		Logger: quiet(),
	}
	err := u.Run(t.Context(), "bom", []string{"bom", "del"}, Options{})
	if err == nil || !strings.Contains(err.Error(), "reboot blocked") {
		t.Fatalf("expected reboot blocked error, got: %v", err)
	}
	for _, c := range ran {
		if strings.Contains(c, "systemctl") {
			t.Fatalf("must not drain BGP or reboot when gate fails; ran: %v", ran)
		}
	}
	if st := u.loadState(); st.Week != "" {
		t.Fatalf("must not mark week done when reboot was blocked; state=%+v", st)
	}
}

func TestRunFailsClosedOnMeshError(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 30, 0, 0, time.UTC)
	u := &Updater{
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		Now:       func() time.Time { return now },
		Uptime:    func() (time.Duration, error) { return 8 * 24 * time.Hour, nil },
		MeshCheck: func(_ context.Context, _ time.Time) (int, []string, error) {
			return 0, nil, errors.New("wg dump failed")
		},
		RunCmd: func(_ context.Context, _ string, _ ...string) ([]byte, error) { return nil, nil },
		Logger: quiet(),
	}
	if err := u.Run(t.Context(), "bom", []string{"bom", "del"}, Options{}); err == nil {
		t.Fatal("expected error when mesh check fails")
	}
}

func TestRunUpgradesWithoutRebootWhenFresh(t *testing.T) {
	var ran []string
	statePath := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 11, 29, 0, 30, 0, 0, time.UTC)
	u := &Updater{
		StatePath: statePath,
		Now:       func() time.Time { return now },
		Uptime:    func() (time.Duration, error) { return 12 * time.Hour, nil },
		MeshCheck: func(_ context.Context, _ time.Time) (int, []string, error) { return 19, nil, nil },
		RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil, nil
		},
		Logger: quiet(),
	}
	if err := u.Run(t.Context(), "bom", []string{"bom", "del"}, Options{}); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 2 || ran[0] != "dnf upgrade -y --refresh" || ran[1] != "dnf needs-restarting -r" {
		t.Fatalf("unexpected commands: %v", ran)
	}
	if st := u.loadState(); st.Week != "2026-11-29" {
		t.Fatalf("expected week marked done, got %+v", st)
	}
}
