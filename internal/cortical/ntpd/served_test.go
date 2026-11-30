package ntpd

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/metrics"
)

func TestServedLedger(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	l := &servedLedger{path: filepath.Join(dir, ServedFile), logger: logger}
	if l.load() != 0 {
		t.Fatal("a missing ledger starts at zero")
	}
	s := NewServer(logger, func(time.Time) Status { return Status{} })
	s.served.Store(l.load())
	s.replies.Add(41)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		l.run(ctx, s)
		close(done)
	}()
	cancel()
	<-done
	if l.load() != 41 {
		t.Fatalf("saved on shutdown: %d", l.load())
	}

	restarted := NewServer(logger, func(time.Time) Status { return Status{} })
	restarted.served.Store(l.load())
	restarted.replies.Add(1)
	reg := metrics.New()
	restarted.Export(reg)
	var b strings.Builder
	reg.Write(&b)
	if !strings.Contains(b.String(), "warpstack_ntp_served_total 42") {
		t.Errorf("served total does not carry over a restart:\n%s", b.String())
	}

	os.WriteFile(l.path, []byte("garbage"), 0o644)
	if l.load() != 0 {
		t.Error("a corrupt ledger starts at zero")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}
