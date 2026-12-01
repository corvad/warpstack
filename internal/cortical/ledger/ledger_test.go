package ledger

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestLedger(t *testing.T) {
	l := Ledger{Path: filepath.Join(t.TempDir(), "served"), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if l.Load() != 0 {
		t.Fatal("missing file should load as zero")
	}
	if err := l.Save(42); err != nil {
		t.Fatal(err)
	}
	if l.Load() != 42 {
		t.Fatal("round trip")
	}
	var n atomic.Uint64
	n.Store(42)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		l.Run(ctx, n.Load)
		close(done)
	}()
	n.Store(100)
	cancel()
	<-done
	if l.Load() != 100 {
		t.Fatalf("final save: %d", l.Load())
	}
	os.WriteFile(l.Path, []byte("junk"), 0o644)
	if l.Load() != 0 {
		t.Fatal("junk should load as zero")
	}
}
