package ledger

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const Interval = time.Minute

type Ledger struct {
	Path   string
	Logger *slog.Logger
}

func (l Ledger) Load() uint64 {
	data, err := os.ReadFile(l.Path)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		l.Logger.Warn("served total unreadable, counting from zero", "path", l.Path, "error", err)
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		l.Logger.Warn("served total is not a number, counting from zero", "path", l.Path, "error", err)
		return 0
	}
	return n
}

func (l Ledger) Save(total uint64) error {
	tmp, err := os.CreateTemp(filepath.Dir(l.Path), filepath.Base(l.Path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(strconv.FormatUint(total, 10) + "\n")
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), l.Path)
}

func (l Ledger) Run(ctx context.Context, total func() uint64) {
	ticker := time.NewTicker(Interval)
	defer ticker.Stop()
	last := l.Load()
	write := func() {
		t := total()
		if t == last {
			return
		}
		if err := l.Save(t); err != nil {
			l.Logger.Warn("cannot save served total", "path", l.Path, "error", err)
			return
		}
		last = t
	}
	for {
		select {
		case <-ctx.Done():
			write()
			return
		case <-ticker.C:
			write()
		}
	}
}
