package ntpd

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

const (
	ServedFile     = "served"
	servedInterval = time.Minute
)

type servedLedger struct {
	path   string
	logger *slog.Logger
}

func (l *servedLedger) load() uint64 {
	data, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		l.logger.Warn("served total unreadable, counting from zero", "path", l.path, "error", err)
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		l.logger.Warn("served total is not a number, counting from zero", "path", l.path, "error", err)
		return 0
	}
	return n
}

func (l *servedLedger) save(total uint64) error {
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ServedFile+".*")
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
	return os.Rename(tmp.Name(), l.path)
}

func (l *servedLedger) run(ctx context.Context, s *Server) {
	ticker := time.NewTicker(servedInterval)
	defer ticker.Stop()
	last := s.served.Load()
	write := func() {
		total := s.served.Load() + s.totalReplies()
		if total == last {
			return
		}
		if err := l.save(total); err != nil {
			l.logger.Warn("cannot save served total", "path", l.path, "error", err)
			return
		}
		last = total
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
