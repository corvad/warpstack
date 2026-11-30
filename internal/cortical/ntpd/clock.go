package ntpd

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	trackInterval   = 4 * time.Second
	trackTimeout    = 2 * time.Second
	staleAfter      = 20 * time.Second
	maxRootDistance = time.Second
	maxReferenceAge = 4 * time.Hour
	trackingFields  = 14
)

type Status struct {
	Synced         bool
	Leap           uint8
	Stratum        uint8
	RefID          uint32
	RefTime        time.Time
	RootDelay      time.Duration
	RootDispersion time.Duration
	Offset         time.Duration
}

func seconds(s string) (time.Duration, error) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.Abs(f) > 1e6 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	return time.Duration(f * float64(time.Second)), nil
}

func parseTracking(line string, now time.Time) (Status, error) {
	f := strings.Split(strings.TrimSpace(line), ",")
	if len(f) < trackingFields {
		return Status{}, fmt.Errorf("tracking report has %d fields, want %d", len(f), trackingFields)
	}
	refID, err := strconv.ParseUint(f[0], 16, 32)
	if err != nil {
		return Status{}, fmt.Errorf("reference id %q: %w", f[0], err)
	}
	stratum, err := strconv.ParseUint(f[2], 10, 8)
	if err != nil {
		return Status{}, fmt.Errorf("stratum %q: %w", f[2], err)
	}
	ref, err := strconv.ParseFloat(f[3], 64)
	if err != nil || math.IsNaN(ref) || ref < 0 || ref > 1e11 {
		return Status{}, fmt.Errorf("bad reference time %q", f[3])
	}
	delay, err := seconds(f[10])
	if err != nil {
		return Status{}, fmt.Errorf("root delay: %w", err)
	}
	dispersion, err := seconds(f[11])
	if err != nil {
		return Status{}, fmt.Errorf("root dispersion: %w", err)
	}
	st := Status{
		Stratum:        uint8(stratum),
		RefID:          uint32(refID),
		RootDelay:      delay,
		RootDispersion: dispersion,
	}
	if offset, err := seconds(f[4]); err == nil {
		st.Offset = offset
	}
	if ref > 0 {
		sec, frac := math.Modf(ref)
		st.RefTime = time.Unix(int64(sec), int64(frac*1e9))
	}
	switch f[13] {
	case "Normal":
		st.Leap = 0
	case "Insert second":
		st.Leap = 1
	case "Delete second":
		st.Leap = 2
	default:
		st.Leap = leapUnsynchronized
	}
	st.Synced = st.Leap != leapUnsynchronized &&
		st.Stratum >= 1 && st.Stratum <= 15 &&
		delay >= 0 && dispersion >= 0 && delay/2+dispersion <= maxRootDistance &&
		!st.RefTime.IsZero() && now.Sub(st.RefTime) <= maxReferenceAge
	return st, nil
}

type sample struct {
	status Status
	at     time.Time
}

type Tracker struct {
	fetch  func(context.Context) (string, error)
	logger *slog.Logger
	last   atomic.Pointer[sample]
}

func NewTracker(fetch func(context.Context) (string, error), logger *slog.Logger) *Tracker {
	return &Tracker{fetch: fetch, logger: logger}
}

func Chronyc(path string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		out, err := exec.CommandContext(ctx, path, "-n", "-h", "127.0.0.1", "-c", "tracking").Output()
		return string(out), err
	}
}

func (t *Tracker) Status(now time.Time) Status {
	s := t.last.Load()
	if s == nil || now.Sub(s.at) > staleAfter {
		return Status{}
	}
	return s.status
}

func (t *Tracker) poll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, trackTimeout)
	defer cancel()
	out, err := t.fetch(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	st, err := parseTracking(out, now)
	if err != nil {
		return err
	}
	t.last.Store(&sample{status: st, at: now})
	return nil
}

func (t *Tracker) Run(ctx context.Context) {
	ticker := time.NewTicker(trackInterval)
	defer ticker.Stop()
	synced, failing, first := false, false, true
	for {
		err := t.poll(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !failing {
			t.logger.Warn("cannot read clock status", "error", err)
		}
		failing = err != nil
		st := t.Status(time.Now())
		if st.Synced != synced || first {
			if st.Synced {
				t.logger.Info("clock synchronized", "stratum", st.Stratum, "root_delay", st.RootDelay, "root_dispersion", st.RootDispersion)
			} else {
				t.logger.Warn("clock is not synchronized, answering with the alarm flag")
			}
		}
		synced, first = st.Synced, false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
