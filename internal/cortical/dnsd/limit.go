package dnsd

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	limitInterval = 40 * time.Millisecond
	limitBurst    = 50
	limitSlots    = 1 << 16
	limitSlip     = 2
)

type verdict int

const (
	allowed verdict = iota
	slipped
	dropped
)

type slot struct {
	key  uint64
	next int64
	over uint32
}

type limiter struct {
	mu       sync.Mutex
	slots    []slot
	interval int64
	slack    int64
}

func newLimiter(interval time.Duration, burst int) *limiter {
	return &limiter{
		slots:    make([]slot, limitSlots),
		interval: int64(interval),
		slack:    int64(interval) * int64(burst-1),
	}
}

func prefixKey(a netip.Addr) uint64 {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:]) >> 8)
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8])>>8 | 1<<63
}

func (l *limiter) check(a netip.Addr, now time.Time) verdict {
	if a.Unmap().IsLoopback() {
		return allowed
	}
	key := prefixKey(a)
	t := now.UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()
	s := &l.slots[key*0x9E3779B97F4A7C15>>48]
	if s.key != key || s.next < t {
		s.key, s.next, s.over = key, t, 0
	}
	if s.next-t > l.slack {
		s.over++
		if s.over%limitSlip == 0 {
			return slipped
		}
		return dropped
	}
	s.next += l.interval
	return allowed
}
