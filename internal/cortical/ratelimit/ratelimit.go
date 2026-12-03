package ratelimit

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	DefaultInterval = 250 * time.Millisecond
	DefaultBurst    = 32
	slots           = 1 << 16
	stripes         = 64
)

type slot struct {
	key  uint64
	next int64
}

type stripe struct {
	mu sync.Mutex
	_  [56]byte
}

type Limiter struct {
	stripes  [stripes]stripe
	slots    []slot
	interval int64
	slack    int64
}

func New(interval time.Duration, burst int) *Limiter {
	return &Limiter{
		slots:    make([]slot, slots),
		interval: int64(interval),
		slack:    int64(interval) * int64(burst-1),
	}
}

func Default() *Limiter {
	return New(DefaultInterval, DefaultBurst)
}

func clientKey(a netip.Addr) uint64 {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:]))
	}
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8])>>8 | 1<<63
}

func (l *Limiter) Allow(a netip.Addr, now time.Time) bool {
	key := clientKey(a)
	t := now.UnixNano()
	idx := key * 0x9E3779B97F4A7C15 >> 48
	mu := &l.stripes[idx&(stripes-1)].mu
	mu.Lock()
	s := &l.slots[idx]
	if s.key != key || s.next < t {
		s.key, s.next = key, t
	}
	if s.next-t > l.slack {
		mu.Unlock()
		return false
	}
	s.next += l.interval
	mu.Unlock()
	return true
}
