package ratelimit

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New(250*time.Millisecond, 4)
	a := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(1796054400, 0)
	for i := range 4 {
		if !l.Allow(a, now) {
			t.Fatalf("packet %d of the burst was dropped", i+1)
		}
	}
	if l.Allow(a, now) {
		t.Error("packet beyond the burst was allowed")
	}
	if !l.Allow(netip.MustParseAddr("192.0.2.2"), now) {
		t.Error("another client was limited")
	}
	if !l.Allow(netip.MustParseAddr("::ffff:192.0.2.3"), now) {
		t.Error("a mapped address was limited")
	}
	if l.Allow(a, now.Add(100*time.Millisecond)) {
		t.Error("allowed before a token was earned")
	}
	if !l.Allow(a, now.Add(300*time.Millisecond)) {
		t.Error("dropped after a token was earned")
	}
	if !l.Allow(a, now.Add(time.Hour)) {
		t.Error("dropped after a long pause")
	}
	v6 := netip.MustParseAddr("2001:db8:0:1200::1")
	for range 4 {
		l.Allow(v6, now)
	}
	if l.Allow(netip.MustParseAddr("2001:db8:0:12ff::2"), now) {
		t.Error("a second address in the same /56 was not limited")
	}
	if !l.Allow(netip.MustParseAddr("2001:db8:0:1300::1"), now) {
		t.Error("a neighbouring /56 was limited")
	}
}
