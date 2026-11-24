package dnsd

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := newLimiter(limitInterval, limitBurst)
	now := time.Unix(1796090000, 0)
	a := netip.MustParseAddr("198.51.100.7")
	same := netip.MustParseAddr("198.51.100.200")
	other := netip.MustParseAddr("203.0.113.9")
	for i := 0; i < limitBurst; i++ {
		if v := l.check(a, now); v != allowed {
			t.Fatalf("query %d inside the burst got %d", i, v)
		}
	}
	got := map[verdict]int{}
	for i := 0; i < 10; i++ {
		got[l.check(same, now)]++
	}
	if got[slipped] != 5 || got[dropped] != 5 {
		t.Errorf("past the burst the same /24 should alternate slip and drop, got %v", got)
	}
	if v := l.check(other, now); v != allowed {
		t.Errorf("another prefix got %d", v)
	}
	if v := l.check(a, now.Add(limitInterval)); v != allowed {
		t.Errorf("one interval later got %d", v)
	}
	for i := 0; i < 1000; i++ {
		if v := l.check(netip.MustParseAddr("127.0.0.1"), now); v != allowed {
			t.Fatalf("loopback limited at %d", i)
		}
	}
	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:ff::1")
	v6c := netip.MustParseAddr("2001:db8:1:300::1")
	if prefixKey(v6a) != prefixKey(v6b) || prefixKey(v6a) == prefixKey(v6c) {
		t.Error("IPv6 clients are grouped by /56")
	}
	if prefixKey(netip.MustParseAddr("::ffff:198.51.100.7")) != prefixKey(a) {
		t.Error("mapped IPv4 is grouped with plain IPv4")
	}
}
