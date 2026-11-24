package addrs

import (
	"net/netip"
	"slices"
	"testing"
)

const ipJSON = `[{"ifname":"lo","addr_info":[
{"family":"inet","local":"127.0.0.1","prefixlen":8},
{"family":"inet","local":"192.0.2.53","prefixlen":32},
{"family":"inet","local":"192.0.2.99","prefixlen":32},
{"family":"inet6","local":"::1","prefixlen":128}]}]`

func TestParseAndDiff(t *testing.T) {
	have, err := ParseAddrs([]byte(ipJSON))
	if err != nil {
		t.Fatalf("ParseAddrs: %v", err)
	}
	if len(have) != 4 {
		t.Fatalf("parsed %d addresses, want 4: %v", len(have), have)
	}
	want := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}
	managed := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/48")}
	add, del := Diff(want, have, managed)
	if !slices.Equal(add, []netip.Addr{netip.MustParseAddr("2001:db8::53")}) {
		t.Errorf("add = %v", add)
	}
	if !slices.Equal(del, []netip.Addr{netip.MustParseAddr("192.0.2.99")}) {
		t.Errorf("del = %v, want only the stale managed address", del)
	}
}

func TestParseRoutes(t *testing.T) {
	data := []byte(`[{"type":"blackhole","dst":"23.165.68.0/24","protocol":"201","metric":4096,"flags":[]},{"type":"blackhole","dst":"2602:81e:e000::/48","dev":"lo","protocol":"201","metric":4096,"flags":[],"pref":"medium"},{"type":"blackhole","dst":"192.0.2.7","protocol":"201","flags":[]},{"type":"blackhole","dst":"default","flags":[]}]`)
	got, err := ParseRoutes(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("23.165.68.0/24"), netip.MustParsePrefix("2602:81e:e000::/48"), netip.MustParsePrefix("192.0.2.7/32")}
	if !slices.Equal(got, want) {
		t.Errorf("routes = %v, want %v", got, want)
	}
	for _, empty := range []string{"", "[]", "\n"} {
		if got, err := ParseRoutes([]byte(empty)); err != nil || len(got) != 0 {
			t.Errorf("ParseRoutes(%q) = %v, %v", empty, got, err)
		}
	}
	if _, err := ParseRoutes([]byte("blackhole 23.165.68.0/24")); err == nil {
		t.Error("plain text output was accepted")
	}
}

func TestDiffRoutes(t *testing.T) {
	want := []netip.Prefix{netip.MustParsePrefix("23.165.68.0/24"), netip.MustParsePrefix("2602:81e:e000::/48"), netip.MustParsePrefix("2602:81e:e001::/48")}
	have := []netip.Prefix{netip.MustParsePrefix("2602:81e:e000::/48"), netip.MustParsePrefix("198.51.100.0/24")}
	add, del := DiffRoutes(want, have)
	if !slices.Equal(add, []netip.Prefix{netip.MustParsePrefix("23.165.68.0/24"), netip.MustParsePrefix("2602:81e:e001::/48")}) {
		t.Errorf("add = %v", add)
	}
	if !slices.Equal(del, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("del = %v", del)
	}
	if add, del := DiffRoutes(want, want); len(add) != 0 || len(del) != 0 {
		t.Errorf("a settled table changed: add %v, del %v", add, del)
	}
	if family(want[0]) != "-4" || family(want[1]) != "-6" {
		t.Error("address family flag is wrong")
	}
}
