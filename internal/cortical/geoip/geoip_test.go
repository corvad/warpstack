package geoip

import (
	"net/netip"
	"os"
	"testing"
)

func TestLookup(t *testing.T) {
	db, err := Open("testdata/ipinfo_lite.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cases := []struct {
		addr string
		want Info
		ok   bool
	}{
		{"198.51.100.7", Info{Country: "KR", ASN: 64500, Name: "Example Transit"}, true},
		{"::ffff:198.51.100.200", Info{Country: "KR", ASN: 64500, Name: "Example Transit"}, true},
		{"203.0.113.1", Info{Country: "MX", ASN: 64501, Name: "Ejemplo Movil"}, true},
		{"203.0.113.200", Info{}, false},
		{"2001:db8:1ff::1", Info{Country: "JP", ASN: 64502, Name: `Example v6 "Net"`}, true},
		{"2001:db8:200::1", Info{}, false},
		{"192.0.2.1", Info{Country: "US"}, true},
		{"8.8.8.8", Info{}, false},
	}
	for range 2 {
		for _, c := range cases {
			got, ok := db.Lookup(netip.MustParseAddr(c.addr))
			if got != c.want || ok != c.ok {
				t.Errorf("%s: got %+v %v, want %+v %v", c.addr, got, ok, c.want, c.ok)
			}
		}
	}
}

func TestRejectsGarbage(t *testing.T) {
	if _, err := FromBytes([]byte("not a database at all")); err == nil {
		t.Error("garbage parsed")
	}
	data, err := os.ReadFile("testdata/ipinfo_lite.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromBytes(data[len(data)/2:]); err == nil {
		t.Error("a truncated database parsed")
	}
	db, err := FromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if info, ok := db.Lookup(netip.MustParseAddr("198.51.100.1")); !ok || info.ASN != 64500 {
		t.Errorf("in-memory database lookup: %+v %v", info, ok)
	}
}

func TestDecodePointerAndSizes(t *testing.T) {
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	b := []byte{0xe1, 0x42, 'h', 'i', 0x20, 0x01}
	v, _, err := decode(b, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["hi"] != "hi" {
		t.Errorf("pointer value = %#v", m["hi"])
	}
	s := []byte{0x5d, 0x03}
	s = append(s, long[:32]...)
	v, n, err := decode(s, 0, 0)
	if err != nil || len(v.(string)) != 32 || n != len(s) {
		t.Errorf("29+ size: %v %d %v", v, n, err)
	}
	if _, _, err := decode([]byte{0x5f, 0xff}, 0, 0); err == nil {
		t.Error("truncated size accepted")
	}
	loop := []byte{0x20, 0x00}
	if _, _, err := decode(loop, 0, 0); err == nil {
		t.Error("pointer loop accepted")
	}
}

func TestRecordSizes(t *testing.T) {
	for _, name := range []string{"r28", "r32"} {
		db, err := Open("testdata/" + name + ".mmdb")
		if err != nil {
			t.Fatal(err)
		}
		a, _ := db.Lookup(netip.MustParseAddr("198.51.100.7"))
		b, _ := db.Lookup(netip.MustParseAddr("2001:db8:1ff::1"))
		if a.ASN != 64500 || b.ASN != 64502 {
			t.Errorf("%s: %+v %+v", name, a, b)
		}
		db.Close()
	}
}
