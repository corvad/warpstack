package ntpd

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestParseBPFELF(t *testing.T) {
	spec, err := parseBPFELF(xdpELF)
	if err != nil {
		t.Fatalf("parseBPFELF: %v", err)
	}
	if spec.License != "GPL" {
		t.Errorf("license = %q, want GPL", spec.License)
	}
	if len(spec.Insns) == 0 || len(spec.Insns)%8 != 0 {
		t.Fatalf("invalid insns len %d", len(spec.Insns))
	}
	wantMaps := map[string]struct {
		typ, keySize, valueSize, maxEntries uint32
	}{
		"cfg_map":        {2, 4, xdpCfgSize, 1},
		"stats_map":      {6, 4, xdpStatValueSize, xdpStatEntries},
		"rl_map":         {6, 4, 16, 65536},
		"sample_map":     {2, 4, xdpSampleSize, xdpSampleSlots},
		"sample_seq_map": {2, 4, 8, 1},
	}
	gotMaps := make(map[string]bpfMapSpec, len(spec.Maps))
	for _, m := range spec.Maps {
		gotMaps[m.Name] = m
	}
	for name, want := range wantMaps {
		got, ok := gotMaps[name]
		if !ok {
			t.Errorf("missing map %q", name)
			continue
		}
		if got.Type != want.typ || got.KeySize != want.keySize || got.ValueSize != want.valueSize || got.MaxEntries != want.maxEntries {
			t.Errorf("map %s = {t:%d k:%d v:%d max:%d}, want {t:%d k:%d v:%d max:%d}",
				name, got.Type, got.KeySize, got.ValueSize, got.MaxEntries, want.typ, want.keySize, want.valueSize, want.maxEntries)
		}
	}
	if len(spec.Relocs) < len(wantMaps) {
		t.Errorf("relocs = %d, want at least %d", len(spec.Relocs), len(wantMaps))
	}
	fds := map[string]int{"cfg_map": 11, "stats_map": 12, "rl_map": 13, "sample_map": 14, "sample_seq_map": 15}
	if err := applyBPFRelocs(spec.Insns, spec.Relocs, fds); err != nil {
		t.Fatalf("applyBPFRelocs: %v", err)
	}
	for _, r := range spec.Relocs {
		if gotFD := int(binary.LittleEndian.Uint32(spec.Insns[r.Offset+4:])); gotFD != fds[r.MapName] {
			t.Errorf("reloc %s patched fd=%d, want %d", r.MapName, gotFD, fds[r.MapName])
		}
	}
}

func TestEncodeXDPConfig(t *testing.T) {
	ref := time.Unix(1796260000, 500_000_000)
	b := encodeXDPConfig(xdpConfigData{
		Enabled:      true,
		Status:       Status{Synced: true, Leap: 0, Stratum: 2, RefID: 0x0a010203, RefTime: ref, RootDelay: 2 * time.Millisecond, RootDispersion: time.Millisecond},
		Port:         123,
		V4Addr:       netip.MustParseAddr("23.165.68.42"),
		V6Addr:       netip.MustParseAddr("2602:81e:e000::42"),
		TAIOffset:    37 * time.Second,
		RLInterval:   250 * time.Millisecond,
		RLSlack:      31 * 250 * time.Millisecond,
		LastUpdateNS: 1234567890,
		RLSeed:       0xdeadbeefcafebabe | 1,
	})
	if binary.LittleEndian.Uint32(b[0:]) != 1 || binary.LittleEndian.Uint32(b[4:]) != 1 {
		t.Fatal("enabled/synced flags not set")
	}
	if b[9] != 2 || binary.BigEndian.Uint16(b[10:]) != 123 {
		t.Fatalf("stratum=%d port=%d", b[9], binary.BigEndian.Uint16(b[10:]))
	}
	if got := netip.AddrFrom4([4]byte(b[12:16])); got != netip.MustParseAddr("23.165.68.42") {
		t.Errorf("v4 = %v", got)
	}
	if got := netip.AddrFrom16([16]byte(b[16:32])); got != netip.MustParseAddr("2602:81e:e000::42") || binary.LittleEndian.Uint32(b[52:]) != 1 {
		t.Errorf("v6 = %v has_v6=%d", got, binary.LittleEndian.Uint32(b[52:]))
	}
	if got := time.Duration(binary.LittleEndian.Uint64(b[56:])); got != 37*time.Second {
		t.Errorf("tai_offset = %v", got)
	}
	if got := binary.LittleEndian.Uint64(b[80:]); got != 1234567890 {
		t.Errorf("last_update_ns = %d", got)
	}
	if got := binary.LittleEndian.Uint64(b[88:]); got != (0xdeadbeefcafebabe | 1) {
		t.Errorf("rl_seed = %x", got)
	}
}

func TestParseCPUListCount(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"0\n", 1, true},
		{"0-3\n", 4, true},
		{"0-3,8-11\n", 12, true},
		{"0,2,4,6", 7, true},
		{"", 0, false},
		{"bad", 0, false},
		{"5-2", 0, false},
	}
	for _, c := range cases {
		got, err := parseCPUListCount(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("parseCPUListCount(%q) = %d, %v; want %d, ok=%v", c.in, got, err, c.want, c.ok)
		}
	}
}
