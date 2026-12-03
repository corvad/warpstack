package ntpd

import (
	"bytes"
	"debug/elf"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

//go:embed xdp_bpfel.o
var xdpELF []byte

const (
	xdpCfgSize        = 96
	xdpStatValueSize  = 8
	xdpStatEntries    = 4
	xdpSampleSize     = 32
	xdpSampleSlots    = 1024
	xdpSampleStride   = 16
	bpfPseudoMapFD    = 1
	bpfRelocationType = 1 // R_BPF_64_64
)

type bpfMapSpec struct {
	Name       string
	Type       uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	Flags      uint32
}

type bpfReloc struct {
	Offset  uint64
	MapName string
}

type bpfProgramSpec struct {
	Insns   []byte
	License string
	Maps    []bpfMapSpec
	Relocs  []bpfReloc
}

func parseBPFELF(raw []byte) (*bpfProgramSpec, error) {
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse bpf elf: %w", err)
	}
	defer f.Close()

	xdpSec := f.Section("xdp")
	if xdpSec == nil {
		return nil, errors.New("bpf elf: missing xdp section")
	}
	insns, err := xdpSec.Data()
	if err != nil {
		return nil, err
	}
	if len(insns) == 0 || len(insns)%8 != 0 {
		return nil, fmt.Errorf("bpf elf: invalid xdp section size %d", len(insns))
	}
	insns = bytes.Clone(insns)

	license := "GPL"
	if licSec := f.Section("license"); licSec != nil {
		if b, err := licSec.Data(); err == nil {
			license = string(bytes.TrimRight(b, "\x00"))
		}
	}

	mapsSec := f.Section("maps")
	if mapsSec == nil {
		return nil, errors.New("bpf elf: missing maps section")
	}
	mapsData, err := mapsSec.Data()
	if err != nil {
		return nil, err
	}
	mapsIdx := elf.SectionIndex(0)
	for i, s := range f.Sections {
		if s == mapsSec {
			mapsIdx = elf.SectionIndex(i)
			break
		}
	}

	syms, err := f.Symbols()
	if err != nil {
		return nil, fmt.Errorf("bpf elf: symbols: %w", err)
	}

	var maps []bpfMapSpec
	symByIdx := make(map[uint32]string)
	for i, sym := range syms {
		// ELF symbol table index 0 is STN_UNDEF; f.Symbols() omits it so index is i+1.
		symByIdx[uint32(i+1)] = sym.Name
		if sym.Section != mapsIdx {
			continue
		}
		if sym.Value+20 > uint64(len(mapsData)) {
			return nil, fmt.Errorf("bpf elf: map %q out of bounds", sym.Name)
		}
		off := sym.Value
		maps = append(maps, bpfMapSpec{
			Name:       sym.Name,
			Type:       binary.LittleEndian.Uint32(mapsData[off:]),
			KeySize:    binary.LittleEndian.Uint32(mapsData[off+4:]),
			ValueSize:  binary.LittleEndian.Uint32(mapsData[off+8:]),
			MaxEntries: binary.LittleEndian.Uint32(mapsData[off+12:]),
			Flags:      binary.LittleEndian.Uint32(mapsData[off+16:]),
		})
	}

	var relocs []bpfReloc
	if relSec := f.Section(".relxdp"); relSec != nil {
		relData, err := relSec.Data()
		if err != nil {
			return nil, err
		}
		for off := 0; off+16 <= len(relData); off += 16 {
			rOffset := binary.LittleEndian.Uint64(relData[off:])
			rInfo := binary.LittleEndian.Uint64(relData[off+8:])
			rType := uint32(rInfo & 0xffffffff)
			rSym := uint32(rInfo >> 32)
			if rType != bpfRelocationType {
				continue
			}
			name := symByIdx[rSym]
			if name == "" {
				return nil, fmt.Errorf("bpf elf: relocation at %d references unknown symbol %d", rOffset, rSym)
			}
			relocs = append(relocs, bpfReloc{Offset: rOffset, MapName: name})
		}
	}

	return &bpfProgramSpec{
		Insns:   insns,
		License: license,
		Maps:    maps,
		Relocs:  relocs,
	}, nil
}

func applyBPFRelocs(insns []byte, relocs []bpfReloc, mapFDs map[string]int) error {
	for _, r := range relocs {
		fd, ok := mapFDs[r.MapName]
		if !ok {
			return fmt.Errorf("bpf reloc: unknown map %q", r.MapName)
		}
		if r.Offset+8 > uint64(len(insns)) {
			return fmt.Errorf("bpf reloc: offset %d out of range", r.Offset)
		}
		// Patch BPF_LD_IMM64: src_reg (high nibble of byte 1) = BPF_PSEUDO_MAP_FD, imm (bytes 4..7) = fd.
		insns[r.Offset+1] = (insns[r.Offset+1] & 0x0f) | (bpfPseudoMapFD << 4)
		binary.LittleEndian.PutUint32(insns[r.Offset+4:], uint32(fd))
	}
	return nil
}

type xdpConfigData struct {
	Enabled      bool
	Status       Status
	Port         uint16
	V4Addr       netip.Addr
	V6Addr       netip.Addr
	TAIOffset    time.Duration
	RLInterval   time.Duration
	RLSlack      time.Duration
	LastUpdateNS uint64
	RLSeed       uint64
}

func encodeXDPConfig(c xdpConfigData) [xdpCfgSize]byte {
	var b [xdpCfgSize]byte
	if c.Enabled {
		binary.LittleEndian.PutUint32(b[0:], 1)
	}
	if c.Status.Synced {
		binary.LittleEndian.PutUint32(b[4:], 1)
	}
	b[8] = c.Status.Leap
	b[9] = c.Status.Stratum
	binary.BigEndian.PutUint16(b[10:], c.Port)
	if c.V4Addr.IsValid() && c.V4Addr.Is4() {
		a4 := c.V4Addr.As4()
		copy(b[12:16], a4[:])
	}
	if c.V6Addr.IsValid() && c.V6Addr.Is6() && !c.V6Addr.Is4In6() {
		a16 := c.V6Addr.As16()
		copy(b[16:32], a16[:])
		binary.LittleEndian.PutUint32(b[52:], 1)
	}
	if c.Status.Synced {
		putShort(b[32:36], c.Status.RootDelay)
		putShort(b[36:40], c.Status.RootDispersion)
		binary.BigEndian.PutUint32(b[40:44], c.Status.RefID)
		putTimestamp(b[44:52], c.Status.RefTime)
	}
	binary.LittleEndian.PutUint64(b[56:], uint64(c.TAIOffset.Nanoseconds()))
	binary.LittleEndian.PutUint64(b[64:], uint64(c.RLInterval.Nanoseconds()))
	binary.LittleEndian.PutUint64(b[72:], uint64(c.RLSlack.Nanoseconds()))
	binary.LittleEndian.PutUint64(b[80:], c.LastUpdateNS)
	binary.LittleEndian.PutUint64(b[88:], c.RLSeed)
	return b
}

func parseCPUListCount(s string) (int, error) {
	maxID := -1
	for _, part := range splitComma(s) {
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(a)
			hi, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil || lo < 0 || hi < lo {
				return 0, fmt.Errorf("invalid cpu range %q", part)
			}
			if hi > maxID {
				maxID = hi
			}
			continue
		}
		lo, err := strconv.Atoi(part)
		if err != nil || lo < 0 {
			return 0, fmt.Errorf("invalid cpu id %q", part)
		}
		if lo > maxID {
			maxID = lo
		}
	}
	if maxID < 0 {
		return 0, errors.New("empty cpu list")
	}
	return maxID + 1, nil
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' || s[i] == '\n' || s[i] == '\r' || s[i] == ' ' || s[i] == '\t' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}
