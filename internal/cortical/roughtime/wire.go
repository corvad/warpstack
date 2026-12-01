package roughtime

import (
	"encoding/binary"
	"errors"
	"slices"
)

const (
	tagSIG  uint32 = 0x00474953
	tagVER  uint32 = 0x00524556
	tagSRV  uint32 = 0x00565253
	tagNONC uint32 = 0x434e4f4e
	tagDELE uint32 = 0x454c4544
	tagTYPE uint32 = 0x45505954
	tagPATH uint32 = 0x48544150
	tagRADI uint32 = 0x49444152
	tagPUBK uint32 = 0x4b425550
	tagMIDP uint32 = 0x5044494d
	tagSREP uint32 = 0x50455253
	tagVERS uint32 = 0x53524556
	tagMINT uint32 = 0x544e494d
	tagROOT uint32 = 0x544f4f52
	tagCERT uint32 = 0x54524543
	tagMAXT uint32 = 0x5458414d
	tagINDX uint32 = 0x58444e49
	tagZZZZ uint32 = 0x5a5a5a5a
	tagPAD  uint32 = 0xff444150

	packetMagic  = "ROUGHTIM"
	packetHeader = 12
	maxTags      = 64
)

var errMalformed = errors.New("roughtime: malformed message")

type message map[uint32][]byte

func parseMessage(b []byte) (message, error) {
	if len(b) < 4 || len(b)%4 != 0 {
		return nil, errMalformed
	}
	n := int(binary.LittleEndian.Uint32(b))
	if n == 0 {
		if len(b) != 4 {
			return nil, errMalformed
		}
		return message{}, nil
	}
	if n > maxTags {
		return nil, errMalformed
	}
	header := 4 + 4*(n-1) + 4*n
	if len(b) < header {
		return nil, errMalformed
	}
	values := b[header:]
	offsets := make([]int, n+1)
	for i := 1; i < n; i++ {
		off := binary.LittleEndian.Uint32(b[4*i:])
		if off%4 != 0 || int64(off) > int64(len(values)) {
			return nil, errMalformed
		}
		offsets[i] = int(off)
		if offsets[i] < offsets[i-1] {
			return nil, errMalformed
		}
	}
	offsets[n] = len(values)
	tags := b[4*n:]
	m := make(message, n)
	var prev uint32
	for i := 0; i < n; i++ {
		tag := binary.LittleEndian.Uint32(tags[4*i:])
		if i > 0 && tag <= prev {
			return nil, errMalformed
		}
		prev = tag
		m[tag] = values[offsets[i]:offsets[i+1]]
	}
	return m, nil
}

func (m message) encode() []byte {
	tags := make([]uint32, 0, len(m))
	size := 4
	for t, v := range m {
		tags = append(tags, t)
		size += 8 + (len(v)+3)&^3
	}
	slices.Sort(tags)
	n := len(tags)
	if n > 0 {
		size -= 4
	}
	out := make([]byte, 4, size)
	binary.LittleEndian.PutUint32(out, uint32(n))
	off := 0
	for i, t := range tags {
		if i > 0 {
			out = binary.LittleEndian.AppendUint32(out, uint32(off))
		}
		off += (len(m[t]) + 3) &^ 3
	}
	for _, t := range tags {
		out = binary.LittleEndian.AppendUint32(out, t)
	}
	for _, t := range tags {
		v := m[t]
		out = append(out, v...)
		out = append(out, make([]byte, (4-len(v)%4)%4)...)
	}
	return out
}

func frame(msg []byte) []byte {
	out := make([]byte, packetHeader, packetHeader+len(msg))
	copy(out, packetMagic)
	binary.LittleEndian.PutUint32(out[8:], uint32(len(msg)))
	return append(out, msg...)
}

func unframe(b []byte) ([]byte, bool) {
	if len(b) < packetHeader || string(b[:8]) != packetMagic {
		return nil, false
	}
	n := binary.LittleEndian.Uint32(b[8:])
	if int64(n) != int64(len(b)-packetHeader) {
		return nil, false
	}
	return b[packetHeader:], true
}

func u32(v uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, v)
}

func u64(v uint64) []byte {
	return binary.LittleEndian.AppendUint64(nil, v)
}

func u32s(vs []uint32) []byte {
	out := make([]byte, 0, 4*len(vs))
	for _, v := range vs {
		out = binary.LittleEndian.AppendUint32(out, v)
	}
	return out
}

func readU32s(b []byte) ([]uint32, bool) {
	if len(b) == 0 || len(b)%4 != 0 {
		return nil, false
	}
	out := make([]uint32, len(b)/4)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return out, true
}
