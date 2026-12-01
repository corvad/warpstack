package roughtime

import (
	"crypto/sha512"
	"encoding/binary"
	"time"
)

const (
	VersionRFC     uint32 = 1
	versionDraft   uint32 = 0x80000000
	versionDraft12 uint32 = versionDraft + 12
	versionGoogle  uint32 = 0

	ctxDelegation   = "RoughTime v1 delegation signature--\x00"
	ctxDelegation07 = "RoughTime v1 delegation signature\x00"
	ctxResponse     = "RoughTime v1 response signature\x00"

	mjdUnixEpoch = 40587
)

type hashKind uint8

const (
	hashTrunc hashKind = iota
	hash512_256
	hashFull
)

type timeKind uint8

const (
	timeMicros timeKind = iota
	timeMJD
	timeSeconds
)

type typeRule uint8

const (
	typeNone typeRule = iota
	typeOptional
	typeRequired
)

type profile struct {
	version     uint32
	name        string
	framed      bool
	nonce       int
	hash        hashKind
	time        timeKind
	delegation  string
	response    string
	nonceInSREP bool
	topVER      bool
	signedVER   bool
	leafPacket  bool
	typ         typeRule
	srv         bool
	nodeFirst   bool
}

var supported = []uint32{
	VersionRFC,
	versionDraft + 1, versionDraft + 2, versionDraft + 3, versionDraft + 4,
	versionDraft + 5, versionDraft + 6, versionDraft + 7, versionDraft + 8,
	versionDraft + 9, versionDraft + 10, versionDraft + 11, versionDraft12,
}

var supportedVERS = u32s(supported)

var google = profile{
	version:    versionGoogle,
	name:       "google",
	nonce:      64,
	hash:       hashFull,
	time:       timeMicros,
	delegation: ctxDelegation,
	response:   ctxResponse,
}

func profileFor(v uint32) (profile, bool) {
	p := profile{version: v, framed: true, response: ctxResponse, delegation: ctxDelegation}
	switch {
	case v == VersionRFC:
		p.name = "rfc10049"
		p.nonce = 32
		p.time = timeSeconds
		p.delegation = ctxDelegation07
		p.signedVER = true
		p.leafPacket = true
		p.typ = typeRequired
		p.srv = true
		return p, true
	case v == versionDraft12:
		p.name = "draft-12..19"
		p.nonce = 32
		p.time = timeSeconds
		p.delegation = ctxDelegation07
		p.signedVER = true
		p.leafPacket = true
		p.typ = typeOptional
		p.srv = true
		return p, true
	case v >= versionDraft+1 && v <= versionDraft+11:
		d := v - versionDraft
		p.name = draftName(d)
		p.topVER = true
		p.nonce = 32
		if d <= 4 {
			p.nonce = 64
		}
		p.nonceInSREP = d <= 2
		if d == 2 || d == 7 {
			p.hash = hash512_256
		}
		if d == 7 {
			p.delegation = ctxDelegation07
		}
		p.time = timeMJD
		if d >= 8 {
			p.time = timeSeconds
		}
		p.srv = d >= 10
		p.nodeFirst = d >= 5
		return p, true
	}
	return profile{}, false
}

func draftName(d uint32) string {
	return "draft-" + string(rune('0'+d/10)) + string(rune('0'+d%10))
}

func choose(offered []uint32) (profile, bool) {
	best, found := uint32(0), false
	for _, v := range offered {
		if v == VersionRFC {
			return profileFor(VersionRFC)
		}
		if _, ok := profileFor(v); ok && (!found || v > best) {
			best, found = v, true
		}
	}
	if !found {
		return profile{}, false
	}
	return profileFor(best)
}

func (p profile) sum(b ...[]byte) []byte {
	switch p.hash {
	case hash512_256:
		h := sha512.New512_256()
		for _, x := range b {
			h.Write(x)
		}
		return h.Sum(nil)
	case hashFull:
		h := sha512.New()
		for _, x := range b {
			h.Write(x)
		}
		return h.Sum(nil)
	}
	h := sha512.New()
	for _, x := range b {
		h.Write(x)
	}
	return h.Sum(nil)[:32]
}

func (p profile) leaf(nonce, packet []byte) []byte {
	if p.leafPacket {
		return p.sum([]byte{0}, packet)
	}
	return p.sum([]byte{0}, nonce)
}

func (p profile) node(left, right []byte) []byte {
	return p.sum([]byte{1}, left, right)
}

func (p profile) stamp(t time.Time) uint64 {
	switch p.time {
	case timeMicros:
		return uint64(t.UnixMicro())
	case timeMJD:
		us := t.UnixMicro()
		day := us / 86400e6
		if us < 0 && us%86400e6 != 0 {
			day--
		}
		return uint64(day+mjdUnixEpoch)<<40 | uint64(us-day*86400e6)
	}
	return uint64(t.Unix())
}

func (p profile) fromStamp(v uint64) time.Time {
	switch p.time {
	case timeMicros:
		return time.UnixMicro(int64(v))
	case timeMJD:
		day := int64(v>>40) - mjdUnixEpoch
		return time.UnixMicro(day*86400e6 + int64(v&(1<<40-1)))
	}
	return time.Unix(int64(v), 0)
}

func (p profile) radius(midp time.Time, now time.Time, r time.Duration) uint32 {
	if p.time == timeSeconds {
		r += now.Sub(midp).Abs()
		s := (r + time.Second - 1) / time.Second
		return uint32(max(s, 3))
	}
	us := (r + time.Microsecond - 1) / time.Microsecond
	return uint32(min(us, 1<<32-1))
}

func (p profile) midpoint(now time.Time) time.Time {
	if p.time == timeSeconds {
		return now.Round(time.Second)
	}
	return now.Truncate(time.Microsecond)
}

func (p profile) radiusDuration(v uint32) time.Duration {
	if p.time == timeSeconds {
		return time.Duration(v) * time.Second
	}
	return time.Duration(v) * time.Microsecond
}

func srvValue(pub []byte) []byte {
	h := sha512.Sum512(append([]byte{0xff}, pub...))
	return h[:32]
}

func versionOf(b []byte) (uint32, bool) {
	if len(b) != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}
