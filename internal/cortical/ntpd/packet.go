package ntpd

import (
	"encoding/binary"
	"math"
	"time"
)

const (
	packetSize         = 48
	maxPacket          = 2048
	ntpEpochOffset     = 2208988800
	modeClient         = 3
	modeServer         = 4
	leapUnsynchronized = 3
	precision          = -20
)

type request struct {
	version  uint8
	poll     uint8
	transmit [8]byte
}

func parseRequest(b []byte) (request, bool) {
	if len(b) < packetSize {
		return request{}, false
	}
	version := b[0] >> 3 & 7
	mode := b[0] & 7
	if version < 1 || version > 4 {
		return request{}, false
	}
	if mode != modeClient && !(mode == 0 && version == 1) {
		return request{}, false
	}
	r := request{version: version, poll: b[2]}
	copy(r.transmit[:], b[40:48])
	return r, true
}

func putTimestamp(b []byte, t time.Time) {
	if t.IsZero() {
		clear(b[:8])
		return
	}
	binary.BigEndian.PutUint32(b, uint32(t.Unix()+ntpEpochOffset))
	binary.BigEndian.PutUint32(b[4:], uint32(uint64(t.Nanosecond())<<32/1e9))
}

func timestamp(b []byte) time.Time {
	sec := int64(binary.BigEndian.Uint32(b))
	frac := uint64(binary.BigEndian.Uint32(b[4:]))
	if sec < 1<<31 {
		sec += 1 << 32
	}
	return time.Unix(sec-ntpEpochOffset, int64(frac*1e9>>32))
}

func putShort(b []byte, d time.Duration) {
	if d < 0 {
		d = 0
	}
	v := uint64(d) << 16 / uint64(time.Second)
	if v > math.MaxUint32 {
		v = math.MaxUint32
	}
	binary.BigEndian.PutUint32(b, uint32(v))
}

func short(b []byte) time.Duration {
	return time.Duration(uint64(binary.BigEndian.Uint32(b)) * uint64(time.Second) >> 16)
}

func buildReply(b []byte, req request, st Status, received, sent time.Time) {
	clear(b[:packetSize])
	leap, stratum := st.Leap, st.Stratum
	if !st.Synced {
		leap, stratum = leapUnsynchronized, 0
	}
	b[0] = leap<<6 | req.version<<3 | modeServer
	b[1] = stratum
	b[2] = req.poll
	p := int8(precision)
	b[3] = byte(p)
	if st.Synced {
		putShort(b[4:], st.RootDelay)
		putShort(b[8:], st.RootDispersion)
		binary.BigEndian.PutUint32(b[12:], st.RefID)
		putTimestamp(b[16:], st.RefTime)
	}
	copy(b[24:32], req.transmit[:])
	putTimestamp(b[32:], received)
	putTimestamp(b[40:], sent)
}
