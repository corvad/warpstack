package ntpd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

type Reply struct {
	Stratum        uint8
	RefID          uint32
	RootDelay      time.Duration
	RootDispersion time.Duration
	Offset         time.Duration
	Delay          time.Duration
}

func Query(ctx context.Context, server netip.AddrPort, timeout time.Duration) (Reply, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return Reply{}, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Reply{}, err
	}
	out := make([]byte, packetSize)
	out[0] = 4<<3 | modeClient
	sent := time.Now()
	putTimestamp(out[40:], sent)
	if _, err := c.Write(out); err != nil {
		return Reply{}, err
	}
	in := make([]byte, 512)
	n, err := c.Read(in)
	arrived := time.Now()
	if err != nil {
		return Reply{}, err
	}
	if n < packetSize {
		return Reply{}, fmt.Errorf("short reply: %d bytes", n)
	}
	in = in[:n]
	if mode := in[0] & 7; mode != modeServer {
		return Reply{}, fmt.Errorf("reply has mode %d, want %d", mode, modeServer)
	}
	if !bytes.Equal(in[24:32], out[40:48]) {
		return Reply{}, errors.New("reply does not echo our transmit timestamp")
	}
	r := Reply{
		Stratum:        in[1],
		RootDelay:      short(in[4:]),
		RootDispersion: short(in[8:]),
	}
	r.RefID = uint32(in[12])<<24 | uint32(in[13])<<16 | uint32(in[14])<<8 | uint32(in[15])
	if in[0]>>6 == leapUnsynchronized || r.Stratum == 0 || r.Stratum > 15 {
		return r, errors.New("server is not synchronized")
	}
	received, transmitted := timestamp(in[32:]), timestamp(in[40:])
	r.Offset = (received.Sub(sent) + transmitted.Sub(arrived)) / 2
	r.Delay = arrived.Sub(sent) - transmitted.Sub(received)
	return r, nil
}
