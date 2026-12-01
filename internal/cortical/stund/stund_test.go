package stund

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func newBinding(modern, fingerprint bool) []byte {
	b := make([]byte, headerSize)
	binary.BigEndian.PutUint16(b[0:], 0x0001)
	if modern {
		binary.BigEndian.PutUint32(b[4:], magicCookie)
	} else {
		binary.BigEndian.PutUint32(b[4:], 0xdeadbeef)
	}
	copy(b[8:20], []byte("transaction!"))
	if fingerprint {
		binary.BigEndian.PutUint16(b[2:], 8)
		b = append(b, 0x80, 0x28, 0, 4, 0, 0, 0, 0)
		binary.BigEndian.PutUint32(b[24:], crc32.ChecksumIEEE(b[:20])^fingerprintXOR)
	}
	return b
}

func decodeAddress(t *testing.T, resp []byte, wantType uint16) netip.AddrPort {
	t.Helper()
	if binary.BigEndian.Uint16(resp[0:]) != bindingSuccess {
		t.Fatalf("message type %#x", binary.BigEndian.Uint16(resp[0:]))
	}
	if int(binary.BigEndian.Uint16(resp[2:]))+headerSize != len(resp) {
		t.Fatalf("length field %d for %d bytes", binary.BigEndian.Uint16(resp[2:]), len(resp))
	}
	attr := resp[headerSize:]
	if binary.BigEndian.Uint16(attr) != wantType {
		t.Fatalf("attribute %#x, want %#x", binary.BigEndian.Uint16(attr), wantType)
	}
	size := int(binary.BigEndian.Uint16(attr[2:]))
	ip := append([]byte(nil), attr[8:4+size]...)
	port := binary.BigEndian.Uint16(attr[6:])
	if wantType == attrXORMappedAddress {
		port ^= magicCookie >> 16
		for i := range ip {
			ip[i] ^= resp[4+i]
		}
	}
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a, port)
}

func TestReply(t *testing.T) {
	out := make([]byte, maxReply)
	for _, src := range []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:40000"), netip.MustParseAddrPort("[2001:db8::42]:5060"), netip.MustParseAddrPort("[::ffff:203.0.113.9]:1")} {
		req, ok := parse(newBinding(true, false))
		if !ok {
			t.Fatal("modern request rejected")
		}
		resp := out[:reply(out, req, src)]
		if got := decodeAddress(t, resp, attrXORMappedAddress); got != netip.AddrPortFrom(src.Addr().Unmap(), src.Port()) {
			t.Errorf("xor-mapped %v, want %v", got, src)
		}
		if string(resp[4:20]) != string(newBinding(true, false)[4:20]) {
			t.Error("transaction id not echoed")
		}
		classic, _ := parse(newBinding(false, false))
		if got := decodeAddress(t, out[:reply(out, classic, src)], attrMappedAddress); got != netip.AddrPortFrom(src.Addr().Unmap(), src.Port()) {
			t.Errorf("mapped %v, want %v", got, src)
		}
	}
	req, ok := parse(newBinding(true, true))
	if !ok || !req.fingerprint {
		t.Fatal("fingerprinted request rejected")
	}
	resp := out[:reply(out, req, netip.MustParseAddrPort("192.0.2.1:9"))]
	fp := resp[len(resp)-8:]
	if binary.BigEndian.Uint16(fp) != attrFingerprint || binary.BigEndian.Uint32(fp[4:]) != crc32.ChecksumIEEE(resp[:len(resp)-8])^fingerprintXOR {
		t.Error("bad fingerprint on the response")
	}
	if len(resp) > 2*len(newBinding(true, true)) {
		t.Errorf("response %d bytes for a %d byte request", len(resp), len(newBinding(true, true)))
	}
}

func TestParseRejects(t *testing.T) {
	bad := newBinding(true, true)
	bad[len(bad)-1] ^= 1
	cases := map[string][]byte{
		"short":           make([]byte, 10),
		"not a binding":   append([]byte{0x01, 0x01}, newBinding(true, false)[2:]...),
		"rtp-looking":     append([]byte{0x80}, newBinding(true, false)[1:]...),
		"bad length":      append(newBinding(true, false), 0, 0, 0, 0),
		"bad fingerprint": bad,
		"attribute overrun": func() []byte {
			b := newBinding(true, false)
			binary.BigEndian.PutUint16(b[2:], 4)
			return append(b, 0x00, 0x06, 0x00, 0x20)
		}(),
	}
	for name, b := range cases {
		if _, ok := parse(b); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestServe(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, conn) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	c, err := net.DialUDP("udp", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(newBinding(true, true))
	c.Write([]byte("junk"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	got := decodeAddressNoFP(t, buf[:n])
	if got != c.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Errorf("server saw us as %v, we are %v", got, c.LocalAddr())
	}
	addr := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	if seen, err := Query(context.Background(), addr, time.Second); err != nil || !seen.Addr().IsLoopback() {
		t.Errorf("Query: %v %v", seen, err)
	}
	time.Sleep(50 * time.Millisecond)
	if srv.replies.Load() != 2 || srv.invalid.Load() != 1 {
		t.Errorf("replies %d invalid %d", srv.replies.Load(), srv.invalid.Load())
	}
}

func decodeAddressNoFP(t *testing.T, resp []byte) netip.AddrPort {
	t.Helper()
	b := append([]byte(nil), resp[:len(resp)-8]...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)-headerSize))
	return decodeAddress(t, b, attrXORMappedAddress)
}
