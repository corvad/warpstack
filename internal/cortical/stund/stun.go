package stund

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"net/netip"
	"time"
)

const (
	headerSize     = 20
	magicCookie    = 0x2112A442
	bindingRequest = 0x0001
	bindingSuccess = 0x0101

	attrMappedAddress    = 0x0001
	attrXORMappedAddress = 0x0020
	attrSoftware         = 0x8022
	attrFingerprint      = 0x8028

	fingerprintXOR = 0x5354554e
	maxReply       = 128
)

type request struct {
	txid        [16]byte
	modern      bool
	fingerprint bool
}

func parse(b []byte) (request, bool) {
	if len(b) < headerSize || b[0]&0xc0 != 0 {
		return request{}, false
	}
	if binary.BigEndian.Uint16(b[0:2]) != bindingRequest {
		return request{}, false
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length%4 != 0 || headerSize+length != len(b) {
		return request{}, false
	}
	var r request
	copy(r.txid[:], b[4:20])
	r.modern = binary.BigEndian.Uint32(b[4:8]) == magicCookie
	for off := headerSize; off+4 <= len(b); {
		typ := binary.BigEndian.Uint16(b[off:])
		size := int(binary.BigEndian.Uint16(b[off+2:]))
		next := off + 4 + (size+3)&^3
		if next > len(b) {
			return request{}, false
		}
		if typ == attrFingerprint && r.modern {
			if size != 4 || next != len(b) {
				return request{}, false
			}
			want := crc32.ChecksumIEEE(b[:off]) ^ fingerprintXOR
			if binary.BigEndian.Uint32(b[off+4:]) != want {
				return request{}, false
			}
			r.fingerprint = true
		}
		off = next
	}
	return r, true
}

func putAddress(out []byte, typ uint16, src netip.AddrPort, xor bool, txid [16]byte) int {
	addr := src.Addr().Unmap()
	ip := addr.AsSlice()
	family := byte(0x01)
	if addr.Is6() {
		family = 0x02
	}
	port := src.Port()
	if xor {
		port ^= magicCookie >> 16
		for i := range ip {
			ip[i] ^= txid[i]
		}
	}
	binary.BigEndian.PutUint16(out[0:], typ)
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(ip)))
	out[4] = 0
	out[5] = family
	binary.BigEndian.PutUint16(out[6:], port)
	copy(out[8:], ip)
	return 8 + len(ip)
}

func reply(out []byte, r request, src netip.AddrPort) int {
	binary.BigEndian.PutUint16(out[0:], bindingSuccess)
	copy(out[4:20], r.txid[:])
	n := headerSize
	if r.modern {
		n += putAddress(out[n:], attrXORMappedAddress, src, true, r.txid)
	} else {
		n += putAddress(out[n:], attrMappedAddress, src, false, r.txid)
	}
	if r.fingerprint {
		binary.BigEndian.PutUint16(out[2:], uint16(n-headerSize+8))
		binary.BigEndian.PutUint16(out[n:], attrFingerprint)
		binary.BigEndian.PutUint16(out[n+2:], 4)
		binary.BigEndian.PutUint32(out[n+4:], crc32.ChecksumIEEE(out[:n])^fingerprintXOR)
		n += 8
	} else {
		binary.BigEndian.PutUint16(out[2:], uint16(n-headerSize))
	}
	return n
}

func Query(ctx context.Context, server netip.AddrPort, timeout time.Duration) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	req := make([]byte, headerSize)
	binary.BigEndian.PutUint16(req[0:], bindingRequest)
	binary.BigEndian.PutUint32(req[4:], magicCookie)
	if _, err := rand.Read(req[8:20]); err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := c.Write(req); err != nil {
		return netip.AddrPort{}, err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return netip.AddrPort{}, err
	}
	resp := buf[:n]
	if n < headerSize+12 || binary.BigEndian.Uint16(resp) != bindingSuccess || string(resp[4:20]) != string(req[4:20]) {
		return netip.AddrPort{}, errors.New("not a binding success response for our request")
	}
	attr := resp[headerSize:]
	if binary.BigEndian.Uint16(attr) != attrXORMappedAddress {
		return netip.AddrPort{}, errors.New("no XOR-MAPPED-ADDRESS in the response")
	}
	size := int(binary.BigEndian.Uint16(attr[2:]))
	if size != 8 && size != 20 || len(attr) < 4+size {
		return netip.AddrPort{}, errors.New("malformed XOR-MAPPED-ADDRESS")
	}
	ip := append([]byte(nil), attr[8:4+size]...)
	for i := range ip {
		ip[i] ^= resp[4+i]
	}
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(attr[6:])^magicCookie>>16), nil
}
