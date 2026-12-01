package roughtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const requestSize = 1024

type Result struct {
	Midpoint time.Time
	Radius   time.Duration
	RTT      time.Duration
	Version  string
}

func newRequest(p profile, typed bool, srv []byte) (packet, nonce []byte, err error) {
	nonce = make([]byte, p.nonce)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	m := message{tagNONC: nonce}
	if p.framed {
		m[tagVER] = u32(p.version)
	}
	if typed && p.typ != typeNone {
		m[tagTYPE] = u32(0)
	}
	if p.srv && srv != nil {
		m[tagSRV] = srv
	}
	pad := tagZZZZ
	switch {
	case !p.framed:
		pad = tagPAD
	case p.time != timeSeconds:
		pad = 0x00444150
	}
	m[pad] = nil
	size := len(m.encode())
	if p.framed {
		size += packetHeader
	}
	if size < requestSize {
		m[pad] = make([]byte, requestSize-size)
	}
	packet = m.encode()
	if p.framed {
		packet = frame(packet)
	}
	return packet, nonce, nil
}

func verify(p profile, pub ed25519.PublicKey, request, nonce []byte, typed bool, reply []byte) (Result, error) {
	fail := func(what string) (Result, error) {
		return Result{}, fmt.Errorf("roughtime %s reply: %s", p.name, what)
	}
	body := reply
	if p.framed {
		var ok bool
		if body, ok = unframe(reply); !ok {
			return fail("bad packet header")
		}
	}
	m, err := parseMessage(body)
	if err != nil {
		return fail("malformed")
	}
	cert, err := parseMessage(m[tagCERT])
	if err != nil {
		return fail("malformed CERT")
	}
	if len(cert[tagSIG]) != ed25519.SignatureSize || !ed25519.Verify(pub, append([]byte(p.delegation), cert[tagDELE]...), cert[tagSIG]) {
		return fail("delegation signature does not verify")
	}
	dele, err := parseMessage(cert[tagDELE])
	if err != nil || len(dele[tagPUBK]) != ed25519.PublicKeySize || len(dele[tagMINT]) != 8 || len(dele[tagMAXT]) != 8 {
		return fail("malformed DELE")
	}
	if len(m[tagSIG]) != ed25519.SignatureSize || !ed25519.Verify(dele[tagPUBK], append([]byte(p.response), m[tagSREP]...), m[tagSIG]) {
		return fail("response signature does not verify")
	}
	srep, err := parseMessage(m[tagSREP])
	if err != nil || len(srep[tagMIDP]) != 8 || len(srep[tagRADI]) != 4 {
		return fail("malformed SREP")
	}
	echoed := m[tagNONC]
	if p.nonceInSREP {
		echoed = srep[tagNONC]
	}
	if !bytes.Equal(echoed, nonce) {
		return fail("nonce not echoed")
	}
	if p.topVER {
		if v, ok := versionOf(m[tagVER]); !ok || v != p.version {
			return fail("wrong VER")
		}
	}
	if p.signedVER {
		if v, ok := versionOf(srep[tagVER]); !ok || v != p.version {
			return fail("wrong signed VER")
		}
		vers, ok := readU32s(srep[tagVERS])
		found := false
		for _, v := range vers {
			found = found || v == p.version
		}
		if !ok || !found {
			return fail("VERS does not list the version")
		}
	}
	if (typed && p.typ != typeNone) || p.typ == typeRequired {
		if v, ok := versionOf(m[tagTYPE]); !ok || v != 1 {
			return fail("TYPE is not 1")
		}
	}
	idx, ok := versionOf(m[tagINDX])
	if !ok {
		return fail("malformed INDX")
	}
	size := len(p.sum(nil))
	path := m[tagPATH]
	if len(path)%size != 0 || len(path)/size > 32 {
		return fail("malformed PATH")
	}
	h := p.leaf(nonce, request)
	for ; len(path) > 0; path = path[size:] {
		sibling := path[:size]
		if (idx&1 == 0) != p.nodeFirst {
			h = p.node(h, sibling)
		} else {
			h = p.node(sibling, h)
		}
		idx >>= 1
	}
	if idx != 0 || !bytes.Equal(h, srep[tagROOT]) {
		return fail("request is not in the Merkle tree")
	}
	midp := binary.LittleEndian.Uint64(srep[tagMIDP])
	if midp < binary.LittleEndian.Uint64(dele[tagMINT]) || midp > binary.LittleEndian.Uint64(dele[tagMAXT]) {
		return fail("midpoint outside the delegation")
	}
	return Result{
		Midpoint: p.fromStamp(midp),
		Radius:   p.radiusDuration(binary.LittleEndian.Uint32(srep[tagRADI])),
		Version:  p.name,
	}, nil
}

func Query(ctx context.Context, addr string, pub ed25519.PublicKey, version uint32) (Result, error) {
	p := google
	if version != versionGoogle {
		var ok bool
		if p, ok = profileFor(version); !ok {
			return Result{}, fmt.Errorf("roughtime: unsupported version %#x", version)
		}
	}
	req, nonce, err := newRequest(p, true, srvValue(pub))
	if err != nil {
		return Result{}, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	start := time.Now()
	if _, err := conn.Write(req); err != nil {
		return Result{}, err
	}
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, err
		}
		res, err := verify(p, pub, req, nonce, true, buf[:n])
		if err != nil {
			continue
		}
		res.RTT = time.Since(start)
		return res, nil
	}
}
