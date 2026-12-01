package nts

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

const ntpEpochOffset = 2208988800

type Result struct {
	Time    time.Time
	RTT     time.Duration
	Stratum uint8
	Cookies [][]byte
}

var ErrNAK = errors.New("nts: server answered NTSN, run key exchange again")

func putNTPTime(b []byte, t time.Time) {
	binary.BigEndian.PutUint32(b, uint32(t.Unix()+ntpEpochOffset))
	binary.BigEndian.PutUint32(b[4:], uint32(uint64(t.Nanosecond())<<32/1e9))
}

func ntpTime(b []byte) time.Time {
	sec := int64(binary.BigEndian.Uint32(b))
	if sec < 1<<31 {
		sec += 1 << 32
	}
	frac := uint64(binary.BigEndian.Uint32(b[4:]))
	return time.Unix(sec-ntpEpochOffset, int64(frac*1e9>>32))
}

func buildQuery(ke KEResult, placeholders int) (packet, uid []byte, err error) {
	if len(ke.Cookies) == 0 {
		return nil, nil, errors.New("nts: no cookies left")
	}
	p := make([]byte, ntpHeader)
	p[0] = 4<<3 | 3
	if _, err := rand.Read(p[40:48]); err != nil {
		return nil, nil, err
	}
	uid = make([]byte, minUniqueID)
	if _, err := rand.Read(uid); err != nil {
		return nil, nil, err
	}
	p = appendField(p, efUniqueID, uid)
	cookie := ke.Cookies[0]
	p = appendField(p, efCookie, cookie)
	for range placeholders {
		p = appendField(p, efPlaceholder, make([]byte, len(cookie)))
	}
	c2s, err := newSIV(ke.keys.c2s)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	sealed := c2s.seal(nonce, nil, p)
	body := binary.BigEndian.AppendUint16(nil, uint16(len(nonce)))
	body = binary.BigEndian.AppendUint16(body, uint16(len(sealed)))
	body = append(body, nonce...)
	body = append(body, sealed...)
	return appendField(p, efAuth, body), uid, nil
}

func checkReply(ke KEResult, req, uid, reply []byte) (Result, error) {
	if len(reply) < ntpHeader || reply[0]&7 != 4 || !bytes.Equal(reply[24:32], req[40:48]) {
		return Result{}, errors.New("nts: not a reply to this request")
	}
	fields, ok := parseFields(reply)
	if !ok {
		return Result{}, errors.New("nts: malformed reply")
	}
	var gotUID []byte
	authStart := -1
	var auth []byte
	for _, f := range fields {
		switch f.typ {
		case efUniqueID:
			gotUID = f.body
		case efAuth:
			authStart, auth = f.start, f.body
		}
	}
	if !bytes.Equal(gotUID, uid) {
		return Result{}, errors.New("nts: unique identifier mismatch")
	}
	if reply[1] == 0 && string(reply[12:16]) == "NTSN" && authStart < 0 {
		return Result{}, ErrNAK
	}
	if authStart < 0 || len(auth) < 4 {
		return Result{}, errors.New("nts: reply is not authenticated")
	}
	nl := int(binary.BigEndian.Uint16(auth))
	cl := int(binary.BigEndian.Uint16(auth[2:]))
	if 4+pad4(nl)+pad4(cl) > len(auth) {
		return Result{}, errors.New("nts: malformed authenticator")
	}
	s2c, err := newSIV(ke.keys.s2c)
	if err != nil {
		return Result{}, err
	}
	plain, err := s2c.open(auth[4:4+nl], auth[4+pad4(nl):4+pad4(nl)+cl], reply[:authStart])
	if err != nil {
		return Result{}, errors.New("nts: reply failed authentication")
	}
	res := Result{Time: ntpTime(reply[40:48]), Stratum: reply[1]}
	inner := append(make([]byte, ntpHeader), plain...)
	enc, ok := parseFields(inner)
	if !ok {
		return Result{}, errors.New("nts: malformed encrypted fields")
	}
	for _, f := range enc {
		if f.typ == efCookie {
			res.Cookies = append(res.Cookies, f.body)
		}
	}
	return res, nil
}

func Query(ctx context.Context, addr string, ke KEResult) (Result, error) {
	req, uid, err := buildQuery(ke, 0)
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
			return Result{}, err
		}
		res, err := checkReply(ke, req, uid, buf[:n])
		if err == nil || errors.Is(err, ErrNAK) {
			res.RTT = time.Since(start)
			return res, err
		}
	}
}
