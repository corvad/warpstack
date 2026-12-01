package nts

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	efUniqueID    uint16 = 0x0104
	efCookie      uint16 = 0x0204
	efPlaceholder uint16 = 0x0304
	efAuth        uint16 = 0x0404

	ntpHeader     = 48
	minUniqueID   = 32
	responseNonce = 16
)

type field struct {
	typ   uint16
	start int
	body  []byte
}

func parseFields(p []byte) ([]field, bool) {
	var out []field
	for off := ntpHeader; off < len(p); {
		if len(p)-off < 4 {
			return nil, false
		}
		typ := binary.BigEndian.Uint16(p[off:])
		n := int(binary.BigEndian.Uint16(p[off+2:]))
		if n < 4 || n%4 != 0 || off+n > len(p) {
			return nil, false
		}
		out = append(out, field{typ: typ, start: off, body: p[off+4 : off+n]})
		off += n
	}
	return out, true
}

func appendField(b []byte, typ uint16, body []byte) []byte {
	n := 4 + len(body)
	pad := (4 - n%4) % 4
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(n+pad))
	b = append(b, body...)
	return append(b, make([]byte, pad)...)
}

func pad4(n int) int {
	return (n + 3) &^ 3
}

type ntsRequest struct {
	uid          []byte
	cookie       []byte
	placeholders int
	authStart    int
	nonce        []byte
	ciphertext   []byte
}

func parseNTS(p []byte) (ntsRequest, bool) {
	fields, ok := parseFields(p)
	if !ok {
		return ntsRequest{}, false
	}
	var r ntsRequest
	r.authStart = -1
	for _, f := range fields {
		if r.authStart >= 0 {
			break
		}
		switch f.typ {
		case efUniqueID:
			if r.uid != nil {
				return ntsRequest{}, false
			}
			r.uid = f.body
		case efCookie:
			if r.cookie != nil {
				return ntsRequest{}, false
			}
			r.cookie = f.body
		case efPlaceholder:
			r.placeholders++
		case efAuth:
			if len(f.body) < 4 {
				return ntsRequest{}, false
			}
			nl := int(binary.BigEndian.Uint16(f.body))
			cl := int(binary.BigEndian.Uint16(f.body[2:]))
			if 4+pad4(nl)+pad4(cl) > len(f.body) {
				return ntsRequest{}, false
			}
			r.nonce = f.body[4 : 4+nl]
			r.ciphertext = f.body[4+pad4(nl) : 4+pad4(nl)+cl]
			r.authStart = f.start
		}
	}
	if r.uid == nil || r.cookie == nil || r.authStart < 0 || len(r.uid) < minUniqueID {
		return ntsRequest{}, false
	}
	return r, true
}

func isNTS(p []byte) bool {
	fields, ok := parseFields(p)
	if !ok {
		return false
	}
	for _, f := range fields {
		if f.typ == efUniqueID || f.typ == efCookie || f.typ == efAuth {
			return true
		}
	}
	return false
}

func (s *Server) HandleNTP(in, out []byte) (int, bool) {
	if len(in) <= ntpHeader || !isNTS(in) {
		return 0, false
	}
	s.requests.Add(1)
	now := s.now()
	req, ok := parseNTS(in)
	if !ok {
		s.invalid.Add(1)
		return 0, true
	}
	keys, err := s.jar.open(req.cookie, now)
	if err == nil {
		var c2s *siv
		if c2s, err = newSIV(keys.c2s); err == nil {
			_, err = c2s.open(req.nonce, req.ciphertext, in[:req.authStart])
		}
	}
	if err != nil {
		s.naks.Add(1)
		return s.nak(req, out), true
	}
	reply := append(out[:ntpHeader:len(out)], nil...)
	reply = appendField(reply, efUniqueID, req.uid)
	budget := len(in) - len(reply) - 4 - 4 - responseNonce - sivTagSize
	cookieField := pad4(4 + cookieSize)
	count := min(1+req.placeholders, max(0, budget/cookieField), 8)
	if count == 0 {
		s.invalid.Add(1)
		return 0, true
	}
	var plain []byte
	for range count {
		c, err := s.jar.seal(keys, now)
		if err != nil {
			s.invalid.Add(1)
			return 0, true
		}
		plain = appendField(plain, efCookie, c)
	}
	s2c, err := newSIV(keys.s2c)
	if err != nil {
		s.invalid.Add(1)
		return 0, true
	}
	nonce := make([]byte, responseNonce)
	rand.Read(nonce)
	sealed := s2c.seal(nonce, plain, reply)
	body := make([]byte, 4, 4+responseNonce+len(sealed))
	binary.BigEndian.PutUint16(body, responseNonce)
	binary.BigEndian.PutUint16(body[2:], uint16(len(sealed)))
	body = append(body, nonce...)
	body = append(body, sealed...)
	reply = appendField(reply, efAuth, body)
	if len(reply) > len(out) || len(reply) > len(in) {
		s.invalid.Add(1)
		return 0, true
	}
	s.replies.Add(1)
	return len(reply), true
}

func (s *Server) nak(req ntsRequest, out []byte) int {
	reply := append(out[:ntpHeader:len(out)], nil...)
	reply[0] = 3<<6 | reply[0]&0x3f
	reply[1] = 0
	copy(reply[12:16], "NTSN")
	reply = appendField(reply, efUniqueID, req.uid)
	return len(reply)
}
