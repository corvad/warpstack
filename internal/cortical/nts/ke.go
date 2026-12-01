package nts

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	recEnd         uint16 = 0
	recNextProto   uint16 = 1
	recError       uint16 = 2
	recWarning     uint16 = 3
	recAEAD        uint16 = 4
	recNewCookie   uint16 = 5
	recServer      uint16 = 6
	recPort        uint16 = 7
	criticalBit    uint16 = 0x8000
	protoNTPv4     uint16 = 0
	errUnknownCrit        = 0
	errBadRequest         = 1
	errInternal           = 2

	ALPN          = "ntske/1"
	exporterLabel = "EXPORTER-network-time-security"
	DefaultKEPort = 4460
	keTimeout     = 10 * time.Second
	maxKERequest  = 1024
	cookiesPerKE  = 8
)

type record struct {
	critical bool
	typ      uint16
	body     []byte
}

func appendRecord(b []byte, critical bool, typ uint16, body []byte) []byte {
	if critical {
		typ |= criticalBit
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

func readRecords(r io.Reader, limit int) ([]record, error) {
	var out []record
	total := 0
	for {
		var h [4]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(h[2:]))
		total += 4 + n
		if total > limit {
			return nil, errors.New("nts-ke: message too long")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		typ := binary.BigEndian.Uint16(h[:])
		rec := record{critical: typ&criticalBit != 0, typ: typ &^ criticalBit, body: body}
		out = append(out, rec)
		if rec.typ == recEnd {
			return out, nil
		}
	}
}

func u16s(b []byte) ([]uint16, bool) {
	if len(b)%2 != 0 {
		return nil, false
	}
	out := make([]uint16, len(b)/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return out, true
}

func exportKeys(cs tls.ConnectionState, aead uint16) (sessionKeys, error) {
	ctx := func(dir byte) []byte {
		c := binary.BigEndian.AppendUint16(nil, protoNTPv4)
		c = binary.BigEndian.AppendUint16(c, aead)
		return append(c, dir)
	}
	c2s, err := cs.ExportKeyingMaterial(exporterLabel, ctx(0), sivKeySize)
	if err != nil {
		return sessionKeys{}, err
	}
	s2c, err := cs.ExportKeyingMaterial(exporterLabel, ctx(1), sivKeySize)
	if err != nil {
		return sessionKeys{}, err
	}
	return sessionKeys{aead: aead, c2s: c2s, s2c: s2c}, nil
}

func errorResponse(code uint16) []byte {
	b := appendRecord(nil, true, recError, binary.BigEndian.AppendUint16(nil, code))
	return appendRecord(b, true, recEnd, nil)
}

func (s *Server) keResponse(cs tls.ConnectionState, recs []record) ([]byte, string) {
	var protos, aeads []uint16
	sawProto := false
	for _, r := range recs {
		switch r.typ {
		case recEnd:
		case recNextProto:
			if sawProto {
				return errorResponse(errBadRequest), "bad request"
			}
			sawProto = true
			var ok bool
			if protos, ok = u16s(r.body); !ok {
				return errorResponse(errBadRequest), "bad request"
			}
		case recAEAD:
			var ok bool
			if aeads, ok = u16s(r.body); !ok {
				return errorResponse(errBadRequest), "bad request"
			}
		case recServer, recPort, recWarning:
		default:
			if r.critical {
				return errorResponse(errUnknownCrit), "unknown critical record"
			}
		}
	}
	if !sawProto {
		return errorResponse(errBadRequest), "bad request"
	}
	hasNTP := false
	for _, p := range protos {
		hasNTP = hasNTP || p == protoNTPv4
	}
	if !hasNTP {
		b := appendRecord(nil, true, recNextProto, nil)
		return appendRecord(b, true, recEnd, nil), "no common protocol"
	}
	hasSIV := false
	for _, a := range aeads {
		hasSIV = hasSIV || a == AEADAESSIVCMAC256
	}
	if !hasSIV {
		return errorResponse(errBadRequest), "no common aead"
	}
	keys, err := exportKeys(cs, AEADAESSIVCMAC256)
	if err != nil {
		return errorResponse(errInternal), "key export failed"
	}
	b := appendRecord(nil, true, recNextProto, binary.BigEndian.AppendUint16(nil, protoNTPv4))
	b = appendRecord(b, false, recAEAD, binary.BigEndian.AppendUint16(nil, AEADAESSIVCMAC256))
	now := s.now()
	for range cookiesPerKE {
		c, err := s.jar.seal(keys, now)
		if err != nil {
			return errorResponse(errInternal), "cookie failed"
		}
		b = appendRecord(b, false, recNewCookie, c)
	}
	return appendRecord(b, true, recEnd, nil), ""
}

func (s *Server) serveKE(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(keTimeout))
	conn := tls.Server(raw, s.tlsConfig)
	if err := conn.HandshakeContext(ctx); err != nil {
		s.keFailed.Add(1)
		return
	}
	cs := conn.ConnectionState()
	if cs.NegotiatedProtocol != ALPN {
		s.keFailed.Add(1)
		return
	}
	recs, err := readRecords(conn, maxKERequest)
	if err != nil {
		s.keFailed.Add(1)
		return
	}
	resp, problem := s.keResponse(cs, recs)
	if _, err := conn.Write(resp); err != nil {
		s.keFailed.Add(1)
		return
	}
	if problem != "" {
		s.keFailed.Add(1)
		return
	}
	s.keDone.Add(1)
	conn.CloseWrite()
}

type KEResult struct {
	Cookies [][]byte
	Server  string
	Port    uint16
	keys    sessionKeys
}

func Exchange(ctx context.Context, addr string, cfg *tls.Config) (KEResult, error) {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{ALPN}
	cfg.MinVersion = tls.VersionTLS13
	d := tls.Dialer{Config: cfg}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return KEResult{}, err
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	req := appendRecord(nil, true, recNextProto, binary.BigEndian.AppendUint16(nil, protoNTPv4))
	req = appendRecord(req, false, recAEAD, binary.BigEndian.AppendUint16(nil, AEADAESSIVCMAC256))
	req = appendRecord(req, true, recEnd, nil)
	if _, err := conn.Write(req); err != nil {
		return KEResult{}, err
	}
	recs, err := readRecords(conn, 1<<16)
	if err != nil {
		return KEResult{}, err
	}
	var res KEResult
	proto, aead := false, false
	for _, r := range recs {
		switch r.typ {
		case recError:
			return KEResult{}, fmt.Errorf("nts-ke: server error %x", r.body)
		case recNextProto:
			p, ok := u16s(r.body)
			proto = ok && len(p) == 1 && p[0] == protoNTPv4
		case recAEAD:
			a, ok := u16s(r.body)
			aead = ok && len(a) == 1 && a[0] == AEADAESSIVCMAC256
		case recNewCookie:
			res.Cookies = append(res.Cookies, r.body)
		case recServer:
			res.Server = string(r.body)
		case recPort:
			if len(r.body) == 2 {
				res.Port = binary.BigEndian.Uint16(r.body)
			}
		}
	}
	if !proto || !aead || len(res.Cookies) == 0 {
		return KEResult{}, errors.New("nts-ke: server did not agree to NTPv4 with AES-SIV-CMAC-256")
	}
	if res.keys, err = exportKeys(conn.ConnectionState(), AEADAESSIVCMAC256); err != nil {
		return KEResult{}, err
	}
	return res, nil
}
