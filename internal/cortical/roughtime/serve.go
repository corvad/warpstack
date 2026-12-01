package roughtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"time"
)

const (
	maxBatch     = 64
	queueDepth   = 4096
	greaseOneIn  = 1024
	tcpMaxConns  = 512
	tcpIdle      = 10 * time.Second
	tcpMaxPacket = 8192
)

var tcpSlots = make(chan struct{}, tcpMaxConns)

type request struct {
	profile profile
	nonce   []byte
	typed   bool
	self    bool
	packet  []byte
}

func (s *Server) parse(in []byte) (request, bool) {
	body, framed := unframe(in)
	if !framed {
		body = in
	}
	m, err := parseMessage(body)
	if err != nil {
		return request{}, false
	}
	var p profile
	ver, hasVER := m[tagVER]
	switch {
	case framed && hasVER:
		offered, ok := readU32s(ver)
		if !ok {
			return request{}, false
		}
		if p, ok = choose(offered); !ok {
			return request{}, false
		}
		if p.signedVER && len(offered) > 32 {
			return request{}, false
		}
	case !framed && !hasVER:
		p = google
	default:
		return request{}, false
	}
	nonce := m[tagNONC]
	if len(nonce) != p.nonce {
		return request{}, false
	}
	typ, typed := m[tagTYPE]
	if typed && p.typ != typeNone {
		if v, ok := versionOf(typ); !ok || v != 0 {
			return request{}, false
		}
	}
	if !typed && p.typ == typeRequired {
		return request{}, false
	}
	if srv, ok := m[tagSRV]; ok && p.srv && !bytes.Equal(srv, s.srv) {
		return request{}, false
	}
	return request{profile: p, nonce: nonce, typed: typed && p.typ != typeNone, packet: in}, true
}

func (p profile) batchable() bool {
	return p.version == VersionRFC || p.version == versionGoogle
}

type tree struct {
	levels [][][]byte
}

func newTree(p profile, leaves [][]byte) tree {
	width := 1 << bits.Len(uint(len(leaves)-1))
	level := make([][]byte, width)
	copy(level, leaves)
	empty := make([]byte, len(leaves[0]))
	for i := len(leaves); i < width; i++ {
		level[i] = empty
	}
	t := tree{levels: [][][]byte{level}}
	for len(level) > 1 {
		up := make([][]byte, len(level)/2)
		for i := range up {
			up[i] = p.node(level[2*i], level[2*i+1])
		}
		t.levels = append(t.levels, up)
		level = up
	}
	return t
}

func (t tree) root() []byte {
	return t.levels[len(t.levels)-1][0]
}

func (t tree) path(i int) []byte {
	var out []byte
	for _, level := range t.levels[:len(t.levels)-1] {
		out = append(out, level[i^1]...)
		i >>= 1
	}
	return out
}

func (s *Server) signed(p profile, d *delegation, now time.Time, radius time.Duration, root []byte, nonce []byte) (srep, sig []byte) {
	mid := p.midpoint(now)
	m := message{
		tagROOT: root,
		tagMIDP: u64(p.stamp(mid)),
		tagRADI: u32(p.radius(mid, now, radius)),
	}
	if p.nonceInSREP {
		m[tagNONC] = nonce
	}
	if p.signedVER {
		m[tagVER] = u32(p.version)
		m[tagVERS] = supportedVERS
	}
	srep = m.encode()
	s.batches.Add(1)
	return srep, ed25519.Sign(d.key, append([]byte(p.response), srep...))
}

func (s *Server) assemble(req request, d *delegation, srep, sig []byte, index int, path []byte) message {
	p := req.profile
	m := message{
		tagSIG:  sig,
		tagSREP: srep,
		tagCERT: d.cert(p),
		tagINDX: u32(uint32(index)),
		tagPATH: path,
	}
	if !p.nonceInSREP {
		m[tagNONC] = req.nonce
	}
	if p.topVER {
		m[tagVER] = u32(p.version)
	}
	if req.typed || p.typ == typeRequired {
		m[tagTYPE] = u32(1)
	}
	return m
}

func (s *Server) grease(req request, m message) bool {
	p := req.profile
	if req.self || p.version != VersionRFC || s.greaseOne == 0 || mrand.IntN(s.greaseOne) != 0 {
		return false
	}
	if mrand.IntN(2) == 0 {
		var tag uint32
		for tag == 0 || isKnownTag(tag) {
			var b [4]byte
			for i := range b {
				b[i] = byte('A' + mrand.IntN(26))
			}
			tag = binary.LittleEndian.Uint32(b[:])
		}
		v := make([]byte, 4)
		rand.Read(v)
		m[tag] = v
		return true
	}
	srep, err := parseMessage(m[tagSREP])
	if err != nil {
		return false
	}
	midp := binary.LittleEndian.Uint64(srep[tagMIDP])
	shift := uint64(3600 + mrand.IntN(86400))
	if mrand.IntN(2) == 0 {
		midp -= shift
	} else {
		midp += shift
	}
	srep[tagMIDP] = u64(midp)
	m[tagSREP] = srep.encode()
	bad := make([]byte, ed25519.SignatureSize)
	rand.Read(bad)
	m[tagSIG] = bad
	return true
}

func isKnownTag(t uint32) bool {
	switch t {
	case tagSIG, tagVER, tagSRV, tagNONC, tagDELE, tagTYPE, tagPATH, tagRADI, tagPUBK, tagMIDP, tagSREP, tagVERS, tagMINT, tagROOT, tagCERT, tagMAXT, tagINDX, tagZZZZ, tagPAD, 0x00444150:
		return true
	}
	return false
}

func (s *Server) finish(req request, m message) ([]byte, bool) {
	greased := s.grease(req, m)
	out := m.encode()
	if req.profile.framed {
		out = frame(out)
	}
	if len(out) > len(req.packet) {
		s.tooLarge.Add(1)
		return nil, false
	}
	if req.self {
		return out, true
	}
	if greased {
		s.greased.Add(1)
	}
	s.versions.add(req.profile.name)
	return out, true
}

func (s *Server) answerBatch(in [][]byte, now time.Time) [][]byte {
	return s.answerFrom(in, nil, now)
}

func (s *Server) answerFrom(in [][]byte, self []bool, now time.Time) [][]byte {
	out := make([][]byte, len(in))
	reqs := make([]request, len(in))
	ok := make([]bool, len(in))
	any := false
	for i, b := range in {
		reqs[i], ok[i] = s.parse(b)
		mine := self != nil && self[i]
		reqs[i].self = mine
		if !ok[i] && !mine {
			s.invalid.Add(1)
		}
		any = any || ok[i]
	}
	if !any {
		return out
	}
	synced, radius := s.clock(now)
	if !synced {
		for i := range in {
			if ok[i] && !reqs[i].self {
				s.unsynced.Add(1)
			}
		}
		return out
	}
	radius = max(radius, minRadius)
	d := s.online.Load()
	groups := map[uint32][]int{}
	for i := range in {
		if !ok[i] {
			continue
		}
		p := reqs[i].profile
		if p.batchable() && len(reqs[i].packet) >= requestSize {
			groups[p.version] = append(groups[p.version], i)
			continue
		}
		groups[^uint32(i)] = []int{i}
	}
	for _, idx := range groups {
		p := reqs[idx[0]].profile
		leaves := make([][]byte, len(idx))
		for j, i := range idx {
			leaves[j] = p.leaf(reqs[i].nonce, reqs[i].packet)
		}
		t := newTree(p, leaves)
		srep, sig := s.signed(p, d, now, radius, t.root(), reqs[idx[0]].nonce)
		for j, i := range idx {
			out[i], _ = s.finish(reqs[i], s.assemble(reqs[i], d, srep, sig, j, t.path(j)))
		}
	}
	return out
}

func (s *Server) answer(in []byte, now time.Time) ([]byte, bool) {
	out := s.answerBatch([][]byte{in}, now)[0]
	return out, out != nil
}

type datagram struct {
	data []byte
	src  netip.AddrPort
	self bool
}

func (s *Server) Serve(ctx context.Context, conn *net.UDPConn) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadBuffer(readBuffer)
	queue := make(chan datagram, queueDepth)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.work(conn, queue)
	}()
	defer func() {
		close(queue)
		<-done
	}()
	in := make([]byte, 1500)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(in)
		now := s.now()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		self := s.local[src.Addr().Unmap()]
		if !self {
			s.requests.Add(1)
			if src.Port() == 0 {
				s.invalid.Add(1)
				continue
			}
			if !s.limiter.allow(src.Addr(), now) {
				s.limited.Add(1)
				continue
			}
		}
		select {
		case queue <- datagram{data: bytes.Clone(in[:n]), src: src, self: self}:
		default:
			s.dropped.Add(1)
		}
	}
}

func (s *Server) work(conn *net.UDPConn, queue <-chan datagram) {
	batch := make([]datagram, 0, maxBatch)
	packets := make([][]byte, 0, maxBatch)
	for first := range queue {
		batch = append(batch[:0], first)
	drain:
		for len(batch) < maxBatch {
			select {
			case d, ok := <-queue:
				if !ok {
					break drain
				}
				batch = append(batch, d)
			default:
				break drain
			}
		}
		packets = packets[:0]
		self := make([]bool, 0, len(batch))
		for _, d := range batch {
			packets = append(packets, d.data)
			self = append(self, d.self)
		}
		for i, out := range s.answerFrom(packets, self, s.now()) {
			if out == nil {
				continue
			}
			if _, err := conn.WriteToUDPAddrPort(out, batch[i].src); err == nil {
				if batch[i].self {
					s.self.Add(1)
				} else {
					s.replies.Add(1)
				}
			}
		}
	}
}

func (s *Server) listen(ctx context.Context, addr netip.AddrPort) {
	waiting := false
	for ctx.Err() == nil {
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
		if err == nil {
			waiting = false
			s.logger.Info("roughtime listening", "addr", addr, "transport", "udp")
			err = s.Serve(ctx, conn)
			conn.Close()
			if err != nil {
				s.logger.Warn("roughtime listener failed, rebinding", "addr", addr, "error", err)
			}
		} else if !waiting {
			waiting = true
			s.logger.Warn("roughtime cannot bind yet, retrying", "addr", addr, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(bindRetry):
		}
	}
}

func (s *Server) ServeTCP(ctx context.Context, ln *net.TCPListener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case tcpSlots <- struct{}{}:
		default:
			conn.Close()
			s.dropped.Add(1)
			continue
		}
		go func() {
			defer func() { <-tcpSlots }()
			s.tcpConns.Add(1)
			defer s.tcpConns.Add(-1)
			s.serveConn(ctx, conn)
		}()
	}
}

func (s *Server) serveConn(ctx context.Context, conn *net.TCPConn) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	src, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	header := make([]byte, packetHeader)
	for {
		conn.SetDeadline(time.Now().Add(tcpIdle))
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		if string(header[:8]) != packetMagic {
			s.invalid.Add(1)
			return
		}
		n := binary.LittleEndian.Uint32(header[8:])
		if n > tcpMaxPacket {
			s.invalid.Add(1)
			return
		}
		packet := make([]byte, packetHeader+int(n))
		copy(packet, header)
		if _, err := io.ReadFull(conn, packet[packetHeader:]); err != nil {
			return
		}
		now := s.now()
		s.requests.Add(1)
		if !s.limiter.allow(src.Addr().Unmap(), now) {
			s.limited.Add(1)
			continue
		}
		out, ok := s.answer(packet, now)
		if !ok {
			continue
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
		s.replies.Add(1)
	}
}

func (s *Server) listenTCP(ctx context.Context, addr netip.AddrPort) {
	waiting := false
	for ctx.Err() == nil {
		ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
		if err == nil {
			waiting = false
			s.logger.Info("roughtime listening", "addr", addr, "transport", "tcp")
			err = s.ServeTCP(ctx, ln)
			ln.Close()
			if err != nil {
				s.logger.Warn("roughtime tcp listener failed, rebinding", "addr", addr, "error", err)
			}
		} else if !waiting {
			waiting = true
			s.logger.Warn("roughtime cannot bind tcp yet, retrying", "addr", addr, "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(bindRetry):
		}
	}
}
