package roughtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/ratelimit"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestServer(t *testing.T, synced *atomic.Bool) (*Server, ed25519.PrivateKey) {
	t.Helper()
	secret, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if PublicKey(key) != public {
		t.Fatal("public key does not match the secret")
	}
	srv, err := NewServer(quiet(), key, func(time.Time) (bool, time.Duration) { return synced.Load(), 3 * time.Millisecond })
	if err != nil {
		t.Fatal(err)
	}
	srv.limiter = ratelimit.New(time.Nanosecond, 1<<20)
	srv.greaseOne = 0
	return srv, key
}

func start(t *testing.T, synced *atomic.Bool) (*Server, ed25519.PrivateKey, string) {
	t.Helper()
	srv, key := newTestServer(t, synced)
	return srv, key, serveOn(t, srv)
}

func serveOn(t *testing.T, srv *Server) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, conn) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return conn.LocalAddr().String()
}

func allProfiles() []profile {
	out := []profile{google}
	for _, v := range supported {
		p, _ := profileFor(v)
		out = append(out, p)
	}
	return out
}

func TestEveryVersion(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	pub := key.Public().(ed25519.PublicKey)
	now := time.Now()
	for _, p := range allProfiles() {
		for _, typed := range []bool{false, true} {
			if typed && p.typ == typeNone {
				continue
			}
			if !typed && p.typ == typeRequired {
				continue
			}
			req, nonce, err := newRequest(p, typed, srvValue(pub))
			if err != nil {
				t.Fatal(err)
			}
			if len(req) != requestSize {
				t.Errorf("%s: request is %d bytes", p.name, len(req))
			}
			out, ok := srv.answer(req, now)
			if !ok {
				t.Errorf("%s typed=%v: no reply", p.name, typed)
				continue
			}
			res, err := verify(p, pub, req, nonce, typed, out)
			if err != nil {
				t.Errorf("%s typed=%v: %v", p.name, typed, err)
				continue
			}
			if d := res.Midpoint.Sub(now).Abs(); d > time.Second {
				t.Errorf("%s: midpoint %v off by %v", p.name, res.Midpoint, d)
			}
			low, high := time.Second, 2*time.Second
			if p.time == timeSeconds {
				low, high = 3*time.Second, 3*time.Second
			}
			if res.Radius < low || res.Radius > high {
				t.Errorf("%s: radius %v", p.name, res.Radius)
			}
			if p.framed != bytes.HasPrefix(out, []byte(packetMagic)) {
				t.Errorf("%s: framing mismatch", p.name)
			}
			if len(out) > len(req) {
				t.Errorf("%s: %d byte reply to a %d byte request", p.name, len(out), len(req))
			}
			if p.version == versionDraft+7 {
				d8, _ := profileFor(versionDraft + 8)
				d8.time = timeMJD
				if _, err := verify(d8, pub, req, nonce, typed, out); err == nil {
					t.Error("a draft-07 reply verified with the draft-08 delegation context")
				}
			}
		}
	}
	if srv.versions.counts["rfc10049"].Load() == 0 || srv.versions.counts["google"].Load() == 0 || srv.versions.counts["draft-01"].Load() == 0 {
		t.Error("per-version counters not updated")
	}
}

func TestOverUDP(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key, addr := start(t, &synced)
	pub := key.Public().(ed25519.PublicKey)
	for _, v := range append([]uint32{versionGoogle}, supported...) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		res, err := Query(ctx, addr, pub, v)
		cancel()
		if err != nil {
			t.Fatalf("version %#x: %v", v, err)
		}
		if d := time.Since(res.Midpoint).Abs(); d > 2*time.Second {
			t.Errorf("version %#x: midpoint off by %v", v, d)
		}
	}

	_, other, _ := ed25519.GenerateKey(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if _, err := Query(ctx, addr, other.Public().(ed25519.PublicKey), VersionRFC); err == nil {
		t.Error("a client pinned to another key got an answer")
	}
	cancel()

	synced.Store(false)
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	if _, err := Query(ctx, addr, pub, VersionRFC); err == nil {
		t.Error("an unsynchronised server answered")
	}
	cancel()
	if srv.unsynced.Load() == 0 {
		t.Error("unsynchronised requests not counted")
	}
}

func TestBatchSigning(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	pub := key.Public().(ed25519.PublicKey)
	type sent struct {
		p     profile
		req   []byte
		nonce []byte
	}
	var all []sent
	rfc, _ := profileFor(VersionRFC)
	d11, _ := profileFor(versionDraft + 11)
	for i := 0; i < 37; i++ {
		for _, p := range []profile{rfc, google} {
			req, nonce, _ := newRequest(p, true, srvValue(pub))
			all = append(all, sent{p, req, nonce})
		}
	}
	for i := 0; i < 3; i++ {
		req, nonce, _ := newRequest(d11, false, srvValue(pub))
		all = append(all, sent{d11, req, nonce})
	}
	packets := make([][]byte, len(all))
	for i, a := range all {
		packets[i] = a.req
	}
	before := srv.batches.Load()
	outs := srv.answerBatch(packets, time.Now())
	if got := srv.batches.Load() - before; got != 5 {
		t.Errorf("%d signatures for 2 batched groups and 3 draft requests", got)
	}
	for i, a := range all {
		if outs[i] == nil {
			t.Fatalf("request %d (%s) unanswered", i, a.p.name)
		}
		if _, err := verify(a.p, pub, a.req, a.nonce, true, outs[i]); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if len(outs[i]) > len(a.req) {
			t.Errorf("request %d: %d byte reply to %d bytes", i, len(outs[i]), len(a.req))
		}
	}
	body, _ := unframe(outs[0])
	m, _ := parseMessage(body)
	if len(m[tagPATH]) != 6*32 {
		t.Errorf("PATH for a 37-leaf tree is %d bytes", len(m[tagPATH]))
	}
}

func TestGrease(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	srv.greaseOne = 1
	pub := key.Public().(ed25519.PublicKey)
	rfc, _ := profileFor(VersionRFC)
	tags, bad := 0, 0
	now := time.Now()
	for i := 0; i < 200; i++ {
		req, nonce, _ := newRequest(rfc, true, srvValue(pub))
		out, ok := srv.answer(req, now)
		if !ok {
			t.Fatal("greased request unanswered")
		}
		res, err := verify(rfc, pub, req, nonce, true, out)
		if err != nil {
			bad++
			body, _ := unframe(out)
			m, _ := parseMessage(body)
			srep, _ := parseMessage(m[tagSREP])
			if d := rfc.fromStamp(binary.LittleEndian.Uint64(srep[tagMIDP])).Sub(now).Abs(); d < time.Hour {
				t.Errorf("an invalid reply kept the right time (%v off)", d)
			}
			continue
		}
		tags++
		if d := res.Midpoint.Sub(now).Abs(); d > time.Second {
			t.Errorf("a validly signed greased reply is %v off", d)
		}
	}
	if tags == 0 || bad == 0 || srv.greased.Load() != 200 {
		t.Errorf("grease mix: %d extra-tag, %d bad-signature, %d counted", tags, bad, srv.greased.Load())
	}
	d11, _ := profileFor(versionDraft + 11)
	req, nonce, _ := newRequest(d11, false, nil)
	out, _ := srv.answer(req, now)
	if _, err := verify(d11, pub, req, nonce, false, out); err != nil {
		t.Errorf("draft replies must not be greased: %v", err)
	}
}

func TestTCP(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	pub := key.Public().(ed25519.PublicKey)
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeTCP(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	rfc, _ := profileFor(VersionRFC)
	d12, _ := profileFor(versionDraft12)
	for _, p := range []profile{rfc, d12, rfc} {
		req, nonce, _ := newRequest(p, true, srvValue(pub))
		if _, err := conn.Write(req); err != nil {
			t.Fatal(err)
		}
		header := make([]byte, packetHeader)
		if _, err := io.ReadFull(conn, header); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, packetHeader+int(binary.LittleEndian.Uint32(header[8:])))
		copy(reply, header)
		if _, err := io.ReadFull(conn, reply[packetHeader:]); err != nil {
			t.Fatal(err)
		}
		if _, err := verify(p, pub, req, nonce, true, reply); err != nil {
			t.Fatalf("%s over TCP: %v", p.name, err)
		}
	}
}

func TestSelfChecksNotCounted(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	srv.local = map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true}
	addr := serveOn(t, srv)
	pub := key.Public().(ed25519.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Query(ctx, addr, pub, VersionRFC); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for srv.self.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if srv.self.Load() != 1 || srv.requests.Load() != 0 || srv.replies.Load() != 0 || srv.versions.counts["rfc10049"].Load() != 0 {
		t.Errorf("self %d requests %d replies %d", srv.self.Load(), srv.requests.Load(), srv.replies.Load())
	}
}

func TestChoosesNewest(t *testing.T) {
	cases := []struct {
		offered []uint32
		want    uint32
		ok      bool
	}{
		{[]uint32{versionDraft + 8, versionDraft + 11}, versionDraft + 11, true},
		{[]uint32{VersionRFC, versionDraft12}, VersionRFC, true},
		{[]uint32{versionDraft12, VersionRFC}, VersionRFC, true},
		{[]uint32{versionDraft + 13}, 0, false},
		{[]uint32{7, versionDraft + 3}, versionDraft + 3, true},
		{[]uint32{0}, 0, false},
	}
	for _, c := range cases {
		p, ok := choose(c.offered)
		if ok != c.ok || (ok && p.version != c.want) {
			t.Errorf("%x: got %x %v", c.offered, p.version, ok)
		}
	}
}

func TestRejects(t *testing.T) {
	var synced atomic.Bool
	synced.Store(true)
	srv, key := newTestServer(t, &synced)
	pub := key.Public().(ed25519.PublicKey)
	d12, _ := profileFor(versionDraft12)
	d5, _ := profileFor(versionDraft + 5)

	build := func(m message, framed bool) []byte {
		size := len(m.encode())
		if framed {
			size += packetHeader
		}
		m[tagZZZZ] = make([]byte, requestSize-size-8)
		out := m.encode()
		if framed {
			out = frame(out)
		}
		return out
	}
	nonce := make([]byte, 32)
	cases := map[string][]byte{
		"rfc without TYPE":     build(message{tagVER: u32(1), tagNONC: nonce}, true),
		"rfc TYPE 1":           build(message{tagVER: u32(1), tagNONC: nonce, tagTYPE: u32(1)}, true),
		"rfc wrong SRV":        build(message{tagVER: u32(1), tagNONC: nonce, tagTYPE: u32(0), tagSRV: make([]byte, 32)}, true),
		"short nonce":          build(message{tagVER: u32(1), tagNONC: nonce[:16], tagTYPE: u32(0)}, true),
		"draft-04 short nonce": build(message{tagVER: u32(versionDraft + 4), tagNONC: nonce}, true),
		"unknown version":      build(message{tagVER: u32(versionDraft + 20), tagNONC: nonce}, true),
		"framed without VER":   build(message{tagNONC: make([]byte, 64)}, true),
		"unframed with VER":    build(message{tagVER: u32(1), tagNONC: nonce, tagTYPE: u32(0)}, false),
		"draft-12 TYPE 1":      build(message{tagVER: u32(versionDraft12), tagNONC: nonce, tagTYPE: u32(1)}, true),
		"tiny":                 make([]byte, 100),
	}
	bad := build(message{tagVER: u32(1), tagNONC: nonce, tagTYPE: u32(0)}, true)
	bad[8]++
	cases["bad length"] = bad
	for name, req := range cases {
		if out, ok := srv.answer(req, time.Now()); ok {
			t.Errorf("%s: answered with %d bytes", name, len(out))
		}
	}

	small, _, _ := newRequest(d5, false, nil)
	body, _ := unframe(small)
	m, _ := parseMessage(body)
	delete(m, 0x00444150)
	tiny := frame(m.encode())
	if out, ok := srv.answer(tiny, time.Now()); ok {
		t.Errorf("answered a %d byte request with %d bytes", len(tiny), len(out))
	}

	ok := build(message{tagVER: u32s([]uint32{versionDraft12, 0x12345678}), tagNONC: nonce, tagSRV: srvValue(pub)}, true)
	out, answered := srv.answer(ok, time.Now())
	if !answered {
		t.Fatal("draft-12 request without TYPE was dropped")
	}
	if _, err := verify(d12, pub, ok, nonce, false, out); err != nil {
		t.Error(err)
	}
	body, _ = unframe(out)
	rm, _ := parseMessage(body)
	if _, has := rm[tagTYPE]; has {
		t.Error("untyped draft-12 request got a TYPE")
	}
}

func TestRFCAppendixB(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc10049-appendix-b.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Responses []struct {
			Rand, PublicKey, Request, Response string
		}
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	rfc, _ := profileFor(VersionRFC)
	var srv Server
	var prev []byte
	var mids []time.Time
	var radii []time.Duration
	for i, r := range report.Responses {
		dec := func(s string) []byte {
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		pub, req, resp := dec(r.PublicKey), dec(r.Request), dec(r.Response)
		srv.srv = srvValue(pub)
		parsed, ok := srv.parse(req)
		if !ok || parsed.profile.version != VersionRFC || !parsed.typed {
			t.Fatalf("response %d: request not parsed as RFC 10049", i)
		}
		if prev != nil {
			want := sha512.Sum512(append(append([]byte{}, prev...), dec(r.Rand)...))
			if !bytes.Equal(parsed.nonce, want[:32]) {
				t.Errorf("response %d: nonce is not H(previous response || rand)", i)
			}
		}
		res, err := verify(rfc, pub, req, parsed.nonce, true, resp)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		mids = append(mids, res.Midpoint)
		radii = append(radii, res.Radius)
		prev = resp
	}
	if len(mids) != 3 {
		t.Fatalf("%d responses", len(mids))
	}
	consistent := func(i, j int) bool {
		return !mids[i].Add(-radii[i]).After(mids[j].Add(radii[j]))
	}
	if consistent(0, 1) && consistent(0, 2) && consistent(1, 2) {
		t.Errorf("appendix B should contain an inconsistent pair: %v %v", mids, radii)
	}
}

func TestMJD(t *testing.T) {
	p, _ := profileFor(versionDraft + 5)
	leap := time.Date(2017, 1, 1, 0, 0, 0, 0, time.UTC)
	v := p.stamp(leap)
	if v>>40 != 57754 || v&(1<<40-1) != 0 {
		t.Errorf("2017-01-01 is MJD %d +%d", v>>40, v&(1<<40-1))
	}
	at := time.Date(2026, 12, 1, 20, 11, 7, 123456000, time.UTC)
	if got := p.fromStamp(p.stamp(at)); !got.Equal(at) {
		t.Errorf("round trip %v", got)
	}
}

func TestMessageEncoding(t *testing.T) {
	m := message{0x01020304: {0x80, 0x80, 0x80, 0x80}, 0x020305: {0, 0, 0, 0}}
	want := []byte{2, 0, 0, 0, 4, 0, 0, 0, 5, 3, 2, 0, 4, 3, 2, 1, 0, 0, 0, 0, 0x80, 0x80, 0x80, 0x80}
	if got := m.encode(); !bytes.Equal(got, want) {
		t.Errorf("encode %x", got)
	}
	back, err := parseMessage(want)
	if err != nil || len(back) != 2 || !bytes.Equal(back[0x01020304], m[0x01020304]) {
		t.Errorf("parse %v %v", back, err)
	}
	if got := (message{}).encode(); !bytes.Equal(got, []byte{0, 0, 0, 0}) {
		t.Errorf("empty %x", got)
	}
	swapped := append([]byte{}, want...)
	copy(swapped[8:16], []byte{4, 3, 2, 1, 5, 3, 2, 0})
	if _, err := parseMessage(swapped); err == nil {
		t.Error("unsorted tags accepted")
	}
	if binary.LittleEndian.Uint32([]byte("NONC")) != tagNONC || binary.LittleEndian.Uint32([]byte("VER\x00")) != tagVER || binary.LittleEndian.Uint32([]byte("ZZZZ")) != tagZZZZ {
		t.Error("tag constants")
	}
}

func TestDelegationRenewal(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	srv, err := NewServer(quiet(), key, func(time.Time) (bool, time.Duration) { return true, 0 })
	if err != nil {
		t.Fatal(err)
	}
	first := srv.expires.Load()
	if want := time.Now().Add(certLifetime).Unix(); first < want-5 || first > want+5 {
		t.Errorf("delegation expires at %d, want about %d", first, want)
	}
	if n := len(srv.online.Load().certs); n != 5 {
		t.Errorf("%d certificate variants, want 5", n)
	}
	srv.now = func() time.Time { return time.Now().Add(time.Hour) }
	if err := srv.renew(); err != nil {
		t.Fatal(err)
	}
	if srv.expires.Load() <= first {
		t.Error("renewal did not extend the delegation")
	}
}

func TestParseKey(t *testing.T) {
	for _, bad := range []string{"", "not base64!", "AAAA"} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
