package nts

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SIV  []struct{ Key, Pt, Ad, Nonce, Ct string }
		CMAC []struct{ Key, Msg, Tag string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for i, c := range v.CMAC {
		s, err := newSIV(append(unhex(t, c.Key), make([]byte, 16)...))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.cmac(unhex(t, c.Msg)); !bytes.Equal(got[:], unhex(t, c.Tag)) {
			t.Errorf("cmac %d: %x", i, got)
		}
	}
	for i, c := range v.SIV {
		s, err := newSIV(unhex(t, c.Key))
		if err != nil {
			t.Fatal(err)
		}
		ct := s.seal(unhex(t, c.Nonce), unhex(t, c.Pt), unhex(t, c.Ad))
		if !bytes.Equal(ct, unhex(t, c.Ct)) {
			t.Errorf("siv %d: %x", i, ct)
		}
		pt, err := s.open(unhex(t, c.Nonce), ct, unhex(t, c.Ad))
		if err != nil || !bytes.Equal(pt, unhex(t, c.Pt)) {
			t.Errorf("siv %d open: %v", i, err)
		}
		ct[len(ct)-1] ^= 1
		if _, err := s.open(unhex(t, c.Nonce), ct, unhex(t, c.Ad)); err == nil {
			t.Errorf("siv %d: tampered ciphertext opened", i)
		}
	}
}

func TestCookies(t *testing.T) {
	j := newCookieJar([]byte("secret"))
	keys := sessionKeys{aead: AEADAESSIVCMAC256, c2s: bytes.Repeat([]byte{1}, 32), s2c: bytes.Repeat([]byte{2}, 32)}
	now := time.Now()
	c, err := j.seal(keys, now)
	if err != nil || len(c) != cookieSize {
		t.Fatalf("seal %d %v", len(c), err)
	}
	got, err := j.open(c, now.Add(20*time.Hour))
	if err != nil || !bytes.Equal(got.c2s, keys.c2s) || !bytes.Equal(got.s2c, keys.s2c) {
		t.Fatalf("open: %v", err)
	}
	if _, err := j.open(c, now.Add(72*time.Hour)); err == nil {
		t.Error("a three day old cookie opened")
	}
	if _, err := newCookieJar([]byte("other")).open(c, now); err == nil {
		t.Error("another node secret opened the cookie")
	}
	other := newCookieJar([]byte("secret"))
	if _, err := other.open(c, now); err != nil {
		t.Errorf("a node with the same secret could not open the cookie: %v", err)
	}
}

func selfSigned(t *testing.T, host string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type fixture struct {
	srv    *Server
	keAddr string
	ntp    string
	client *tls.Config
}

func startServer(t *testing.T, local []netip.Addr) fixture {
	t.Helper()
	const host = "time.example.org"
	cert := selfSigned(t, host)
	srv := NewServer(quiet(), []byte("node secret"), local)
	srv.SetCertificates([]*tls.Certificate{cert})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.acceptKE(ctx, ln) }()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		in := make([]byte, 2048)
		for {
			n, src, err := udp.ReadFromUDPAddrPort(in)
			if err != nil {
				return
			}
			out := make([]byte, 2048)
			out[0] = 4<<3 | 4
			copy(out[24:32], in[40:48])
			size, handled := srv.HandleNTPFrom(in[:n], out, src)
			if !handled {
				size = 48
			}
			if size > 0 {
				udp.WriteToUDPAddrPort(out[:size], src)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		udp.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	return fixture{srv: srv, keAddr: ln.Addr().String(), ntp: udp.LocalAddr().String(), client: &tls.Config{ServerName: host, RootCAs: pool}}
}

func TestExchangeAndQuery(t *testing.T) {
	f := startServer(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ke, err := Exchange(ctx, f.keAddr, f.client)
	if err != nil {
		t.Fatal(err)
	}
	if len(ke.Cookies) != cookiesPerKE {
		t.Errorf("%d cookies", len(ke.Cookies))
	}
	res, err := Query(ctx, f.ntp, ke)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Cookies) != 1 {
		t.Errorf("%d fresh cookies", len(res.Cookies))
	}
	req, uid, _ := buildQuery(ke, 3)
	conn, _ := net.Dial("udp", f.ntp)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Write(req)
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n > len(req) {
		t.Errorf("%d byte reply to a %d byte request", n, len(req))
	}
	got, err := checkReply(ke, req, uid, buf[:n])
	if err != nil || len(got.Cookies) != 4 {
		t.Errorf("placeholders: %d cookies, %v", len(got.Cookies), err)
	}
	if f.srv.keDone.Load() != 1 || f.srv.replies.Load() != 2 {
		t.Errorf("ke %d replies %d", f.srv.keDone.Load(), f.srv.replies.Load())
	}

	bad := ke
	bad.Cookies = [][]byte{bytes.Repeat([]byte{9}, cookieSize)}
	if _, err := Query(ctx, f.ntp, bad); err != ErrNAK {
		t.Errorf("forged cookie: %v, want NTSN", err)
	}
	wrong := ke
	wrong.keys.c2s = bytes.Repeat([]byte{7}, 32)
	if _, err := Query(ctx, f.ntp, wrong); err != ErrNAK {
		t.Errorf("wrong key: %v, want NTSN", err)
	}
	if f.srv.naks.Load() != 2 {
		t.Errorf("%d naks", f.srv.naks.Load())
	}

	plain := make([]byte, 48)
	plain[0] = 4<<3 | 3
	if _, handled := f.srv.HandleNTP(plain, make([]byte, 512)); handled {
		t.Error("a plain NTP request was treated as NTS")
	}
	mac := append(append([]byte{}, plain...), make([]byte, 20)...)
	if _, handled := f.srv.HandleNTP(mac, make([]byte, 512)); handled {
		t.Error("a legacy MAC request was treated as NTS")
	}
}

func TestKERejects(t *testing.T) {
	f := startServer(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw := func(req []byte, alpn string) []record {
		cfg := f.client.Clone()
		cfg.NextProtos = []string{alpn}
		conn, err := tls.Dial("tcp", f.keAddr, cfg)
		if err != nil {
			return nil
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		conn.Write(req)
		recs, _ := readRecords(conn, 1<<16)
		return recs
	}
	end := appendRecord(nil, true, recEnd, nil)
	unknown := append(appendRecord(appendRecord(nil, true, recNextProto, []byte{0, 0}), true, 0x4000, nil), end...)
	if recs := raw(unknown, ALPN); len(recs) == 0 || recs[0].typ != recError || binary.BigEndian.Uint16(recs[0].body) != errUnknownCrit {
		t.Errorf("unknown critical record: %+v", recs)
	}
	noAEAD := append(appendRecord(appendRecord(nil, true, recNextProto, []byte{0, 0}), false, recAEAD, []byte{0, 16}), end...)
	if recs := raw(noAEAD, ALPN); len(recs) == 0 || recs[0].typ != recError {
		t.Errorf("unsupported aead: %+v", recs)
	}
	if recs := raw(end, "h2"); len(recs) != 0 {
		t.Errorf("wrong ALPN answered: %+v", recs)
	}
	if _, err := Exchange(ctx, f.keAddr, &tls.Config{ServerName: "time.example.org"}); err == nil {
		t.Error("an untrusted certificate was accepted")
	}
}

func TestSelfNotCounted(t *testing.T) {
	f := startServer(t, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ke, err := Exchange(ctx, f.keAddr, f.client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Query(ctx, f.ntp, ke); err != nil {
		t.Fatal(err)
	}
	if f.srv.keDone.Load() != 0 || f.srv.replies.Load() != 0 || f.srv.self.Load() != 2 {
		t.Errorf("ke %d replies %d self %d", f.srv.keDone.Load(), f.srv.replies.Load(), f.srv.self.Load())
	}
}
