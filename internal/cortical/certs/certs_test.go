package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/release"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test root"},
		NotBefore:             time.Now().Add(-365 * 24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &authority{cert: cert, key: key, pool: pool}
}

func (a *authority) sign(public crypto.PublicKey, host string, notBefore, notAfter time.Time) []byte {
	return a.signNames(public, []string{host}, notBefore, notAfter)
}

func (a *authority) issueWildcard(t *testing.T, host string, notBefore, notAfter time.Time) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return a.signNames(&k.PublicKey, []string{host, "*." + host}, notBefore, notAfter), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func (a *authority) signNames(public crypto.PublicKey, names []string, notBefore, notAfter time.Time) []byte {
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, public, a.key)
	if err != nil {
		panic(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})...)
}

func (a *authority) issue(t *testing.T, host string, notBefore, notAfter time.Time) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return a.sign(&k.PublicKey, host, notBefore, notAfter), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func TestVerify(t *testing.T) {
	ca, other := newAuthority(t), newAuthority(t)
	now := time.Now()
	chain, key := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	c, err := Verify("example.org", chain, key, ca.pool, now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if c.Host != "example.org" || c.Sum == "" || c.NotAfter.Sub(c.NotBefore) < 89*24*time.Hour {
		t.Errorf("cert = %+v", c)
	}
	_, strangerKey := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(time.Hour))
	expired, expiredKey := ca.issue(t, "example.org", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	bad := []struct {
		name       string
		host       string
		chain, key []byte
		roots      *x509.CertPool
	}{
		{"wrong host", "evil.example", chain, key, ca.pool},
		{"untrusted issuer", "example.org", chain, key, other.pool},
		{"key of another certificate", "example.org", chain, strangerKey, ca.pool},
		{"expired", "example.org", expired, expiredKey, ca.pool},
		{"garbage", "example.org", []byte("x"), []byte("y"), ca.pool},
		{"oversized", "example.org", append(chain, make([]byte, MaxPEM)...), key, ca.pool},
	}
	for _, tt := range bad {
		if _, err := Verify(tt.host, tt.chain, tt.key, tt.roots, now); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
}

func TestOfferInstallsOnlyNewerCertificates(t *testing.T) {
	ca := newAuthority(t)
	now := time.Now()
	dir := filepath.Join(t.TempDir(), "tls")
	first, firstKey := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	if installed, err := Offer(dir, "example.org", first, firstKey, ca.pool, now, false); err != nil || !installed {
		t.Fatalf("first offer: %v, %v", installed, err)
	}
	for _, name := range []string{ChainFile, KeyFile} {
		info, err := os.Stat(filepath.Join(dir, "example.org", name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, mode %v", name, err, info.Mode().Perm())
		}
	}
	current, err := Load(dir, "example.org")
	if err != nil || current == nil {
		t.Fatalf("Load: %v, %v", current, err)
	}
	older, olderKey := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(10*24*time.Hour))
	if installed, err := Offer(dir, "example.org", older, olderKey, ca.pool, now, false); err != nil || installed {
		t.Errorf("an older certificate replaced a newer one: %v, %v", installed, err)
	}
	if installed, err := Offer(dir, "example.org", first, firstKey, ca.pool, now, false); err != nil || installed {
		t.Errorf("the same certificate was installed twice: %v, %v", installed, err)
	}
	newer, newerKey := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if installed, err := Offer(dir, "example.org", newer, newerKey, ca.pool, now, false); err != nil || !installed {
		t.Errorf("a newer certificate was refused: %v, %v", installed, err)
	}
	if got, _ := Load(dir, "example.org"); got == nil || !got.NotAfter.After(current.NotAfter) {
		t.Errorf("stored certificate = %+v", got)
	}
	untrusted := newAuthority(t)
	forged, forgedKey := untrusted.issue(t, "example.org", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	if installed, err := Offer(dir, "example.org", forged, forgedKey, ca.pool, now, false); err == nil || installed {
		t.Error("a certificate from an untrusted issuer was installed")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("leftovers in the TLS directory: %v", entries)
	}
	if missing, err := Load(dir, "absent.example"); err != nil || missing != nil {
		t.Errorf("missing host: %v, %v", missing, err)
	}
}

func TestRankAndRenewAt(t *testing.T) {
	if got := Rank("fra", []string{"syd", "bom", "ewr"}); got != 2 {
		t.Errorf("Rank = %d, want 2", got)
	}
	if got := Rank("bom", []string{"syd", "ewr"}); got != 0 {
		t.Errorf("Rank = %d, want 0", got)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := &Cert{NotBefore: start, NotAfter: start.Add(90 * 24 * time.Hour)}
	if got := RenewAt(c, time.Time{}, 0); got != start.Add(60*24*time.Hour) {
		t.Errorf("rank 0 renews at %v", got)
	}
	if got := RenewAt(c, time.Time{}, 3); got != start.Add(60*24*time.Hour+12*time.Hour) {
		t.Errorf("rank 3 renews at %v", got)
	}
	short := &Cert{NotBefore: start, NotAfter: start.Add(45 * 24 * time.Hour)}
	if got := RenewAt(short, time.Time{}, 0); got != start.Add(30*24*time.Hour) {
		t.Errorf("45-day certificate renews at %v", got)
	}
	if got := RenewAt(nil, start, 2); got != start.Add(2*time.Hour) {
		t.Errorf("missing certificate at rank 2 is ordered at %v", got)
	}
}

func TestHostsAndPrune(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"www/example.org", "www/redirect.example", "www/.hidden", "tls/example.org", "tls/gone.example"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "www", "stray.txt"), nil, 0o644)
	hosts, err := Hosts(filepath.Join(dir, "www"))
	if err != nil || strings.Join(hosts, " ") != "example.org redirect.example" {
		t.Fatalf("Hosts = %v, %v", hosts, err)
	}
	if err := Prune(filepath.Join(dir, "tls"), hosts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "gone.example")); err == nil {
		t.Error("certificate of a removed site was kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "example.org")); err != nil {
		t.Error("certificate of a live site was removed")
	}
	if err := Prune(filepath.Join(dir, "missing"), hosts); err != nil {
		t.Errorf("Prune of a missing directory: %v", err)
	}
}

func TestParseAccountKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	forms := map[string][]byte{
		"rsa pkcs1": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
		"ec sec1":   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}),
		"pkcs8":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
	for name, data := range forms {
		direct, err := ParseAccountKey(string(data))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		wrapped, err := ParseAccountKey(base64.StdEncoding.EncodeToString(data) + "\n")
		if err != nil {
			t.Errorf("%s as base64: %v", name, err)
			continue
		}
		a, _ := Thumbprint(direct)
		b, _ := Thumbprint(wrapped)
		if a == "" || a != b {
			t.Errorf("%s: thumbprints %q and %q", name, a, b)
		}
	}
	for _, bad := range []string{"", "not a key", base64.StdEncoding.EncodeToString([]byte("still not a key")), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}))} {
		if _, err := ParseAccountKey(bad); err == nil {
			t.Errorf("ParseAccountKey(%q) succeeded", bad)
		}
	}
}

type fakeACME struct {
	t          *testing.T
	ca         *authority
	server     *httptest.Server
	mu         sync.Mutex
	registered bool
	accepted   bool
	orders     int
	issued     []byte
	lifetime   time.Duration
	refuse     bool

	wildcard  bool
	expected  map[string]string
	published func() []string
	validated map[string]bool
}

func newFakeACME(t *testing.T, ca *authority) *fakeACME {
	f := &fakeACME{t: t, ca: ca, lifetime: 90 * 24 * time.Hour}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeACME) payload(r *http.Request) []byte {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		return nil
	}
	data, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	return data
}

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.server.URL
	w.Header().Set("Replay-Nonce", "nonce")
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	order := func(status string) map[string]any {
		o := map[string]any{
			"status":         status,
			"identifiers":    []map[string]string{{"type": "dns", "value": "example.org"}},
			"authorizations": []string{u + "/authz/1"},
			"finalize":       u + "/finalize/1",
		}
		if status == "valid" {
			o["certificate"] = u + "/cert/1"
		}
		return o
	}
	if f.wildcard && f.handleWildcard(w, r, reply) {
		return
	}
	switch r.URL.Path {
	case "/directory":
		reply(200, map[string]string{"newNonce": u + "/nonce", "newAccount": u + "/acct", "newOrder": u + "/order"})
	case "/nonce":
		w.WriteHeader(200)
	case "/acct":
		w.Header().Set("Location", u+"/acct/1")
		status := 201
		if f.registered {
			status = 200
		}
		f.registered = true
		reply(status, map[string]string{"status": "valid"})
	case "/order":
		if f.refuse {
			reply(403, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "account is not allowed to order"})
			return
		}
		f.orders++
		w.Header().Set("Location", u+"/order/1")
		reply(201, order("pending"))
	case "/authz/1":
		status := "pending"
		if f.accepted {
			status = "valid"
		}
		reply(200, map[string]any{
			"status":     status,
			"identifier": map[string]string{"type": "dns", "value": "example.org"},
			"challenges": []map[string]string{
				{"type": "dns-01", "url": u + "/chal/dns", "token": "tok", "status": "pending"},
				{"type": "http-01", "url": u + "/chal/1", "token": "tok", "status": status},
			},
		})
	case "/chal/1":
		f.accepted = true
		reply(200, map[string]string{"type": "http-01", "url": u + "/chal/1", "token": "tok", "status": "valid"})
	case "/chal/dns":
		f.t.Error("the dns-01 challenge was used")
		reply(400, nil)
	case "/finalize/1":
		var body struct {
			CSR string `json:"csr"`
		}
		json.Unmarshal(f.payload(r), &body)
		der, _ := base64.RawURLEncoding.DecodeString(body.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 {
			f.t.Errorf("bad CSR: %v", err)
			reply(400, nil)
			return
		}
		now := time.Now()
		f.issued = f.ca.sign(csr.PublicKey, csr.DNSNames[0], now.Add(-time.Minute), now.Add(f.lifetime))
		w.Header().Set("Location", u+"/order/1")
		reply(200, order("valid"))
	case "/order/1":
		reply(200, order("valid"))
	case "/cert/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.issued)
	default:
		http.NotFound(w, r)
	}
}

func accountKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestIssue(t *testing.T) {
	ca := newAuthority(t)
	fake := newFakeACME(t, ca)
	issuer := NewIssuer(accountKey(t), fake.server.URL+"/directory", quiet())
	ctx := context.Background()
	chain, key, err := issuer.Issue(ctx, "example.org")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	c, err := Verify("example.org", chain, key, ca.pool, time.Now())
	if err != nil {
		t.Fatalf("issued certificate does not verify: %v", err)
	}
	if c.NotAfter.Sub(c.NotBefore) < 89*24*time.Hour {
		t.Errorf("cert = %+v", c)
	}
	if !fake.accepted || !fake.registered || fake.orders != 1 {
		t.Errorf("accepted %v, registered %v, orders %d", fake.accepted, fake.registered, fake.orders)
	}
	if strings.Count(string(chain), "BEGIN CERTIFICATE") != 2 {
		t.Errorf("chain has %d certificates, want leaf and issuer", strings.Count(string(chain), "BEGIN CERTIFICATE"))
	}
	if _, _, err := issuer.Issue(ctx, "example.org"); err != nil {
		t.Errorf("second order on an existing account: %v", err)
	}
	fake.refuse = true
	if _, _, err := issuer.Issue(ctx, "example.org"); err == nil || !strings.Contains(err.Error(), "ACME order for example.org") {
		t.Errorf("refused order: err = %v", err)
	}
}

func TestRenewer(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	web, tlsDir := filepath.Join(dir, "www"), filepath.Join(dir, "tls")
	now := time.Now()
	for _, host := range []string{"fresh.example", "aging.example", "new.example", "broken.example"} {
		if err := os.MkdirAll(filepath.Join(web, host), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-3 * time.Hour)
	os.Chtimes(filepath.Join(web, "new.example"), old, old)
	os.Chtimes(filepath.Join(web, "broken.example"), old, old)
	chain, key := ca.issue(t, "fresh.example", now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour))
	if err := Install(tlsDir, "fresh.example", chain, key); err != nil {
		t.Fatal(err)
	}
	chain, key = ca.issue(t, "aging.example", now.Add(-70*24*time.Hour), now.Add(20*24*time.Hour))
	if err := Install(tlsDir, "aging.example", chain, key); err != nil {
		t.Fatal(err)
	}

	var ordered []string
	r := &Renewer{TLSDir: tlsDir, WebDir: web, Roots: ca.pool, Now: time.Now, Logger: quiet()}
	r.Issue = func(_ context.Context, host string, _ bool) ([]byte, []byte, error) {
		ordered = append(ordered, host)
		if host == "broken.example" {
			return nil, nil, errors.New("validation failed")
		}
		c, k := ca.issue(t, host, now.Add(-time.Minute), now.Add(90*24*time.Hour))
		return c, k, nil
	}

	plans, err := r.Plan()
	if err != nil {
		t.Fatal(err)
	}
	due := map[string]bool{}
	for _, p := range plans {
		due[p.Host] = p.Due
	}
	if due["fresh.example"] || !due["aging.example"] || !due["new.example"] || !due["broken.example"] {
		t.Errorf("rank 0 plan = %v", due)
	}

	r.Rank = 5
	plans, _ = r.Plan()
	for _, p := range plans {
		due[p.Host] = p.Due
	}
	if due["fresh.example"] || !due["aging.example"] || due["new.example"] {
		t.Errorf("rank 5 plan = %v (a missing certificate should wait five hours, an aging one twenty)", due)
	}

	r.Rank = 0
	renewed, err := r.Run(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "validation failed") {
		t.Errorf("Run err = %v, want the failure of broken.example", err)
	}
	if strings.Join(renewed, " ") != "aging.example new.example" {
		t.Errorf("renewed = %v", renewed)
	}
	if strings.Join(ordered, " ") != "aging.example broken.example new.example" {
		t.Errorf("ordered = %v", ordered)
	}
	for _, host := range renewed {
		c, err := Load(tlsDir, host)
		if err != nil || c == nil || c.NotAfter.Before(now.Add(89*24*time.Hour)) {
			t.Errorf("%s after renewal: %+v, %v", host, c, err)
		}
	}

	ordered = nil
	renewed, err = r.Run(context.Background(), "fresh.example")
	if strings.Join(ordered, " ") != "broken.example fresh.example" || strings.Join(renewed, " ") != "fresh.example" {
		t.Errorf("forced run: ordered %v, renewed %v, err %v", ordered, renewed, err)
	}

	r.Issue = func(_ context.Context, host string, _ bool) ([]byte, []byte, error) {
		c, k := ca.issue(t, host, now.Add(-time.Minute), now.Add(24*time.Hour))
		return c, k, nil
	}
	renewed, err = r.Run(context.Background(), "fresh.example")
	if slices.Contains(renewed, "fresh.example") {
		t.Errorf("a certificate that expires sooner than the stored one was installed: %v, %v", renewed, err)
	}
}

type gossipNode struct {
	store  *Store
	gossip *release.Gossip
	port   uint16
}

func startGossipNodes(t *testing.T, ca *authority, names ...string) []*gossipNode {
	t.Helper()
	_, publicText, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := release.ParsePublicKey(publicText)
	nodes := make([]*gossipNode, len(names))
	listeners := make([]net.Listener, len(names))
	for i := range names {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = ln
		dir := t.TempDir()
		store := &Store{TLSDir: filepath.Join(dir, "tls"), WebDir: filepath.Join(dir, "www"), Inbox: filepath.Join(dir, "release", "inbox"), Roots: ca.pool, Now: time.Now}
		if err := os.MkdirAll(store.Inbox, 0o700); err != nil {
			t.Fatal(err)
		}
		nodes[i] = &gossipNode{store: store, port: uint16(ln.Addr().(*net.TCPAddr).Port)}
		nodes[i].gossip = &release.Gossip{Dir: release.Dir(filepath.Join(dir, "release")), Fanout: len(names), Logger: quiet(), Client: release.NewClient(), Certs: store}
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	for i, n := range nodes {
		var peers []release.Peer
		for j, other := range nodes {
			if i != j {
				peers = append(peers, release.Peer{Name: names[j], Addr: loopback, Port: other.port})
			}
		}
		cluster := release.Cluster{Name: names[i], Listen: netip.AddrPortFrom(loopback, n.port), Peers: peers, PublicKey: public}
		n.gossip.Cluster = func() (release.Cluster, error) { return cluster, nil }
		srv := &http.Server{Handler: n.gossip.Handler(names[i])}
		go srv.Serve(listeners[i])
		t.Cleanup(func() { srv.Close() })
	}
	return nodes
}

func (n *gossipNode) serve(t *testing.T, hosts ...string) {
	t.Helper()
	for _, h := range hosts {
		if err := os.MkdirAll(filepath.Join(n.store.WebDir, h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCertificatesSpreadByGossip(t *testing.T) {
	ca := newAuthority(t)
	nodes := startGossipNodes(t, ca, "bom", "ewr", "fra")
	bom, ewr, fra := nodes[0], nodes[1], nodes[2]
	now := time.Now()
	ctx := context.Background()
	for _, n := range nodes {
		n.serve(t, "example.org")
	}
	bom.serve(t, "only-bom.example")

	oldChain, oldKey := ca.issue(t, "example.org", now.Add(-70*24*time.Hour), now.Add(20*24*time.Hour))
	for _, n := range nodes {
		if err := Install(n.store.TLSDir, "example.org", oldChain, oldKey); err != nil {
			t.Fatal(err)
		}
	}
	newChain, newKey := ca.issue(t, "example.org", now.Add(-time.Minute), now.Add(90*24*time.Hour))
	if err := Install(bom.store.TLSDir, "example.org", newChain, newKey); err != nil {
		t.Fatal(err)
	}
	extraChain, extraKey := ca.issue(t, "only-bom.example", now.Add(-time.Minute), now.Add(90*24*time.Hour))
	if err := Install(bom.store.TLSDir, "only-bom.example", extraChain, extraKey); err != nil {
		t.Fatal(err)
	}

	if err := ewr.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ReadyPath(ewr.store.Inbox)); err != nil {
		t.Fatalf("no ready marker after a peer offered a newer certificate: %v", err)
	}
	if got, _ := Load(ewr.store.TLSDir, "example.org"); got == nil || got.NotAfter.After(now.Add(30*24*time.Hour)) {
		t.Fatal("the gossip daemon installed the certificate itself instead of staging it")
	}
	installed, err := ewr.store.ApplyStaged()
	if err != nil || strings.Join(installed, " ") != "example.org" {
		t.Fatalf("ApplyStaged = %v, %v", installed, err)
	}
	chain, key, _ := Read(ewr.store.TLSDir, "example.org")
	if string(chain) != string(newChain) || string(key) != string(newKey) {
		t.Error("installed certificate differs from the one the peer holds")
	}
	if _, err := os.Stat(ReadyPath(ewr.store.Inbox)); err == nil {
		t.Error("ready marker was left behind")
	}
	if _, err := os.Stat(filepath.Join(ewr.store.TLSDir, "only-bom.example")); err == nil {
		t.Error("a certificate for a host this node does not serve was installed")
	}
	if entries, _ := os.ReadDir(filepath.Join(ewr.store.Inbox, "certs")); len(entries) != 0 {
		t.Errorf("staged files left behind: %v", entries)
	}

	os.RemoveAll(bom.store.TLSDir)
	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if installed, _ := fra.store.ApplyStaged(); strings.Join(installed, " ") != "example.org" {
		t.Errorf("certificate did not spread through a second node: %v", installed)
	}

	if err := ewr.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ReadyPath(ewr.store.Inbox)); err == nil {
		t.Error("a node staged a certificate it already has")
	}

	rogue := newAuthority(t)
	forged, forgedKey := rogue.issue(t, "example.org", now.Add(-time.Minute), now.Add(365*24*time.Hour))
	if err := Install(bom.store.TLSDir, "example.org", forged, forgedKey); err != nil {
		t.Fatal(err)
	}
	if err := ewr.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ReadyPath(ewr.store.Inbox)); err == nil {
		t.Error("a certificate from an untrusted issuer was staged")
	}

	resp, err := http.Get("http://" + netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), bom.port).String() + "/v1/certs/..%2f..%2fetc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("path outside the served hosts answered %s", resp.Status)
	}

	if err := os.MkdirAll(filepath.Join(ewr.store.Inbox, "certs", "example.org"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ewr.store.Inbox, "certs", "example.org", ChainFile), forged, 0o600)
	os.WriteFile(filepath.Join(ewr.store.Inbox, "certs", "example.org", KeyFile), forgedKey, 0o600)
	if installed, err := ewr.store.ApplyStaged(); err == nil || len(installed) != 0 {
		t.Errorf("the apply step trusted a staged certificate without verifying it: %v, %v", installed, err)
	}
	if chain, _, _ := Read(ewr.store.TLSDir, "example.org"); string(chain) != string(newChain) {
		t.Error("stored certificate changed after a refused apply")
	}
}

func (f *fakeACME) handleWildcard(w http.ResponseWriter, r *http.Request, reply func(int, any)) bool {
	u := f.server.URL
	order := func() map[string]any {
		o := map[string]any{
			"status":         "pending",
			"identifiers":    []map[string]string{{"type": "dns", "value": "example.org"}, {"type": "dns", "value": "*.example.org"}},
			"authorizations": []string{u + "/authz/a", u + "/authz/w"},
			"finalize":       u + "/finalize/w",
		}
		if f.issued != nil {
			o["status"], o["certificate"] = "valid", u+"/cert/1"
		} else if f.validated["a"] && f.validated["w"] {
			o["status"] = "ready"
		}
		return o
	}
	path := r.URL.Path
	switch {
	case path == "/order":
		f.orders++
		w.Header().Set("Location", u+"/order/w")
		reply(201, order())
	case path == "/order/w":
		reply(200, order())
	case strings.HasPrefix(path, "/authz/"):
		id := strings.TrimPrefix(path, "/authz/")
		status := "pending"
		if f.validated[id] {
			status = "valid"
		}
		reply(200, map[string]any{
			"status":     status,
			"wildcard":   id == "w",
			"identifier": map[string]string{"type": "dns", "value": "example.org"},
			"challenges": []map[string]string{{"type": "dns-01", "url": u + "/chal/" + id, "token": "tok-" + id, "status": status}},
		})
	case strings.HasPrefix(path, "/chal/"):
		id := strings.TrimPrefix(path, "/chal/")
		if !slices.Contains(f.published(), f.expected[id]) {
			f.t.Errorf("challenge %s was accepted before its TXT value was published", id)
			reply(400, map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "no TXT record"})
			return true
		}
		f.validated[id] = true
		reply(200, map[string]string{"type": "dns-01", "url": u + "/chal/" + id, "token": "tok-" + id, "status": "valid"})
	case path == "/finalize/w":
		var body struct {
			CSR string `json:"csr"`
		}
		json.Unmarshal(f.payload(r), &body)
		der, _ := base64.RawURLEncoding.DecodeString(body.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, []string{"example.org", "*.example.org"}) {
			f.t.Errorf("bad wildcard CSR: %v", err)
			reply(400, nil)
			return true
		}
		now := time.Now()
		f.issued = f.ca.signNames(csr.PublicKey, csr.DNSNames, now.Add(-time.Minute), now.Add(f.lifetime))
		w.Header().Set("Location", u+"/order/w")
		reply(200, order())
	default:
		return false
	}
	return true
}

func TestNamesAndBetter(t *testing.T) {
	web := filepath.Join(t.TempDir(), "www")
	for _, host := range []string{"example.org", "grafana.example.org", "a.b.example.org", "other.net", "sub.other.net"} {
		if err := os.MkdirAll(filepath.Join(web, host), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	names, err := Names(web, []string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"a.b.example.org", "example.org", "other.net", "sub.other.net"}) {
		t.Errorf("names = %v", names)
	}
	if plain, _ := Names(web, nil); len(plain) != 5 {
		t.Errorf("without wildcards every site keeps its own certificate: %v", plain)
	}

	ca := newAuthority(t)
	now := time.Now()
	chain, key := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(80*24*time.Hour))
	single, err := Verify("example.org", chain, key, ca.pool, now)
	if err != nil || single.Wildcard {
		t.Fatalf("single-name certificate: %+v, %v", single, err)
	}
	chain, key = ca.issueWildcard(t, "example.org", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	wild, err := Verify("example.org", chain, key, ca.pool, now)
	if err != nil || !wild.Wildcard {
		t.Fatalf("wildcard certificate: %+v, %v", wild, err)
	}
	if !Better(wild, &single, true) {
		t.Error("a wildcard must replace a single-name certificate even when it expires sooner")
	}
	if Better(single, &wild, true) || Better(single, nil, true) {
		t.Error("a single-name certificate must never be installed for a wildcard domain")
	}
	if Better(wild, &single, false) || !Better(single, &wild, false) {
		t.Error("without a wildcard requirement the later expiry wins")
	}

	dir := t.TempDir()
	if ok, err := Offer(dir, "example.org", chain, key, ca.pool, now, true); err != nil || !ok {
		t.Fatalf("offer wildcard: %v %v", ok, err)
	}
	if c, err := Load(dir, "example.org"); err != nil || c == nil || !c.Wildcard {
		t.Errorf("loaded certificate: %+v, %v", c, err)
	}
}

func TestPlanForWildcardDomain(t *testing.T) {
	ca := newAuthority(t)
	dir := t.TempDir()
	web, tlsDir := filepath.Join(dir, "www"), filepath.Join(dir, "tls")
	now := time.Now()
	for _, host := range []string{"example.org", "grafana.example.org"} {
		if err := os.MkdirAll(filepath.Join(web, host), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	long := now.Add(-30 * 24 * time.Hour)
	recent := now.Add(-90 * time.Minute)
	os.Chtimes(filepath.Join(web, "example.org"), long, long)
	os.Chtimes(filepath.Join(web, "grafana.example.org"), recent, recent)
	chain, key := ca.issue(t, "example.org", now.Add(-time.Hour), now.Add(89*24*time.Hour))
	if err := Install(tlsDir, "example.org", chain, key); err != nil {
		t.Fatal(err)
	}
	plan := func(rank int) Plan {
		r := &Renewer{TLSDir: tlsDir, WebDir: web, Wildcards: []string{"example.org"}, Rank: rank, Now: func() time.Time { return now }, Logger: quiet()}
		plans, err := r.Plan()
		if err != nil || len(plans) != 1 || plans[0].Host != "example.org" || !plans[0].Wildcard {
			t.Fatalf("plans = %+v, %v", plans, err)
		}
		return plans[0]
	}
	if p := plan(0); !p.Due {
		t.Errorf("the first node must order the wildcard although a single-name certificate is fresh: %+v", p)
	}
	if p := plan(1); !p.Due {
		t.Errorf("the second node takes over an hour after the newest site appeared: %+v", p)
	}
	if p := plan(5); p.Due {
		t.Errorf("later nodes must wait their turn: %+v", p)
	}

	var ordered []bool
	r := &Renewer{TLSDir: tlsDir, WebDir: web, Wildcards: []string{"example.org"}, Roots: ca.pool, Now: func() time.Time { return now }, Logger: quiet()}
	r.Issue = func(_ context.Context, name string, wildcard bool) ([]byte, []byte, error) {
		ordered = append(ordered, wildcard)
		c, k := ca.issueWildcard(t, name, now.Add(-time.Minute), now.Add(60*24*time.Hour))
		return c, k, nil
	}
	renewed, err := r.Run(context.Background(), "")
	if err != nil || !slices.Equal(renewed, []string{"example.org"}) || !slices.Equal(ordered, []bool{true}) {
		t.Fatalf("renewed %v, ordered %v, err %v", renewed, ordered, err)
	}
	if p := plan(0); p.Due || p.Current == nil || !p.Current.Wildcard {
		t.Errorf("after the wildcard is installed nothing is due: %+v", p)
	}
}

func challengeStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s := &Store{
		TLSDir:    filepath.Join(dir, "tls"),
		WebDir:    filepath.Join(dir, "www"),
		ZoneDir:   filepath.Join(dir, "zones"),
		Inbox:     filepath.Join(dir, "inbox"),
		Now:       time.Now,
		Wildcards: func() []string { return []string{"example.org"} },
	}
	for _, d := range []string{s.ZoneDir, s.Inbox} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	zone := "$TTL 300\n@    IN SOA  ns1.example.net. hostmaster.example.net. 2026113001 3600 600 1209600 300\n" +
		"@    IN NS   ns1.example.net. ; first\n@ 300 IN NS ns2\nwww  IN NS   elsewhere.example.\n@    IN A    192.0.2.1\n"
	if err := os.WriteFile(filepath.Join(s.ZoneDir, "example.org.zone"), []byte(zone), 0o644); err != nil {
		t.Fatal(err)
	}
	return s
}

const (
	valueA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-"
	valueB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB_"
)

func TestChallengeZone(t *testing.T) {
	s := challengeStore(t)
	expires := time.Now().Add(30 * time.Minute).Unix()
	path := filepath.Join(s.ZoneDir, "_acme-challenge.example.org.zone")

	changed, err := s.PublishChallenge(release.Challenge{Domain: "example.org", Values: []string{valueA, valueB}, Expires: expires})
	if err != nil || !changed {
		t.Fatalf("publish: %v, %v", changed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"$TTL 30\n",
		"@ IN SOA ns1.example.net. hostmaster.example.org. ",
		"@ IN NS ns1.example.net.\n",
		"@ IN NS ns2.example.org.\n",
		`@ IN TXT "` + valueA + `"` + "\n",
		`@ IN TXT "` + valueB + `"` + "\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("zone lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "elsewhere") {
		t.Errorf("a delegation below the top of the zone was copied:\n%s", text)
	}

	bad := []release.Challenge{
		{Domain: "other.net", Values: []string{valueA}, Expires: expires},
		{Domain: "example.org", Values: []string{"short"}, Expires: expires},
		{Domain: "example.org", Values: []string{valueA[:42] + `"`}, Expires: expires},
		{Domain: "example.org", Values: []string{valueA, valueA, valueA, valueA, valueA}, Expires: expires},
		{Domain: "example.org", Values: []string{valueA}, Expires: time.Now().Add(-time.Minute).Unix()},
		{Domain: "example.org", Values: []string{valueA}, Expires: time.Now().Add(3 * time.Hour).Unix()},
		{Domain: "../zones/example.org", Values: []string{valueA}, Expires: expires},
	}
	for _, c := range bad {
		if _, err := s.PublishChallenge(c); err == nil {
			t.Errorf("publish accepted %+v", c)
		}
		if err := s.StageChallenge(c); err == nil {
			t.Errorf("stage accepted %+v", c)
		}
	}

	if changed, err := s.PublishChallenge(release.Challenge{Domain: "example.org"}); err != nil || !changed {
		t.Errorf("withdraw: %v, %v", changed, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the challenge zone is still there after it was withdrawn")
	}
	if changed, err := s.PublishChallenge(release.Challenge{Domain: "example.org"}); err != nil || changed {
		t.Errorf("withdrawing twice: %v, %v", changed, err)
	}

	os.Remove(filepath.Join(s.ZoneDir, "example.org.zone"))
	if _, err := s.PublishChallenge(release.Challenge{Domain: "example.org", Values: []string{valueA}, Expires: expires}); err == nil {
		t.Error("a challenge was published for a domain whose zone is not served here")
	}
}

func TestChallengeArrivesOverGossipAndExpires(t *testing.T) {
	s := challengeStore(t)
	g := &release.Gossip{Logger: quiet(), Certs: s}
	srv := httptest.NewServer(g.Handler("node"))
	defer srv.Close()
	addr := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	ctx := context.Background()
	now := time.Now()
	s.Now = func() time.Time { return now }

	c := release.Challenge{Domain: "example.org", Values: []string{valueA}, Expires: now.Add(20 * time.Minute).Unix()}
	if err := release.PostChallenge(ctx, srv.Client(), addr.Addr(), addr.Port(), c); err != nil {
		t.Fatalf("post: %v", err)
	}
	if _, err := os.Stat(ReadyPath(s.Inbox)); err != nil {
		t.Error("the apply unit was not signalled")
	}
	path := filepath.Join(s.ZoneDir, "_acme-challenge.example.org.zone")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the sandboxed gossip daemon must not write zones itself")
	}
	if changed, err := s.ApplyChallenges(); err != nil || !changed {
		t.Fatalf("apply: %v, %v", changed, err)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), valueA) {
		t.Fatalf("zone after apply: %q, %v", data, err)
	}
	if changed, err := s.ApplyChallenges(); err != nil || changed {
		t.Errorf("a second apply changed something: %v, %v", changed, err)
	}

	foreign := release.Challenge{Domain: "other.net", Values: []string{valueA}, Expires: c.Expires}
	if err := release.PostChallenge(ctx, srv.Client(), addr.Addr(), addr.Port(), foreign); err == nil {
		t.Error("a challenge for a domain outside the cluster was accepted")
	}

	now = now.Add(21 * time.Minute)
	if changed, err := s.ApplyChallenges(); err != nil || !changed {
		t.Errorf("expiry sweep: %v, %v", changed, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("an expired challenge zone was left in place")
	}
}

type recordingPublisher struct {
	calls [][]string
	fail  error
}

func (p *recordingPublisher) Publish(_ context.Context, _ string, values []string) error {
	p.calls = append(p.calls, values)
	if len(values) > 0 {
		return p.fail
	}
	return nil
}

func TestIssueWildcard(t *testing.T) {
	ca := newAuthority(t)
	fake := newFakeACME(t, ca)
	key := accountKey(t)
	thumbprint, err := Thumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(token string) string {
		sum := sha256.Sum256([]byte(token + "." + thumbprint))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	dns := &recordingPublisher{}
	fake.wildcard = true
	fake.validated = map[string]bool{}
	fake.expected = map[string]string{"a": digest("tok-a"), "w": digest("tok-w")}
	fake.published = func() []string {
		if len(dns.calls) == 0 {
			return nil
		}
		return dns.calls[len(dns.calls)-1]
	}
	issuer := NewIssuer(key, fake.server.URL+"/directory", quiet())
	chain, certKey, err := issuer.IssueWildcard(context.Background(), "example.org", dns)
	if err != nil {
		t.Fatalf("IssueWildcard: %v", err)
	}
	c, err := Verify("example.org", chain, certKey, ca.pool, time.Now())
	if err != nil || !c.Wildcard {
		t.Fatalf("issued certificate: %+v, %v", c, err)
	}
	if len(dns.calls) != 2 || len(dns.calls[0]) != 2 || len(dns.calls[1]) != 0 {
		t.Fatalf("publisher calls = %q, want both values published once and then withdrawn", dns.calls)
	}
	for _, v := range dns.calls[0] {
		if !validValue(v) {
			t.Errorf("challenge value %q would be refused by the nodes", v)
		}
	}

	failing := &recordingPublisher{fail: errors.New("dfw does not serve it")}
	fake.mu.Lock()
	fake.validated, fake.issued = map[string]bool{}, nil
	fake.published = func() []string { return nil }
	fake.mu.Unlock()
	if _, _, err := issuer.IssueWildcard(context.Background(), "example.org", failing); err == nil || !strings.Contains(err.Error(), "dfw does not serve it") {
		t.Errorf("a failed publish must stop the order: %v", err)
	}
	if len(failing.calls) != 2 || len(failing.calls[1]) != 0 {
		t.Errorf("the record must be withdrawn after a failure: %q", failing.calls)
	}
}

func TestDNSPublisherWaitsForEveryNode(t *testing.T) {
	s := challengeStore(t)
	now := time.Now()
	s.Now = func() time.Time { return now }
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	behaviour := map[string]func() ([]string, error){}
	reloads := 0
	p := &DNSPublisher{
		Store:   s,
		Reload:  func(context.Context) error { reloads++; return nil },
		Client:  http.DefaultClient,
		Servers: map[string]string{"ewr": "192.0.2.1", "dfw": "192.0.2.2", "bom": "192.0.2.3"},
		Lookup: func(_ context.Context, server, name string) ([]string, error) {
			if name != "_acme-challenge.example.org." {
				t.Errorf("looked up %q", name)
			}
			now = now.Add(2 * time.Second)
			return behaviour[server]()
		},
		Wait:   time.Minute,
		Poll:   time.Millisecond,
		Logger: quiet(),
	}
	ready := func() ([]string, error) { return []string{"unrelated", valueA}, nil }
	late := 0
	behaviour["192.0.2.1"] = ready
	behaviour["192.0.2.2"] = func() ([]string, error) {
		if late++; late < 3 {
			return nil, notFound
		}
		return []string{valueA}, nil
	}
	behaviour["192.0.2.3"] = ready
	if err := p.Publish(context.Background(), "example.org", []string{valueA}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if late != 3 || reloads != 1 {
		t.Errorf("polled the slow node %d times, reloaded %d times", late, reloads)
	}

	behaviour["192.0.2.2"] = func() ([]string, error) { return []string{"stale"}, nil }
	if err := p.Publish(context.Background(), "example.org", []string{valueA}); err == nil || !strings.Contains(err.Error(), "dfw") {
		t.Errorf("a node that answers without the record must fail the publish: %v", err)
	}

	behaviour["192.0.2.2"] = func() ([]string, error) { return nil, errors.New("i/o timeout") }
	if err := p.Publish(context.Background(), "example.org", []string{valueA}); err != nil {
		t.Errorf("a node that is down must not block renewal for ever: %v", err)
	}
	for server := range behaviour {
		behaviour[server] = func() ([]string, error) { return nil, errors.New("i/o timeout") }
	}
	if err := p.Publish(context.Background(), "example.org", []string{valueA}); err == nil {
		t.Error("with no node answering DNS the publish must fail")
	}

	if err := p.Publish(context.Background(), "example.org", nil); err != nil {
		t.Errorf("withdraw: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.ZoneDir, "_acme-challenge.example.org.zone")); err == nil {
		t.Error("the zone is still present after the withdraw")
	}
}
