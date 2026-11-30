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

