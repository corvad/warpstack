package httpd

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const testHost = "example.org"

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeTestCert(t *testing.T, dir, host string, names []string, notAfter time.Time) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	writeFile(t, filepath.Join(dir, host, CertFile), string(certPEM))
	writeFile(t, filepath.Join(dir, host, KeyFile), string(keyPEM))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return pool
}

func newTestHandler(t *testing.T, withCert bool) (*Handler, *x509.CertPool) {
	t.Helper()
	web := filepath.Join(t.TempDir(), "www")
	tlsDir := filepath.Join(t.TempDir(), "tls")
	writeFile(t, filepath.Join(web, testHost, "index.html"), "<h1>home</h1>")
	writeFile(t, filepath.Join(web, testHost, "docs", "index.html"), "docs")
	writeFile(t, filepath.Join(web, testHost, "assets", "app.css"), "body{}")
	writeFile(t, filepath.Join(web, testHost, ".git", "config"), "secret")
	writeFile(t, filepath.Join(web, testHost, ".well-known", "security.txt"), "contact")
	writeFile(t, filepath.Join(web, ".DS_Store"), "junk")
	var pool *x509.CertPool
	if withCert {
		pool = writeTestCert(t, tlsDir, testHost, []string{testHost}, time.Now().Add(90*24*time.Hour))
	}
	h, err := NewHandler(Config{WebDir: web, TLSDir: tlsDir, NodeName: "tst"}, quiet())
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return h, pool
}

func get(handler http.Handler, method, host, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestValidHost(t *testing.T) {
	cases := map[string]bool{
		"example.org":         true,
		"a-b.example.org":     true,
		"xn--bcher-kva.de":    true,
		"":                    false,
		"Example.org":         false,
		"example..org":        false,
		"-a.example.org":      false,
		"a-.example.org":      false,
		"example.org.":        false,
		"../etc":              false,
		"exa mple.org":        false,
		"example.org/evil":    false,
		"a_b.example.org":     false,
		"[2001:db8::1]":       false,
		"example.org:443":     false,
		"127.0.0.1":           true,
		"localhost":           true,
		"under_score":         false,
		"é.example.org":       false,
		"a.b.c.d.example.org": true,
	}
	for name, want := range cases {
		if got := ValidHost(name); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestServe(t *testing.T) {
	h, _ := newTestHandler(t, false)
	cases := []struct {
		name   string
		method string
		host   string
		target string
		status int
		body   string
	}{
		{"index", "GET", testHost, "/", 200, "<h1>home</h1>"},
		{"host with port", "GET", testHost + ":80", "/", 200, "<h1>home</h1>"},
		{"host case and dot", "GET", "Example.ORG.", "/", 200, "<h1>home</h1>"},
		{"subdirectory index", "GET", testHost, "/docs/", 200, "docs"},
		{"file", "GET", testHost, "/assets/app.css", 200, "body{}"},
		{"well-known", "GET", testHost, "/.well-known/security.txt", 200, "contact"},
		{"head", "HEAD", testHost, "/", 200, ""},
		{"directory without index", "GET", testHost, "/assets/", 404, ""},
		{"dot directory", "GET", testHost, "/.git/config", 404, ""},
		{"missing file", "GET", testHost, "/nope.html", 404, ""},
		{"unknown host", "GET", "other.example", "/", 404, ""},
		{"empty host", "GET", "", "/", 404, ""},
		{"post", "POST", testHost, "/", 405, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := get(h.HTTP(), c.method, c.host, c.target)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d", w.Code, c.status)
			}
			if c.status == 200 && c.method == "GET" && w.Body.String() != c.body {
				t.Fatalf("body = %q, want %q", w.Body.String(), c.body)
			}
			if got := w.Header().Get("X-Served-By"); got != "tst" {
				t.Fatalf("X-Served-By = %q, want tst", got)
			}
		})
	}
}

func TestTraversalStaysInsideSite(t *testing.T) {
	h, _ := newTestHandler(t, false)
	outside := filepath.Join(h.cfg.WebDir, "..", "outside.txt")
	writeFile(t, outside, "outside")
	if err := os.Symlink(outside, filepath.Join(h.cfg.WebDir, testHost, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/link.txt", "/../outside.txt", "/%2e%2e/outside.txt"} {
		if w := get(h.HTTP(), "GET", testHost, target); w.Code == 200 {
			t.Errorf("GET %s = 200 with body %q, want it refused", target, w.Body.String())
		}
	}
}

func TestRedirectWhenCertificateExists(t *testing.T) {
	h, _ := newTestHandler(t, true)
	w := get(h.HTTP(), "GET", testHost, "/docs/?a=1")
	if w.Code != http.StatusPermanentRedirect {
		t.Fatalf("status = %d, want 308", w.Code)
	}
	if got, want := w.Header().Get("Location"), "https://"+testHost+"/docs/?a=1"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
	if w := get(h.HTTPS(), "GET", testHost, "/"); w.Code != 200 {
		t.Fatalf("https handler status = %d, want 200", w.Code)
	}
}

func TestACMEChallenge(t *testing.T) {
	const thumbprint = "6fXAG9VyG0IahirPEU2ZerUtItW2DHzDzD9wZaEKpqd"
	h, _ := newTestHandler(t, true)
	if w := get(h.HTTP(), "GET", testHost, challengePrefix+"token"); w.Code != http.StatusPermanentRedirect {
		t.Fatalf("without a thumbprint: status = %d, want 308", w.Code)
	}
	h.cfg.ACMEThumbprint = thumbprint
	for _, handler := range []http.Handler{h.HTTP(), h.HTTPS()} {
		w := get(handler, "GET", testHost, challengePrefix+"tok-en_123")
		if w.Code != 200 {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got, want := w.Body.String(), "tok-en_123."+thumbprint; got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
		if got := w.Header().Get("Content-Type"); got != "text/plain" {
			t.Fatalf("Content-Type = %q, want text/plain", got)
		}
	}
	for _, target := range []string{challengePrefix, challengePrefix + "a.b", challengePrefix + "a/b", challengePrefix + strings.Repeat("a", maxTokenLength+1)} {
		if w := get(h.HTTPS(), "GET", testHost, target); w.Code != 404 {
			t.Errorf("GET %s = %d, want 404", target, w.Code)
		}
	}
	if w := get(h.HTTP(), "GET", "other.example", challengePrefix+"token"); w.Code != 404 {
		t.Errorf("unknown host: status = %d, want 404", w.Code)
	}
	if w := get(h.HTTP(), "POST", testHost, challengePrefix+"token"); w.Code == 200 {
		t.Error("POST to the challenge path was answered")
	}
}

func TestRedirectSite(t *testing.T) {
	const from = "old.example"
	h, _ := newTestHandler(t, false)
	writeFile(t, filepath.Join(h.cfg.WebDir, from, RedirectFile), "https://"+testHost+"/\n")
	writeFile(t, filepath.Join(h.cfg.WebDir, from, "index.html"), "never served")
	writeTestCert(t, h.cfg.TLSDir, from, []string{from}, time.Now().Add(90*24*time.Hour))
	h.cfg.ACMEThumbprint = "6fXAG9VyG0IahirPEU2ZerUtItW2DHzDzD9wZaEKpqd"
	if err := h.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	for _, handler := range []http.Handler{h.HTTP(), h.HTTPS()} {
		for _, method := range []string{"GET", "POST"} {
			w := get(handler, method, from, "/docs/?a=1")
			if w.Code != http.StatusPermanentRedirect {
				t.Fatalf("%s: status = %d, want 308", method, w.Code)
			}
			if got, want := w.Header().Get("Location"), "https://"+testHost+"/docs/?a=1"; got != want {
				t.Fatalf("Location = %q, want %q", got, want)
			}
		}
	}
	if w := get(h.HTTP(), "GET", from, challengePrefix+"token"); w.Code != 200 {
		t.Fatalf("challenge on a redirect site: status = %d, want 200", w.Code)
	}
	if w := get(h.HTTP(), "GET", testHost, "/"); w.Code != 200 {
		t.Fatalf("regular site: status = %d, want 200", w.Code)
	}
	if w := get(h.HTTP(), "GET", testHost, "/"+RedirectFile); w.Code != 404 {
		t.Fatalf("redirect file on a regular site: status = %d, want 404", w.Code)
	}
}

func TestRedirectWithPath(t *testing.T) {
	const from = "old.example"
	h, _ := newTestHandler(t, false)
	writeFile(t, filepath.Join(h.cfg.WebDir, from, RedirectFile), "https://"+testHost+"/roughtime/\n")
	if err := h.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	for path, want := range map[string]string{"/": "/roughtime/", "/x?a=1": "/roughtime/x?a=1"} {
		w := get(h.HTTP(), "GET", from, path)
		if got := w.Header().Get("Location"); w.Code != http.StatusPermanentRedirect || got != "https://"+testHost+want {
			t.Errorf("%s: %d %q, want %q", path, w.Code, got, "https://"+testHost+want)
		}
	}
}

func TestRedirectValidation(t *testing.T) {
	for _, target := range []string{"", "corvaglianetworks.com", "ftp://example.org", "https://", "https://example.org/a/../b", "https://example.org//x", "https://example.org/?a=1", "https://example.org/#x", "https://user@example.org", "https://old.example", "https://OLD.example:443"} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "old.example", RedirectFile), target)
		roots, err := LoadSites(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRedirects(roots); err == nil {
			t.Errorf("LoadRedirects accepted %q", target)
		}
		CloseSites(roots)
	}
}

func TestLoadCertsRejectsWrongName(t *testing.T) {
	dir := t.TempDir()
	writeTestCert(t, dir, testHost, []string{"other.example"}, time.Now().Add(time.Hour))
	if _, err := LoadCerts(dir); err == nil {
		t.Fatal("LoadCerts accepted a certificate that does not cover its directory name")
	}
}

func TestLoadSitesRejectsBadNames(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "Bad_Name", "index.html"), "x")
	if _, err := LoadSites(dir); err == nil {
		t.Fatal("LoadSites accepted an invalid hostname directory")
	}
	dir = t.TempDir()
	writeFile(t, filepath.Join(dir, "index.html"), "x")
	if _, err := LoadSites(dir); err == nil {
		t.Fatal("LoadSites accepted a file at the top level")
	}
}

func TestMissingDirectoriesAreEmpty(t *testing.T) {
	base := t.TempDir()
	h, err := NewHandler(Config{WebDir: filepath.Join(base, "www"), TLSDir: filepath.Join(base, "tls")}, quiet())
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if w := get(h.HTTP(), "GET", testHost, "/"); w.Code != 404 {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestReloadKeepsPreviousOnError(t *testing.T) {
	h, _ := newTestHandler(t, false)
	writeFile(t, filepath.Join(h.cfg.WebDir, "Not Valid", "index.html"), "x")
	if err := h.Reload(); err == nil {
		t.Fatal("Reload accepted an invalid site directory")
	}
	if w := get(h.HTTP(), "GET", testHost, "/"); w.Code != 200 {
		t.Fatalf("status after failed reload = %d, want 200", w.Code)
	}
	if err := os.RemoveAll(filepath.Join(h.cfg.WebDir, "Not Valid")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(h.cfg.WebDir, "new.example", "index.html"), "new")
	if err := h.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if w := get(h.HTTP(), "GET", "new.example", "/"); w.Code != 200 || w.Body.String() != "new" {
		t.Fatalf("new site: status %d body %q", w.Code, w.Body.String())
	}
}

func TestReleaseHeader(t *testing.T) {
	web := filepath.Join(t.TempDir(), "www")
	writeFile(t, filepath.Join(web, testHost, "index.html"), "<h1>home</h1>")
	ver := "1796257116"
	h, err := NewHandler(Config{WebDir: web, TLSDir: t.TempDir(), NodeName: "dfw", Version: func() string { return ver }}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	w := get(h.HTTP(), "HEAD", testHost, TimePath)
	if w.Code != http.StatusOK || w.Header().Get("X-Served-By") != "dfw" || w.Header().Get("X-Release") != ver {
		t.Fatalf("HEAD %s: code=%d served=%q release=%q", TimePath, w.Code, w.Header().Get("X-Served-By"), w.Header().Get("X-Release"))
	}
	g := get(h.HTTP(), "GET", testHost, TimePath)
	var body timeBody
	if err := json.Unmarshal(g.Body.Bytes(), &body); err != nil || body.Site != "dfw" || body.Version != ver {
		t.Fatalf("GET %s: err=%v body=%+v", TimePath, err, body)
	}
	ver = "1796259999"
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := get(h.HTTP(), "HEAD", testHost, TimePath).Header().Get("X-Release"); got != ver {
		t.Errorf("after reload X-Release = %q, want %q", got, ver)
	}
}

func TestCustom404(t *testing.T) {
	web := filepath.Join(t.TempDir(), "www")
	writeFile(t, filepath.Join(web, testHost, "index.html"), "<h1>home</h1>")
	writeFile(t, filepath.Join(web, testHost, "404.html"), "<h1>custom not found</h1>")
	h, err := NewHandler(Config{WebDir: web, TLSDir: t.TempDir()}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	w := get(h.HTTP(), "GET", testHost, "/does-not-exist")
	if w.Code != http.StatusNotFound || w.Body.String() != "<h1>custom not found</h1>" || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("GET missing: code=%d ct=%q body=%q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	hw := get(h.HTTP(), "HEAD", testHost, "/does-not-exist")
	if hw.Code != http.StatusNotFound || hw.Body.Len() != 0 {
		t.Fatalf("HEAD missing: code=%d len=%d", hw.Code, hw.Body.Len())
	}
}

func TestStaticCacheControlAndGzip(t *testing.T) {
	web := filepath.Join(t.TempDir(), "www")
	payload := strings.Repeat("hello warpstack ", 200)
	writeFile(t, filepath.Join(web, testHost, "index.html"), payload)
	writeFile(t, filepath.Join(web, testHost, "fonts", "font.woff2"), "fontdata")
	writeFile(t, filepath.Join(web, testHost, "css", "main.min.04b545bd27aed0050545c50b5aa8c5a5.css"), "body{color:#222}")
	writeFile(t, filepath.Join(web, testHost, "photo.jpg"), "jpegbytes")
	h, err := NewHandler(Config{WebDir: web, TLSDir: t.TempDir()}, quiet())
	if err != nil {
		t.Fatal(err)
	}

	// Gzipped HTML + short cache
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = testHost
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	h.HTTP().ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Cache-Control") != "public, max-age=60" {
		t.Fatalf("gzip HTML: code=%d ce=%q cc=%q", w.Code, w.Header().Get("Content-Encoding"), w.Header().Get("Cache-Control"))
	}
	gr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	got, err := io.ReadAll(gr)
	gr.Close()
	if err != nil || string(got) != payload {
		t.Fatalf("decompressed mismatch: err=%v len=%d", err, len(got))
	}

	// Immutable font & hashed CSS
	for _, p := range []string{"/fonts/font.woff2", "/css/main.min.04b545bd27aed0050545c50b5aa8c5a5.css"} {
		w := get(h.HTTP(), "GET", testHost, p)
		if w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Errorf("%s Cache-Control = %q", p, w.Header().Get("Cache-Control"))
		}
	}
	// Image: 1-day cache, not gzipped
	r = httptest.NewRequest(http.MethodGet, "/photo.jpg", nil)
	r.Host = testHost
	r.Header.Set("Accept-Encoding", "gzip")
	w = httptest.NewRecorder()
	h.HTTP().ServeHTTP(w, r)
	if w.Header().Get("Content-Encoding") != "" || w.Header().Get("Cache-Control") != "public, max-age=86400" {
		t.Errorf("photo.jpg: ce=%q cc=%q", w.Header().Get("Content-Encoding"), w.Header().Get("Cache-Control"))
	}
}

func TestTLSPolicy(t *testing.T) {
	h, pool := newTestHandler(t, true)
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, quiet(), h, httpLn, httpsLn) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	dial := func(cfg *tls.Config) (*tls.Conn, error) {
		cfg.RootCAs = pool
		cfg.ServerName = testHost
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", httpsLn.Addr().String(), cfg)
	}

	conn, err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err != nil {
		t.Fatalf("handshake offering only X25519MLKEM768: %v", err)
	}
	if got := conn.ConnectionState().Version; got != tls.VersionTLS13 {
		t.Errorf("negotiated version = %x, want TLS 1.3", got)
	}
	conn.Close()

	if conn, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		conn.Close()
		t.Error("a TLS 1.2 client was accepted")
	}

	if got := get(h.HTTPS(), "GET", testHost, "/").Header().Get("Strict-Transport-Security"); got != strictTransport {
		t.Errorf("Strict-Transport-Security over HTTPS = %q, want %q", got, strictTransport)
	}
	if got := get(h.HTTP(), "GET", testHost, "/").Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("Strict-Transport-Security over plain HTTP = %q, want none", got)
	}
	plainOnly, _ := newTestHandler(t, false)
	if got := get(plainOnly.HTTPS(), "GET", testHost, "/").Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("Strict-Transport-Security without a certificate = %q, want none", got)
	}
}

func TestServeOverTLS(t *testing.T) {
	h, pool := newTestHandler(t, true)
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, quiet(), h, httpLn, httpsLn) }()

	dial := func(addr string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	}
	secure := &http.Client{Transport: &http.Transport{
		DialContext:       dial(httpsLn.Addr().String()),
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
	}}
	resp, err := secure.Get("https://" + testHost + "/")
	if err != nil {
		t.Fatalf("https get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "<h1>home</h1>" {
		t.Fatalf("https: status %d body %q", resp.StatusCode, body)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("https protocol = %s, want HTTP/2", resp.Proto)
	}

	if _, err := secure.Get("https://unknown.example/"); err == nil {
		t.Fatal("handshake for an unknown server name succeeded")
	}

	plain := &http.Client{
		Transport:     &http.Transport{DialContext: dial(httpLn.Addr().String())},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err = plain.Get("http://" + testHost + "/")
	if err != nil {
		t.Fatalf("http get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("http status = %d, want 308", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestRequestCounters(t *testing.T) {
	h, _ := newTestHandler(t, false)
	scrape := func() string {
		var buf bytes.Buffer
		metrics.Default().Write(&buf)
		return buf.String()
	}
	count := func(text, series string) uint64 {
		for _, line := range strings.Split(text, "\n") {
			if rest, ok := strings.CutPrefix(line, series+" "); ok {
				n, _ := strconv.ParseUint(rest, 10, 64)
				return n
			}
		}
		return 0
	}
	ok := `warpstack_http_requests_total{scheme="http",host="` + testHost + `",code="200"}`
	missing := `warpstack_http_requests_total{scheme="http",host="` + testHost + `",code="404"}`
	unknown := `warpstack_http_requests_total{scheme="https",host="unknown",code="404"}`
	sent := `warpstack_http_response_bytes_total{scheme="http",host="` + testHost + `"}`
	before := scrape()

	page := get(h.HTTP(), http.MethodGet, testHost, "/")
	if page.Code != http.StatusOK {
		t.Fatalf("status = %d", page.Code)
	}
	get(h.HTTP(), http.MethodGet, testHost, "/nope")
	get(h.HTTPS(), http.MethodGet, "attacker-chosen-"+strings.Repeat("x", 40)+".example", "/")

	after := scrape()
	if got := count(after, ok) - count(before, ok); got != 1 {
		t.Errorf("200 count rose by %d, want 1", got)
	}
	if got := count(after, missing) - count(before, missing); got != 1 {
		t.Errorf("404 count rose by %d, want 1", got)
	}
	if got := count(after, unknown) - count(before, unknown); got != 1 {
		t.Errorf("unknown host count rose by %d, want 1", got)
	}
	if strings.Contains(after, "attacker-chosen") {
		t.Error("a Host header the server does not serve became a label")
	}
	if got := count(after, sent) - count(before, sent); got < uint64(page.Body.Len()) {
		t.Errorf("response bytes rose by %d, want at least %d", got, page.Body.Len())
	}
}

func TestProxiedSite(t *testing.T) {
	var seen *http.Request
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(context.Background())
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend", "yes")
		w.Header().Set("Server", "backend/1.2.3")
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, r.Method+" "+r.URL.RequestURI()+" "+string(body))
	}))
	defer backend.Close()
	_, port, _ := net.SplitHostPort(backend.Listener.Addr().String())
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, deadPort, _ := net.SplitHostPort(dead.Addr().String())
	dead.Close()

	web := filepath.Join(t.TempDir(), "www")
	tlsDir := filepath.Join(t.TempDir(), "tls")
	writeFile(t, filepath.Join(web, testHost, "index.html"), "static")
	writeFile(t, filepath.Join(web, "app.example.org", ProxyFile), "app:"+port+"\n")
	writeFile(t, filepath.Join(web, "down.example.org", ProxyFile), "app:"+deadPort)
	writeFile(t, filepath.Join(web, "nowhere.example.org", ProxyFile), "ghost:80")
	h, err := NewHandler(Config{WebDir: web, TLSDir: tlsDir, NodeName: "tst", Backends: map[string][]string{"app": {"127.0.0.1"}}}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	secure := func(method, host, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Host = host
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Forwarded-Proto", "gopher")
		w := httptest.NewRecorder()
		h.HTTPS().ServeHTTP(w, r)
		return w
	}

	w := secure(http.MethodPost, "app.example.org", "/api/x?y=1", "payload")
	if w.Code != http.StatusAccepted || w.Body.String() != "POST /api/x?y=1 payload" || w.Header().Get("X-Backend") != "yes" {
		t.Fatalf("proxied response: %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Values("Server"); len(got) != 1 || got[0] != "warpstack" {
		t.Errorf("Server headers = %q, the backend's must not leak through", got)
	}
	if seen.Host != "app.example.org" {
		t.Errorf("backend saw Host %q, want the public name", seen.Host)
	}
	if got := seen.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto = %q", got)
	}
	if got := seen.Header.Get("X-Forwarded-For"); strings.Contains(got, "203.0.113.9") {
		t.Errorf("a client-supplied X-Forwarded-For reached the backend: %q", got)
	}

	if w := get(h.HTTP(), http.MethodGet, "app.example.org", "/"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a proxied site must not be served over plain HTTP, got %d", w.Code)
	}
	if w := get(h.HTTP(), http.MethodGet, "app.example.org", challengePrefix+"tok"); w.Code != http.StatusNotFound && w.Code != http.StatusServiceUnavailable {
		t.Errorf("challenge without a thumbprint: %d", w.Code)
	}
	if w := secure(http.MethodGet, "down.example.org", "/", ""); w.Code != http.StatusBadGateway {
		t.Errorf("unreachable backend: %d", w.Code)
	}
	if w := secure(http.MethodGet, "nowhere.example.org", "/", ""); w.Code != http.StatusBadGateway {
		t.Errorf("job without a placement: %d", w.Code)
	}
	if w := secure(http.MethodGet, testHost, "/", ""); w.Code != http.StatusOK || w.Body.String() != "static" {
		t.Errorf("static site next to proxied ones: %d %q", w.Code, w.Body.String())
	}

	for _, bad := range []string{"", "app", "app:0", "app:99999", "http://app:80", "App:80", "a.b:80", "app:80/x"} {
		if _, err := parseProxy(bad); err == nil {
			t.Errorf("parseProxy(%q) was accepted", bad)
		}
	}
}

func TestProxyFallsBackToNextNode(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "second")
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backend.Listener.Close()
	backend.Listener = ln
	backend.Start()
	defer backend.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	web := filepath.Join(t.TempDir(), "www")
	writeFile(t, filepath.Join(web, "app.example.org", ProxyFile), "app:"+port)
	h, err := NewHandler(Config{WebDir: web, TLSDir: filepath.Join(t.TempDir(), "tls"), Backends: map[string][]string{"app": {"192.0.2.1", "127.0.0.1"}}}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "app.example.org"
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.HTTPS().ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "second" {
		t.Errorf("fallback: %d %q", w.Code, w.Body.String())
	}
}

func TestWildcardCertificateCoversSubdomains(t *testing.T) {
	web := filepath.Join(t.TempDir(), "www")
	tlsDir := filepath.Join(t.TempDir(), "tls")
	writeFile(t, filepath.Join(web, testHost, "index.html"), "home")
	writeFile(t, filepath.Join(web, "app."+testHost, "index.html"), "app")
	writeFile(t, filepath.Join(web, "other.example", "index.html"), "other")
	writeTestCert(t, tlsDir, testHost, []string{testHost, "*." + testHost}, time.Now().Add(90*24*time.Hour))
	h, err := NewHandler(Config{WebDir: web, TLSDir: tlsDir, NodeName: "tst"}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	get := h.TLSConfig().GetCertificate
	for _, name := range []string{testHost, "app." + testHost, "APP." + testHost} {
		if cert, err := get(&tls.ClientHelloInfo{ServerName: name}); err != nil || cert == nil {
			t.Errorf("no certificate offered for %s: %v", name, err)
		}
	}
	for _, name := range []string{"a.b." + testHost, "other.example", "example", ""} {
		if cert, err := get(&tls.ClientHelloInfo{ServerName: name}); err == nil || cert != nil {
			t.Errorf("a certificate was offered for %q", name)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = "app." + testHost
	w := httptest.NewRecorder()
	h.HTTP().ServeHTTP(w, r)
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "https://app."+testHost+"/" {
		t.Errorf("plain HTTP on a subdomain covered by the wildcard: %d %q", w.Code, w.Header().Get("Location"))
	}
	r.Host = "other.example"
	w = httptest.NewRecorder()
	h.HTTP().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("a site without any certificate is still served over HTTP: %d", w.Code)
	}
}

func TestTimeEndpoint(t *testing.T) {
	h, _ := newTestHandler(t, false)
	before := unixMillis(time.Now())
	w := get(h.HTTP(), http.MethodGet, testHost, TimePath)
	after := unixMillis(time.Now())
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var body timeBody
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	if body.Site != "tst" {
		t.Errorf("site = %q, want tst", body.Site)
	}
	if body.Recv < before-1 || body.Xmit < body.Recv || body.Xmit > after+1 {
		t.Errorf("timestamps out of [%.3f, %.3f]: recv=%.3f xmit=%.3f", before, after, body.Recv, body.Xmit)
	}
	head := get(h.HTTP(), http.MethodHead, testHost, TimePath)
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Errorf("HEAD %s: status=%d len=%d", TimePath, head.Code, head.Body.Len())
	}
}
