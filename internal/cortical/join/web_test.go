package join

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/httpd"
)

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func putCert(t *testing.T, dir, host string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, host, httpd.CertFile), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	put(t, filepath.Join(dir, host, httpd.KeyFile), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
}

func TestInstallWebReplacesTree(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(dst, "old.example", "index.html"), "old")
	put(t, filepath.Join(src, "example.org", "index.html"), "home")
	put(t, filepath.Join(src, "example.org", "img", "a.svg"), "<svg/>")
	put(t, filepath.Join(src, "example.org", ".well-known", "security.txt"), "contact")
	put(t, filepath.Join(src, "example.org", ".git", "config"), "secret")
	put(t, filepath.Join(src, "example.org", ".DS_Store"), "junk")
	put(t, filepath.Join(src, ".DS_Store"), "junk")

	if _, err := installWeb(src, dst); err != nil {
		t.Fatalf("installWeb: %v", err)
	}
	for _, rel := range []string{"example.org/index.html", "example.org/img/a.svg", "example.org/.well-known/security.txt"} {
		if _, err := os.Stat(filepath.Join(dst, rel)); err != nil {
			t.Errorf("missing %s: %v", rel, err)
		}
	}
	for _, rel := range []string{"old.example", "example.org/.git", "example.org/.DS_Store", ".DS_Store"} {
		if _, err := os.Stat(filepath.Join(dst, rel)); err == nil {
			t.Errorf("%s should not be installed", rel)
		}
	}
	if _, err := os.Stat(dst + ".new"); err == nil {
		t.Error("staging directory was left behind")
	}
}

func TestInstallWebPreservesExternalSites(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(dst, "corvaglia.dev", "index.html"), "external")
	put(t, filepath.Join(dst, "stale.example", "index.html"), "gone")
	put(t, filepath.Join(src, "corvaglianetworks.com", "index.html"), "main")

	if _, err := installWeb(src, dst, "corvaglia.dev"); err != nil {
		t.Fatalf("installWeb: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "corvaglia.dev", "index.html"))
	if err != nil || string(got) != "external" {
		t.Fatalf("external site was not preserved: %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "stale.example")); err == nil {
		t.Error("unlisted stale site should still be removed")
	}
}

func TestInstallWebKeepsOldTreeOnInvalidInput(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(dst, "old.example", "index.html"), "old")
	put(t, filepath.Join(src, "Not A Host", "index.html"), "x")
	if _, err := installWeb(src, dst); err == nil {
		t.Fatal("installWeb accepted an invalid hostname directory")
	}
	if _, err := os.Stat(filepath.Join(dst, "old.example", "index.html")); err != nil {
		t.Fatalf("old tree was removed: %v", err)
	}
	if _, err := installWeb(filepath.Join(t.TempDir(), "missing"), dst); err == nil {
		t.Fatal("installWeb accepted a missing source directory")
	}
}

func TestInstallWebValidatesRedirects(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(src, "old.example", httpd.RedirectFile), "https://example.org\n")
	if _, err := installWeb(src, dst); err != nil {
		t.Fatalf("installWeb: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "old.example", httpd.RedirectFile)); err != nil {
		t.Fatalf("redirect file was not installed: %v", err)
	}
	put(t, filepath.Join(src, "old.example", httpd.RedirectFile), "not a url\n")
	if _, err := installWeb(src, dst); err == nil {
		t.Fatal("installWeb accepted an invalid redirect")
	}
}

func TestTreeDigest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "www")
	missing := filepath.Join(t.TempDir(), "missing")
	empty, err := treeDigest(dir, missing)
	if err != nil {
		t.Fatalf("treeDigest of missing directories: %v", err)
	}
	put(t, filepath.Join(dir, "example.org", "index.html"), "one")
	first, err := treeDigest(dir, missing)
	if err != nil {
		t.Fatal(err)
	}
	again, err := treeDigest(dir, missing)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "example.org", "index.html"), "two")
	second, err := treeDigest(dir, missing)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "example.org", "new.html"), "")
	third, err := treeDigest(dir, missing)
	if err != nil {
		t.Fatal(err)
	}
	if first == empty || first != again || second == first || third == second {
		t.Fatalf("digests do not track content: empty %s first %s again %s second %s third %s", empty, first, again, second, third)
	}
}

func TestInstallWebRejectsSymlinks(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(src, "example.org", "index.html"), "home")
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "example.org", "passwd")); err != nil {
		t.Fatal(err)
	}
	if _, err := installWeb(src, dst); err == nil {
		t.Fatal("installWeb accepted a symlink")
	}
}

func TestInstallTLS(t *testing.T) {
	now := time.Now()
	src := filepath.Join(t.TempDir(), "tls")
	dst := filepath.Join(t.TempDir(), "tls")
	putCert(t, src, "example.org", now.Add(60*24*time.Hour))
	if err := installTLS(src, dst, now); err != nil {
		t.Fatalf("installTLS: %v", err)
	}
	info, err := os.Stat(filepath.Join(dst, "example.org", httpd.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("tls dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	expired := filepath.Join(t.TempDir(), "tls")
	putCert(t, expired, "example.org", now.Add(-time.Hour))
	if err := installTLS(expired, dst, now); err == nil {
		t.Fatal("installTLS accepted an expired certificate")
	}
	if _, err := os.Stat(filepath.Join(dst, "example.org", httpd.KeyFile)); err != nil {
		t.Fatalf("previous certificate was removed: %v", err)
	}
}

func TestInstallWebLeavesAnUnchangedTreeInPlace(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(src, "example.org", "index.html"), "home")
	if swapped, err := installWeb(src, dst); err != nil || !swapped {
		t.Fatalf("first install: swapped %v, err %v", swapped, err)
	}
	roots, err := httpd.LoadSites(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer httpd.CloseSites(roots)

	if swapped, err := installWeb(src, dst); err != nil || swapped {
		t.Fatalf("second install of the same content: swapped %v, err %v", swapped, err)
	}
	f, err := roots["example.org"].Open("index.html")
	if err != nil {
		t.Fatalf("a server that was not reloaded lost the site after an unchanged install: %v", err)
	}
	f.Close()
	if _, err := os.Stat(dst + oldSuffix); err == nil {
		t.Error("an unchanged install left an old tree behind")
	}
}

func TestInstallWebKeepsTheOldTreeForOpenServers(t *testing.T) {
	src := filepath.Join(t.TempDir(), "www")
	dst := filepath.Join(t.TempDir(), "www")
	put(t, filepath.Join(src, "example.org", "index.html"), "one")
	if _, err := installWeb(src, dst); err != nil {
		t.Fatal(err)
	}
	roots, err := httpd.LoadSites(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer httpd.CloseSites(roots)

	put(t, filepath.Join(src, "example.org", "index.html"), "two")
	if swapped, err := installWeb(src, dst); err != nil || !swapped {
		t.Fatalf("install of new content: swapped %v, err %v", swapped, err)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "example.org", "index.html")); err != nil || string(data) != "two" {
		t.Errorf("new tree has %q, %v", data, err)
	}
	f, err := roots["example.org"].Open("index.html")
	if err != nil {
		t.Fatalf("a server that has not reloaded yet lost the site: %v", err)
	}
	old := make([]byte, 8)
	n, _ := f.Read(old)
	f.Close()
	if string(old[:n]) != "one" {
		t.Errorf("old handle reads %q, want the previous content", old[:n])
	}

	put(t, filepath.Join(src, "example.org", "index.html"), "three")
	if swapped, err := installWeb(src, dst); err != nil || !swapped {
		t.Fatalf("third install: swapped %v, err %v", swapped, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dst+oldSuffix, "example.org", "index.html")); string(data) != "two" {
		t.Errorf("old tree has %q, want the content it replaced", data)
	}
}

func TestInstallTLSLeavesNoOldKeys(t *testing.T) {
	src := filepath.Join(t.TempDir(), "tls")
	dst := filepath.Join(t.TempDir(), "tls")
	now := time.Now()
	putCert(t, src, "example.org", now.Add(24*time.Hour))
	if err := installTLS(src, dst, now); err != nil {
		t.Fatal(err)
	}
	putCert(t, src, "example.org", now.Add(48*time.Hour))
	if err := installTLS(src, dst, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst + oldSuffix); err == nil {
		t.Error("replaced private keys were kept in an old tree")
	}
}

func TestInstallTLSKeepsANewerCertificate(t *testing.T) {
	src := filepath.Join(t.TempDir(), "tls")
	dst := filepath.Join(t.TempDir(), "tls")
	now := time.Now()
	putCert(t, src, "example.org", now.Add(60*24*time.Hour))
	if err := installTLS(src, dst, now); err != nil {
		t.Fatal(err)
	}
	renewed := filepath.Join(t.TempDir(), "tls")
	putCert(t, renewed, "example.org", now.Add(90*24*time.Hour))
	if err := installTLS(renewed, dst, now); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(dst, "example.org", httpd.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	putCert(t, src, "other.example", now.Add(30*24*time.Hour))
	if err := installTLS(src, dst, now); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dst, "example.org", httpd.CertFile))
	if string(got) != string(want) {
		t.Error("an older certificate from the deploy tree replaced the newer one on the node")
	}
	if _, err := os.Stat(filepath.Join(dst, "other.example", httpd.CertFile)); err != nil {
		t.Errorf("a certificate for a new host was not installed: %v", err)
	}
	if _, err := httpd.LoadCerts(dst); err != nil {
		t.Errorf("the web server cannot load the result: %v", err)
	}
}
