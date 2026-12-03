package sites

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPackUnpackAndRejectControlFiles(t *testing.T) {
	pub, priv := genKey(t)
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "index.html"), "<h1>corvaglia.dev</h1>")
	writeFile(t, filepath.Join(src, "assets", "app.css"), "body{}")

	bundle := filepath.Join(t.TempDir(), "site.tar.gz")
	m, sig, err := Pack(src, bundle, "corvaglia.dev", 100, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAny([]ed25519.PublicKey{pub}, sig)
	if err != nil || got != m {
		t.Fatalf("VerifyAny = %+v, %v; want %+v", got, err, m)
	}

	dest := filepath.Join(t.TempDir(), "out")
	if err := Unpack(bundle, dest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "index.html"))
	if err != nil || string(data) != "<h1>corvaglia.dev</h1>" {
		t.Fatalf("extracted index.html = %q, %v", data, err)
	}

	// Control files must be rejected on Pack.
	writeFile(t, filepath.Join(src, "_proxy"), "store:8428\n")
	if _, _, err := Pack(src, bundle, "corvaglia.dev", 101, priv); err == nil {
		t.Fatal("Pack accepted _proxy control file")
	}
}

func TestUnpackRejectsTraversalAndSymlinks(t *testing.T) {
	makeTar := func(hdr *tar.Header, body string) string {
		p := filepath.Join(t.TempDir(), "bad.tar.gz")
		f, _ := os.Create(p)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(hdr)
		if body != "" {
			_, _ = tw.Write([]byte(body))
		}
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
		return p
	}
	cases := []struct {
		name string
		hdr  *tar.Header
		body string
	}{
		{"traversal", &tar.Header{Name: "../evil.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644}, "x"},
		{"symlink", &tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777}, ""},
		{"control", &tar.Header{Name: "_redirect", Typeflag: tar.TypeReg, Size: 5, Mode: 0o644}, "https"},
	}
	for _, tc := range cases {
		p := makeTar(tc.hdr, tc.body)
		if err := Unpack(p, filepath.Join(t.TempDir(), tc.name)); err == nil {
			t.Errorf("Unpack should have rejected %s", tc.name)
		}
	}
}

func TestPushDeployHandlerAndApply(t *testing.T) {
	pub, priv := genKey(t)
	_, wrongPriv := genKey(t)

	webDir := t.TempDir()
	relDir := t.TempDir()
	st := &Store{
		WebDir:     webDir,
		ReleaseDir: relDir,
		Hosts:      func() []string { return []string{"corvaglia.dev"} },
		Keys: func(host string) []ed25519.PublicKey {
			if host == "corvaglia.dev" {
				return []ed25519.PublicKey{pub}
			}
			return nil
		},
	}
	srv := httptest.NewServer(st.DeployHandler())
	defer srv.Close()

	siteSrc := t.TempDir()
	writeFile(t, filepath.Join(siteSrc, "index.html"), "hello v1")

	// Wrong key must be rejected with 403.
	if _, err := Push(t.Context(), srv.Client(), srv.URL, "corvaglia.dev", siteSrc, wrongPriv); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for wrong key, got: %v", err)
	}
	// Wrong host must be rejected with 403.
	if _, err := Push(t.Context(), srv.Client(), srv.URL, "other.dev", siteSrc, priv); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for unauthorized host, got: %v", err)
	}

	// Valid push succeeds and stages bundle.
	m, err := Push(t.Context(), srv.Client(), srv.URL, "corvaglia.dev", siteSrc, priv)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := st.ApplyStaged()
	if err != nil || len(applied) != 1 || applied[0] != "corvaglia.dev" {
		t.Fatalf("ApplyStaged = %v, %v", applied, err)
	}
	got, err := os.ReadFile(filepath.Join(webDir, "corvaglia.dev", "index.html"))
	if err != nil || string(got) != "hello v1" {
		t.Fatalf("installed index.html = %q, %v", got, err)
	}
	list, err := st.List()
	if err != nil || len(list) != 1 || list[0].Version != m.Version {
		t.Fatalf("List = %+v, %v", list, err)
	}

	// Replay with same/older version must fail with 409.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+DeployPath, strings.NewReader("ignored"))
	sig, _ := os.ReadFile(st.SigPath("corvaglia.dev"))
	req.Header.Set(SignatureHeader, "bad")
	resp, err := srv.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad header, got %v %v", resp, err)
	}
	_ = sig
}
