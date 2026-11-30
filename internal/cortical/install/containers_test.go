package install

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDownloadVerified(t *testing.T) {
	payload := []byte("pretend this is an archive")
	sum := sha512.Sum512(payload)
	good := hex.EncodeToString(sum[:])
	listed := good + "  gvisor.tar.zstd\n"
	body := payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a/gvisor.tar.zstd":
			w.Write(body)
		case "/a/gvisor.tar.zstd.sha512":
			w.Write([]byte(listed))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	dst := filepath.Join(t.TempDir(), "archive")
	url := srv.URL + "/a/gvisor.tar.zstd"

	if err := downloadVerified(ctx, srv.Client(), url, "", dst); err != nil {
		t.Fatalf("good download: %v", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != string(payload) {
		t.Errorf("downloaded %q", got)
	}
	if err := downloadVerified(ctx, srv.Client(), url, strings.ToUpper(good), dst); err != nil {
		t.Errorf("matching pinned checksum: %v", err)
	}
	if err := downloadVerified(ctx, srv.Client(), url, strings.Repeat("0", 128), dst); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("wrong pinned checksum: err = %v", err)
	}
	body = []byte("tampered archive")
	if err := downloadVerified(ctx, srv.Client(), url, "", dst); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("tampered archive: err = %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a tampered download was left on disk")
	}
	body = payload
	listed = "not a checksum\n"
	if err := downloadVerified(ctx, srv.Client(), url, "", dst); err == nil {
		t.Error("a malformed checksum file was accepted")
	}
	if err := downloadVerified(ctx, srv.Client(), srv.URL+"/missing/gvisor.tar.zstd", "", dst); err == nil {
		t.Error("a missing release was accepted")
	}

	listed = good + "  gvisor.tar.zstd\n"
	pinned := sha256.Sum256(payload)
	if err := download(ctx, srv.Client(), url, dst, sha256.New(), hex.EncodeToString(pinned[:])); err != nil {
		t.Errorf("download against a pinned SHA-256: %v", err)
	}
	if err := download(ctx, srv.Client(), url, dst, sha256.New(), strings.Repeat("0", 64)); err == nil {
		t.Error("a download that does not match its pinned SHA-256 was accepted")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a mismatching download was left on disk")
	}
}

func TestPinnedNerdctlChecksums(t *testing.T) {
	for arch, sum := range nerdctlSHA256 {
		if raw, err := hex.DecodeString(sum); err != nil || len(raw) != sha256.Size {
			t.Errorf("%s: pinned checksum is not a SHA-256", arch)
		}
	}
	if _, ok := nerdctlSHA256["amd64"]; !ok {
		t.Error("no pinned checksum for amd64")
	}
}

func TestKeepRouterAdvertisements(t *testing.T) {
	root := t.TempDir()
	values := map[string]string{"all": "1", "default": "1", "lo": "1", "enp1s0": "1", "eth1": "0", "warp0": "2"}
	for iface, v := range values {
		if err := os.MkdirAll(filepath.Join(root, iface), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, iface, "accept_ra"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	conf := filepath.Join(t.TempDir(), "sysctl.conf")
	if err := keepRouterAdvertisements(root, conf); err != nil {
		t.Fatal(err)
	}
	read := func(iface string) string {
		data, _ := os.ReadFile(filepath.Join(root, iface, "accept_ra"))
		return strings.TrimSpace(string(data))
	}
	if read("enp1s0") != "2" {
		t.Error("an interface that takes kernel router advertisements was not protected")
	}
	if read("eth1") != "0" || read("all") != "1" || read("lo") != "1" {
		t.Errorf("untouched interfaces changed: eth1 %s, all %s, lo %s", read("eth1"), read("all"), read("lo"))
	}
	persisted, _ := os.ReadFile(conf)
	if string(persisted) != "net.ipv6.conf.enp1s0.accept_ra = 2\nnet.ipv6.conf.warp0.accept_ra = 2\n" {
		t.Errorf("persisted settings = %q", persisted)
	}

	quietRoot := t.TempDir()
	os.MkdirAll(filepath.Join(quietRoot, "eth0"), 0o755)
	os.WriteFile(filepath.Join(quietRoot, "eth0", "accept_ra"), []byte("0\n"), 0o644)
	untouched := filepath.Join(t.TempDir(), "sysctl.conf")
	if err := keepRouterAdvertisements(quietRoot, untouched); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(untouched); err == nil {
		t.Error("a settings file was written although NetworkManager handles advertisements")
	}
}
