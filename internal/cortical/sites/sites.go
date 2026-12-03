// Package sites implements signed, least-privilege static site deployments
// from external repositories or CI pipelines. Each site is scoped to a single
// hostname and authorized by one or more Ed25519 public keys configured in
// cluster.txtpb. Bundles are verified before writing to disk, staged for
// atomic swap into /var/lib/warpstack/www/<host>, and gossiped across the
// WireGuard mesh.
package sites

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	magic           = "warpstack-site 1"
	MaxSignature    = 4096
	MaxBundle       = 64 << 20  // 64 MiB compressed
	maxUncompressed = 256 << 20 // 256 MiB total extracted
	maxSingleFile   = 32 << 20  // 32 MiB per file
	maxFiles        = 20000
	DeployPath      = "/v1/site"
	SignatureHeader = "X-Warpstack-Site-Signature"
)

// forbiddenControlFiles cannot be shipped by an external site bundle because
// warpstack-httpd interprets them as server-side routing/proxy directives.
var forbiddenControlFiles = map[string]bool{
	"_proxy":    true,
	"_redirect": true,
	"_stats":    true,
	"_deploy":   true,
}

// Manifest is the signed metadata header for a single site bundle.
type Manifest struct {
	Host    string `json:"host"`
	Version int64  `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// Info summarizes a site's currently active version for gossip exchange.
type Info struct {
	Host    string `json:"host"`
	Version int64  `json:"version"`
	SHA256  string `json:"sha256,omitempty"`
}

func (m Manifest) body() string {
	return fmt.Sprintf("%s\nhost %s\nversion %d\nsha256 %s\nsize %d\n",
		magic, m.Host, m.Version, m.SHA256, m.Size)
}

// ValidHost checks that host is a safe lowercase DNS hostname suitable as a
// single directory component.
func ValidHost(host string) bool {
	if host == "" || len(host) > 253 || host != strings.ToLower(host) {
		return false
	}
	if strings.ContainsAny(host, "/\\ \t\r\n") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Sign signs a Manifest with a site-scoped Ed25519 private key.
func Sign(private ed25519.PrivateKey, m Manifest) []byte {
	body := m.body()
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(body)))
	return []byte(body + "signature " + sig + "\n")
}

func field(line, name string) (string, error) {
	v, ok := strings.CutPrefix(line, name+" ")
	if !ok || v == "" {
		return "", fmt.Errorf("site signature: missing %s", name)
	}
	return v, nil
}

// ParseManifest parses a signed manifest without verifying its signature.
func ParseManifest(data []byte) (m Manifest, body string, sig []byte, err error) {
	if len(data) > MaxSignature {
		return Manifest{}, "", nil, errors.New("site signature is too large")
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 7 || lines[6] != "" || lines[0] != magic {
		return Manifest{}, "", nil, errors.New("site signature is malformed")
	}
	if m.Host, err = field(lines[1], "host"); err != nil || !ValidHost(m.Host) {
		return Manifest{}, "", nil, errors.New("site signature: bad host")
	}
	vs, err := field(lines[2], "version")
	if err != nil {
		return Manifest{}, "", nil, err
	}
	if m.Version, err = strconv.ParseInt(vs, 10, 64); err != nil || m.Version <= 0 {
		return Manifest{}, "", nil, errors.New("site signature: bad version")
	}
	if m.SHA256, err = field(lines[3], "sha256"); err != nil {
		return Manifest{}, "", nil, err
	}
	if raw, err := hex.DecodeString(m.SHA256); err != nil || len(raw) != sha256.Size {
		return Manifest{}, "", nil, errors.New("site signature: bad sha256")
	}
	ss, err := field(lines[4], "size")
	if err != nil {
		return Manifest{}, "", nil, err
	}
	if m.Size, err = strconv.ParseInt(ss, 10, 64); err != nil || m.Size <= 0 || m.Size > MaxBundle {
		return Manifest{}, "", nil, errors.New("site signature: bad size")
	}
	sigB64, err := field(lines[5], "signature")
	if err != nil {
		return Manifest{}, "", nil, err
	}
	sig, err = base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Manifest{}, "", nil, errors.New("site signature: bad signature encoding")
	}
	return m, m.body(), sig, nil
}

// VerifyAny verifies a signed site manifest against any of keys.
func VerifyAny(keys []ed25519.PublicKey, data []byte) (Manifest, error) {
	if len(keys) == 0 {
		return Manifest{}, errors.New("site signature: no trusted public keys configured")
	}
	m, body, sig, err := ParseManifest(data)
	if err != nil {
		return Manifest{}, err
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, []byte(body), sig) {
			return m, nil
		}
	}
	return Manifest{}, errors.New("site signature does not verify")
}

// Pack archives dir into a deterministic .tar.gz at outPath and signs it.
func Pack(dir, outPath, host string, version int64, priv ed25519.PrivateKey) (Manifest, []byte, error) {
	if !ValidHost(host) {
		return Manifest{}, nil, fmt.Errorf("invalid host %q", host)
	}
	if version <= 0 {
		version = time.Now().Unix()
	}
	var paths []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if forbiddenControlFiles[slash] || forbiddenControlFiles[path.Base(slash)] && !strings.Contains(slash, "/") {
			return fmt.Errorf("site bundle may not contain control file %q", slash)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("site bundle may not contain symlink %q", slash)
		}
		if d.IsDir() || d.Type().IsRegular() {
			paths = append(paths, rel)
			return nil
		}
		return fmt.Errorf("site bundle may not contain special file %q", slash)
	})
	if err != nil {
		return Manifest{}, nil, err
	}
	slices.Sort(paths)

	tmp := outPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return Manifest{}, nil, err
	}
	defer os.Remove(tmp)

	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)

	for _, rel := range paths {
		full := filepath.Join(dir, rel)
		info, err := os.Lstat(full)
		if err != nil {
			f.Close()
			return Manifest{}, nil, err
		}
		hdr := &tar.Header{
			Name:    filepath.ToSlash(rel),
			ModTime: time.Unix(0, 0),
			Format:  tar.FormatPAX,
		}
		if info.IsDir() {
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = 0o755
			if err := tw.WriteHeader(hdr); err != nil {
				f.Close()
				return Manifest{}, nil, err
			}
			continue
		}
		hdr.Typeflag = tar.TypeReg
		hdr.Mode = 0o644
		hdr.Size = info.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return Manifest{}, nil, err
		}
		src, err := os.Open(full)
		if err != nil {
			f.Close()
			return Manifest{}, nil, err
		}
		_, copyErr := io.Copy(tw, src)
		src.Close()
		if copyErr != nil {
			f.Close()
			return Manifest{}, nil, copyErr
		}
	}
	if err := tw.Close(); err != nil {
		f.Close()
		return Manifest{}, nil, err
	}
	if err := gz.Close(); err != nil {
		f.Close()
		return Manifest{}, nil, err
	}
	if err := f.Close(); err != nil {
		return Manifest{}, nil, err
	}
	if cw.n > MaxBundle {
		return Manifest{}, nil, fmt.Errorf("site bundle is %d bytes, over limit %d", cw.n, MaxBundle)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		return Manifest{}, nil, err
	}
	m := Manifest{
		Host:    host,
		Version: version,
		SHA256:  hex.EncodeToString(h.Sum(nil)),
		Size:    cw.n,
	}
	return m, Sign(priv, m), nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Unpack extracts a verified site .tar.gz into destDir, enforcing strict path,
// file type, size, and control-file restrictions.
func Unpack(bundlePath, destDir string) error {
	f, err := os.Open(bundlePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	var totalBytes int64
	var files int
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		files++
		if files > maxFiles {
			return fmt.Errorf("site bundle exceeds %d entries", maxFiles)
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if clean == "." || clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			return fmt.Errorf("unsafe path %q in site bundle", hdr.Name)
		}
		if !strings.Contains(clean, "/") && forbiddenControlFiles[clean] {
			return fmt.Errorf("forbidden control file %q in site bundle", clean)
		}
		target := filepath.Join(destDir, filepath.FromSlash(clean))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > maxSingleFile {
				return fmt.Errorf("file %q size %d exceeds limit", clean, hdr.Size)
			}
			totalBytes += hdr.Size
			if totalBytes > maxUncompressed {
				return fmt.Errorf("site bundle exceeds uncompressed limit %d", maxUncompressed)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, hdr.Size+1))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n != hdr.Size {
				return fmt.Errorf("file %q truncated", clean)
			}
		default:
			return fmt.Errorf("disallowed entry type %d for %q in site bundle", hdr.Typeflag, clean)
		}
	}
	return nil
}

// Store manages staged and active signed site bundles on a node.
type Store struct {
	WebDir     string
	ReleaseDir string
	Keys       func(host string) []ed25519.PublicKey
	Hosts      func() []string
}

func (s *Store) sitesDir() string   { return filepath.Join(s.ReleaseDir, "sites") }
func (s *Store) stagingDir() string { return filepath.Join(s.ReleaseDir, "sites-staging") }
func (s *Store) readyPath() string  { return filepath.Join(s.ReleaseDir, "inbox", "sites.ready") }

// BundlePath returns the active signed bundle path for host.
func (s *Store) BundlePath(host string) string {
	return filepath.Join(s.sitesDir(), host, "current.tar.gz")
}

// SigPath returns the active signed manifest path for host.
func (s *Store) SigPath(host string) string {
	return filepath.Join(s.sitesDir(), host, "current.sig")
}

// KeysFor returns the authorized Ed25519 public keys for host.
func (s *Store) KeysFor(host string) []ed25519.PublicKey {
	if s.Keys == nil || !ValidHost(host) {
		return nil
	}
	return s.Keys(host)
}

// CurrentManifest returns the currently active manifest for host, if any.
func (s *Store) CurrentManifest(host string) (Manifest, bool) {
	if !ValidHost(host) {
		return Manifest{}, false
	}
	data, err := os.ReadFile(s.SigPath(host))
	if err != nil {
		return Manifest{}, false
	}
	m, _, _, err := ParseManifest(data)
	if err != nil || m.Host != host {
		return Manifest{}, false
	}
	return m, true
}

// List returns the active Info for all configured external sites.
func (s *Store) List() ([]Info, error) {
	if s.Hosts == nil {
		return nil, nil
	}
	var out []Info
	for _, host := range s.Hosts() {
		if !ValidHost(host) {
			continue
		}
		info := Info{Host: host}
		if m, ok := s.CurrentManifest(host); ok {
			info.Version = m.Version
			info.SHA256 = m.SHA256
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(a.Host, b.Host) })
	return out, nil
}

// StageFromReader verifies sig against host's configured keys (and checks
// version > current), streams and verifies the bundle's exact size and SHA-256
// into sites-staging, and signals the privileged apply unit.
func (s *Store) StageFromReader(host string, sig []byte, r io.Reader) (Manifest, error) {
	if !ValidHost(host) {
		return Manifest{}, fmt.Errorf("invalid host %q", host)
	}
	keys := s.KeysFor(host)
	m, err := VerifyAny(keys, sig)
	if err != nil {
		return Manifest{}, err
	}
	if m.Host != host {
		return Manifest{}, fmt.Errorf("signature host %q does not match %q", m.Host, host)
	}
	if cur, ok := s.CurrentManifest(host); ok && m.Version <= cur.Version {
		return Manifest{}, fmt.Errorf("site %s version %d is not newer than %d", host, m.Version, cur.Version)
	}
	if err := os.MkdirAll(s.stagingDir(), 0o755); err != nil {
		return Manifest{}, err
	}
	part, err := os.CreateTemp(s.stagingDir(), "."+host+"-*.part")
	if err != nil {
		return Manifest{}, err
	}
	partName := part.Name()
	defer os.Remove(partName)

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(part, h), io.LimitReader(r, m.Size+1))
	closeErr := part.Close()
	if copyErr != nil {
		return Manifest{}, copyErr
	}
	if closeErr != nil {
		return Manifest{}, closeErr
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return Manifest{}, fmt.Errorf("site %s bundle does not match signed size/sha256", host)
	}
	stagedBundle := filepath.Join(s.stagingDir(), host+".tar.gz")
	stagedSig := filepath.Join(s.stagingDir(), host+".sig")
	if err := os.Rename(partName, stagedBundle); err != nil {
		return Manifest{}, err
	}
	if err := writeAtomic(stagedSig, sig, 0o644); err != nil {
		os.Remove(stagedBundle)
		return Manifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(s.readyPath()), 0o755); err != nil {
		return Manifest{}, err
	}
	if err := writeAtomic(s.readyPath(), []byte(host+"\n"), 0o644); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ApplyStaged verifies and atomically installs all staged site bundles into
// WebDir and publishes them to ReleaseDir/sites/<host> for gossip.
func (s *Store) ApplyStaged() ([]string, error) {
	_ = os.Remove(s.readyPath())
	entries, err := os.ReadDir(s.stagingDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var applied []string
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sig") {
			continue
		}
		host := strings.TrimSuffix(name, ".sig")
		sigPath := filepath.Join(s.stagingDir(), name)
		bundlePath := filepath.Join(s.stagingDir(), host+".tar.gz")
		if err := s.applyOne(host, bundlePath, sigPath); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", host, err))
		} else {
			applied = append(applied, host)
		}
		_ = os.Remove(sigPath)
		_ = os.Remove(bundlePath)
	}
	return applied, errors.Join(errs...)
}

func (s *Store) applyOne(host, bundlePath, sigPath string) error {
	if !ValidHost(host) {
		return fmt.Errorf("invalid host %q", host)
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return err
	}
	m, err := VerifyAny(s.KeysFor(host), sig)
	if err != nil {
		return err
	}
	if m.Host != host {
		return fmt.Errorf("manifest host %q != %q", m.Host, host)
	}
	if cur, ok := s.CurrentManifest(host); ok && m.Version <= cur.Version {
		return nil
	}
	if err := verifyFile(bundlePath, m); err != nil {
		return err
	}

	if err := os.MkdirAll(s.WebDir, 0o755); err != nil {
		return err
	}
	target := filepath.Join(s.WebDir, host)
	next := target + ".new"
	prev := target + ".old"
	_ = os.RemoveAll(next)
	_ = os.RemoveAll(prev)
	if err := Unpack(bundlePath, next); err != nil {
		_ = os.RemoveAll(next)
		return err
	}
	hadOld := false
	if _, err := os.Stat(target); err == nil {
		if err := os.Rename(target, prev); err != nil {
			_ = os.RemoveAll(next)
			return err
		}
		hadOld = true
	}
	if err := os.Rename(next, target); err != nil {
		if hadOld {
			_ = os.Rename(prev, target)
		}
		_ = os.RemoveAll(next)
		return err
	}
	_ = os.RemoveAll(prev)

	// Persist verified bundle + sig for gossipd to share with peers.
	activeDir := filepath.Join(s.sitesDir(), host)
	if err := os.MkdirAll(activeDir, 0o755); err != nil {
		return err
	}
	if err := copyFileAtomic(bundlePath, s.BundlePath(host), 0o644); err != nil {
		return err
	}
	if err := writeAtomic(s.SigPath(host), sig, 0o644); err != nil {
		return err
	}
	return nil
}

// DeployHandler returns an http.Handler for POST /v1/site that verifies the
// Ed25519 signature header BEFORE reading the request body, then stages the
// bundle for local apply and mesh gossip.
func (s *Store) DeployHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DeployPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rawHdr := strings.TrimSpace(r.Header.Get(SignatureHeader))
		if rawHdr == "" {
			http.Error(w, "missing signature header", http.StatusUnauthorized)
			return
		}
		sig, err := base64.StdEncoding.DecodeString(rawHdr)
		if err != nil || len(sig) > MaxSignature {
			http.Error(w, "invalid signature header", http.StatusBadRequest)
			return
		}
		m, _, _, err := ParseManifest(sig)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, err := VerifyAny(s.KeysFor(m.Host), sig); err != nil {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		if cur, ok := s.CurrentManifest(m.Host); ok && m.Version <= cur.Version {
			http.Error(w, fmt.Sprintf("version %d is not newer than %d", m.Version, cur.Version), http.StatusConflict)
			return
		}
		staged, err := s.StageFromReader(m.Host, sig, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(staged)
	})
}

// Push packs dir, signs it with priv, and uploads it to endpoint (e.g.
// https://deploy.corvaglianetworks.com).
func Push(ctx context.Context, client *http.Client, endpoint, host, dir string, priv ed25519.PrivateKey) (Manifest, error) {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	tmp, err := os.CreateTemp("", "warpstack-site-*.tar.gz")
	if err != nil {
		return Manifest{}, err
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	m, sig, err := Pack(dir, tmpPath, host, time.Now().Unix(), priv)
	if err != nil {
		return Manifest{}, err
	}
	f, err := os.Open(tmpPath)
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()

	u := strings.TrimRight(endpoint, "/") + DeployPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, f)
	if err != nil {
		return Manifest{}, err
	}
	req.ContentLength = m.Size
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set(SignatureHeader, base64.StdEncoding.EncodeToString(sig))

	resp, err := client.Do(req)
	if err != nil {
		return Manifest{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return Manifest{}, fmt.Errorf("deploy endpoint answered %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return m, nil
}

func verifyFile(path string, m Manifest) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, m.Size+1))
	if err != nil {
		return err
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("bundle does not match signed size/sha256")
	}
	return nil
}

func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func copyFileAtomic(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		os.Remove(tmp)
		return closeErr
	}
	return os.Rename(tmp, dst)
}

// SameBytes checks whether two manifests refer to identical content.
func SameBytes(a, b []byte) bool { return bytes.Equal(a, b) }
