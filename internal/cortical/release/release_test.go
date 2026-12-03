package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	privateText, publicText, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	private, err := ParsePrivateKey(privateText + "\n")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ParsePublicKey(publicText)
	if err != nil {
		t.Fatal(err)
	}
	if PublicOf(private) != publicText {
		t.Fatal("derived public key differs from the generated one")
	}
	return private, public
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testInput(t *testing.T, marker string) Input {
	t.Helper()
	dir := t.TempDir()
	cluster := filepath.Join(dir, "deploy")
	put(t, filepath.Join(cluster, "cluster.txtpb"), "cluster { asn: 64500 } # "+marker+"\n")
	put(t, filepath.Join(cluster, "zones", "example.org.zone"), "zone "+marker+"\n")
	put(t, filepath.Join(cluster, "www", "example.org", "index.html"), "<h1>"+marker+"</h1>")
	put(t, filepath.Join(cluster, "www", "example.org", ".well-known", "security.txt"), "contact")
	put(t, filepath.Join(cluster, "www", "example.org", ".DS_Store"), "junk")
	put(t, filepath.Join(cluster, "www", "example.org", ".git", "config"), "junk")
	put(t, filepath.Join(cluster, "tls", "example.org", "privkey.pem"), "key")
	put(t, filepath.Join(cluster, "mesh.local"), "ewr 192.0.2.1 key\n")
	put(t, filepath.Join(cluster, "nodes.local"), "192.0.2.1 vultr\n")
	put(t, filepath.Join(cluster, "release.key"), "private")
	put(t, filepath.Join(dir, "secrets.local"), "vultr=hunter2\n")
	put(t, filepath.Join(dir, "corticald"), "binary "+marker)
	return Input{ClusterDir: cluster, Secrets: filepath.Join(dir, "secrets.local"), Binary: filepath.Join(dir, "corticald")}
}

func buildRelease(t *testing.T, private ed25519.PrivateKey, version int64, marker string) (bundle, signature string) {
	t.Helper()
	dir := t.TempDir()
	bundle = filepath.Join(dir, "release.tar.gz")
	f, err := os.Create(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := Build(f, testInput(t, marker)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	sum, size, err := HashFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	signature = filepath.Join(dir, "release.sig")
	if err := os.WriteFile(signature, Sign(private, Manifest{Version: version, SHA256: sum, Size: size}), 0o600); err != nil {
		t.Fatal(err)
	}
	return bundle, signature
}

func TestSignAndVerify(t *testing.T) {
	private, public := testKeys(t)
	m := Manifest{Version: 1796054400, SHA256: strings.Repeat("ab", 32), Size: 1234}
	sig := Sign(private, m)
	got, err := Verify(public, sig)
	if err != nil || got != m {
		t.Fatalf("Verify = %+v, %v", got, err)
	}
	_, other := testKeys(t)
	if _, err := Verify(other, sig); err == nil {
		t.Error("a signature verified against the wrong key")
	}
	private2, public2 := testKeys(t)
	sig2 := Sign(private2, m)
	if got, err := VerifyAny([]ed25519.PublicKey{public, public2}, sig); err != nil || got != m {
		t.Fatalf("VerifyAny key1 = %+v, %v", got, err)
	}
	if got, err := VerifyAny([]ed25519.PublicKey{public, public2}, sig2); err != nil || got != m {
		t.Fatalf("VerifyAny key2 = %+v, %v", got, err)
	}
	if _, err := VerifyAny([]ed25519.PublicKey{other}, sig2); err == nil {
		t.Error("VerifyAny accepted signature from untrusted key")
	}
	tamper := map[string][]byte{
		"version bumped":   bytes.Replace(sig, []byte("version 1796054400"), []byte("version 1796054401"), 1),
		"checksum changed": bytes.Replace(sig, []byte("abab"), []byte("cdcd"), 1),
		"size changed":     bytes.Replace(sig, []byte("size 1234"), []byte("size 9999"), 1),
		"extra line":       append(append([]byte(nil), sig...), []byte("note hi\n")...),
		"padded version":   bytes.Replace(sig, []byte("version 1796054400"), []byte("version 01796054400"), 1),
		"no trailing line": bytes.TrimSuffix(sig, []byte("\n")),
		"empty":            nil,
		"oversized":        bytes.Repeat([]byte("x"), MaxSignature+1),
	}
	for name, data := range tamper {
		if _, err := Verify(public, data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildAndExtract(t *testing.T) {
	in := testInput(t, "one")
	var a, b bytes.Buffer
	if err := Build(&a, in); err != nil {
		t.Fatal(err)
	}
	if err := Build(&b, in); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("two builds of the same input differ")
	}
	out := t.TempDir()
	if err := Extract(bytes.NewReader(a.Bytes()), out); err != nil {
		t.Fatal(err)
	}
	modes := map[string]os.FileMode{
		"cluster.txtpb":                            0o644,
		"zones/example.org.zone":                   0o644,
		"www/example.org/index.html":               0o644,
		"www/example.org/.well-known/security.txt": 0o644,
		"tls/example.org/privkey.pem":              0o600,
		"mesh.local":                               0o600,
		"secrets":                                  0o600,
		"corticald":                                0o755,
	}
	for rel, mode := range modes {
		info, err := os.Stat(filepath.Join(out, rel))
		if err != nil {
			t.Errorf("missing %s: %v", rel, err)
			continue
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s has mode %v, want %v", rel, info.Mode().Perm(), mode)
		}
	}
	for _, rel := range []string{"nodes.local", "release.key", "www/example.org/.DS_Store", "www/example.org/.git"} {
		if _, err := os.Stat(filepath.Join(out, rel)); err == nil {
			t.Errorf("%s was shipped", rel)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(out, "secrets")); string(data) != "vultr=hunter2\n" {
		t.Errorf("secrets = %q", data)
	}

	in.Binary = ""
	var noBinary bytes.Buffer
	if err := Build(&noBinary, in); err != nil {
		t.Fatal(err)
	}
	out = t.TempDir()
	if err := Extract(&noBinary, out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "corticald")); err == nil {
		t.Error("a binary appeared without being asked for")
	}
	in.ClusterDir = t.TempDir()
	if err := Build(io.Discard, in); err == nil {
		t.Error("an empty cluster directory was packed")
	}
}

func archive(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		body := []byte("x")
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			body = nil
		}
		h.Size = int64(len(body))
		h.Mode = 0o777
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		tw.Write(body)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestExtractRejectsHostileArchives(t *testing.T) {
	hostile := map[string]tar.Header{
		"parent path":      {Name: "../etc/cron.d/x"},
		"nested parent":    {Name: "www/../../x"},
		"absolute path":    {Name: "/etc/passwd"},
		"unknown top file": {Name: "authorized_keys"},
		"unknown top dir":  {Name: "etc/passwd"},
		"symlink":          {Name: "www/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"},
		"hard link":        {Name: "www/link", Typeflag: tar.TypeLink, Linkname: "secrets"},
		"device":           {Name: "www/dev", Typeflag: tar.TypeChar},
		"directory entry":  {Name: "www/", Typeflag: tar.TypeDir},
		"dot path":         {Name: "./secrets"},
		"backslash":        {Name: "www\\..\\x"},
	}
	for name, header := range hostile {
		dir := t.TempDir()
		if err := Extract(bytes.NewReader(archive(t, header)), dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: wrote %v", name, entries)
		}
	}
	dir := t.TempDir()
	if err := Extract(bytes.NewReader(archive(t, tar.Header{Name: "secrets"}, tar.Header{Name: "secrets"})), dir); err == nil {
		t.Error("a duplicate entry overwrote a file")
	}
	dir = t.TempDir()
	if err := Extract(bytes.NewReader(archive(t, tar.Header{Name: "corticald"})), dir); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(dir, "corticald")); info.Mode().Perm() != 0o755 {
		t.Errorf("mode from the archive was trusted: %v", info.Mode().Perm())
	}
	if err := Extract(strings.NewReader("not gzip"), t.TempDir()); err == nil {
		t.Error("garbage was accepted")
	}
}

type recorder struct {
	calls    []string
	failJoin bool
	failSelf bool
	sawFiles []string
}

func (r *recorder) run(_ context.Context, name string, args ...string) error {
	r.calls = append(r.calls, filepath.Base(name)+" "+strings.Join(args, " "))
	switch args[0] {
	case "join":
		entries, _ := os.ReadDir(args[2])
		for _, e := range entries {
			r.sawFiles = append(r.sawFiles, e.Name())
		}
		if r.failJoin {
			return errors.New("zones are not valid")
		}
	case "selfcheck":
		if r.failSelf {
			return errors.New("warpstack-dnsd.service is not active")
		}
	}
	return nil
}

func testApplier(t *testing.T, public ed25519.PublicKey) (*Applier, *recorder) {
	t.Helper()
	dir := Dir(t.TempDir())
	if err := dir.Prepare(); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	return &Applier{Dir: dir, PublicKey: public, Installed: "/usr/local/bin/corticald", Run: rec.run, Logger: quiet(), Now: func() time.Time { return time.Unix(1796054400, 0) }}, rec
}

func TestApply(t *testing.T) {
	private, public := testKeys(t)
	a, rec := testApplier(t, public)
	ctx := context.Background()
	bundle, sig := buildRelease(t, private, 100, "one")

	m, err := a.Apply(ctx, bundle, sig, true)
	if err != nil || m.Version != 100 {
		t.Fatalf("Apply = %+v, %v", m, err)
	}
	work := a.Dir.Work(100)
	if len(rec.calls) != 2 || rec.calls[0] != "corticald join --bundle "+work || rec.calls[1] != "corticald selfcheck --wait 120s" {
		t.Errorf("ran %q", rec.calls)
	}
	if !strings.Contains(strings.Join(rec.sawFiles, " "), "cluster.txtpb") || !strings.Contains(strings.Join(rec.sawFiles, " "), "secrets") {
		t.Errorf("join saw %v", rec.sawFiles)
	}
	if _, err := os.Stat(work); err == nil {
		t.Error("the unpacked release, secrets included, was left on disk")
	}
	state, _ := a.Dir.Load()
	if state.Version != 100 || !state.Held || !state.Healthy || state.Shareable() {
		t.Errorf("state after a held apply = %+v", state)
	}
	if _, err := VerifyFiles(public, a.Dir.Bundle(), a.Dir.Signature()); err != nil {
		t.Errorf("stored release does not verify: %v", err)
	}
	if state, err = a.Dir.Promote(); err != nil || !state.Shareable() {
		t.Errorf("after promote: %+v, %v", state, err)
	}

	if _, err := a.Apply(ctx, bundle, sig, false); !errors.Is(err, ErrNotNewer) {
		t.Errorf("re-applying the same release: err = %v", err)
	}
	older, olderSig := buildRelease(t, private, 99, "old")
	if _, err := a.Apply(ctx, older, olderSig, false); !errors.Is(err, ErrNotNewer) {
		t.Errorf("rollback to an older release: err = %v", err)
	}

	otherPrivate, _ := testKeys(t)
	forged, forgedSig := buildRelease(t, otherPrivate, 200, "forged")
	rec.calls = nil
	if _, err := a.Apply(ctx, forged, forgedSig, false); err == nil || len(rec.calls) != 0 {
		t.Errorf("a release signed by another key: err = %v, ran %q", err, rec.calls)
	}
	next, nextSig := buildRelease(t, private, 200, "two")
	swapped := filepath.Join(t.TempDir(), "swapped.tar.gz")
	data, _ := os.ReadFile(forged)
	os.WriteFile(swapped, data, 0o600)
	if _, err := a.Apply(ctx, swapped, nextSig, false); err == nil || !strings.Contains(err.Error(), "does not match its signed checksum") {
		t.Errorf("a valid signature over a different bundle: err = %v", err)
	}
	if len(rec.calls) != 0 {
		t.Errorf("ran %q for a rejected release", rec.calls)
	}

	rec.failJoin = true
	if _, err := a.Apply(ctx, next, nextSig, false); err == nil {
		t.Fatal("a failing join was reported as success")
	}
	state, _ = a.Dir.Load()
	if state.Version != 100 || state.FailedVersion != 200 || !state.Shareable() || !strings.Contains(state.Note, "zones are not valid") {
		t.Errorf("state after a failed join = %+v", state)
	}
	rec.failJoin = false

	rec.failSelf = true
	third, thirdSig := buildRelease(t, private, 300, "three")
	if _, err := a.Apply(ctx, third, thirdSig, false); err == nil || !strings.Contains(err.Error(), "applied but unhealthy") {
		t.Errorf("failing self-check: err = %v", err)
	}
	state, _ = a.Dir.Load()
	if state.Version != 300 || state.Healthy || state.Shareable() {
		t.Errorf("state after a failed self-check = %+v", state)
	}
	if _, err := a.Dir.Promote(); err == nil {
		t.Error("an unhealthy release was promoted")
	}
}

func TestApplyPending(t *testing.T) {
	private, public := testKeys(t)
	a, rec := testApplier(t, public)
	ctx := context.Background()
	stage := func(version int64, key ed25519.PrivateKey) {
		t.Helper()
		bundle, sig := buildRelease(t, key, version, "pending")
		if err := copyFile(bundle, a.Dir.PendingBundle(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := copyFile(sig, a.Dir.PendingSig(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleared := func() bool {
		return !fileExists(a.Dir.PendingBundle()) && !fileExists(a.Dir.PendingSig())
	}

	if err := a.ApplyPending(ctx, 0); err != nil || len(rec.calls) != 0 {
		t.Errorf("empty inbox: %v, ran %q", err, rec.calls)
	}
	stage(100, private)
	if err := a.ApplyPending(ctx, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if state, _ := a.Dir.Load(); state.Version != 100 || !state.Shareable() || !cleared() {
		t.Errorf("after pending apply: %+v, inbox cleared %v", state, cleared())
	}

	rec.calls = nil
	stage(100, private)
	if err := a.ApplyPending(ctx, 0); err != nil || len(rec.calls) != 0 || !cleared() {
		t.Errorf("stale pending release: %v, ran %q, cleared %v", err, rec.calls, cleared())
	}
	other, _ := testKeys(t)
	stage(500, other)
	if err := a.ApplyPending(ctx, 0); err == nil || len(rec.calls) != 0 || !cleared() {
		t.Errorf("forged pending release: %v, ran %q, cleared %v", err, rec.calls, cleared())
	}
	stage(600, private)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.ApplyPending(cancelled, time.Hour); err == nil || len(rec.calls) != 0 || !cleared() {
		t.Errorf("cancelled wait: %v, ran %q, cleared %v", err, rec.calls, cleared())
	}
}

type testNode struct {
	name     string
	dir      Dir
	addr     netip.Addr
	port     uint16
	listener net.Listener
	gossip   *Gossip
}

func startNodes(t *testing.T, public ed25519.PublicKey, names ...string) []*testNode {
	t.Helper()
	nodes := make([]*testNode, len(names))
	for i, name := range names {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = &testNode{name: name, dir: Dir(t.TempDir()), addr: netip.MustParseAddr("127.0.0.1"), port: uint16(ln.Addr().(*net.TCPAddr).Port), listener: ln}
		if err := nodes[i].dir.Prepare(); err != nil {
			t.Fatal(err)
		}
	}
	for i, n := range nodes {
		var peers []Peer
		for j, other := range nodes {
			if i != j {
				peers = append(peers, Peer{Name: other.name, Addr: other.addr, Port: other.port})
			}
		}
		cluster := Cluster{Name: n.name, Listen: netip.AddrPortFrom(n.addr, n.port), Peers: peers, PublicKey: public}
		n.gossip = &Gossip{Dir: n.dir, Cluster: func() (Cluster, error) { return cluster, nil }, Round: 50 * time.Millisecond, Fanout: len(names), Logger: quiet(), Client: NewClient()}
		srv := &http.Server{Handler: n.gossip.Handler(n.name)}
		go srv.Serve(n.listener)
		t.Cleanup(func() { srv.Close() })
	}
	return nodes
}

func (n *testNode) install(t *testing.T, bundle, sig string, state State) {
	t.Helper()
	if err := copyFile(bundle, n.dir.Bundle(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(sig, n.dir.Signature(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.dir.Save(state); err != nil {
		t.Fatal(err)
	}
}

func (n *testNode) pending(public ed25519.PublicKey) (int64, bool) {
	m, err := VerifyFiles(public, n.dir.PendingBundle(), n.dir.PendingSig())
	return m.Version, err == nil
}

func (n *testNode) acceptPending(t *testing.T, public ed25519.PublicKey) {
	t.Helper()
	m, err := VerifyFiles(public, n.dir.PendingBundle(), n.dir.PendingSig())
	if err != nil {
		t.Fatal(err)
	}
	n.install(t, n.dir.PendingBundle(), n.dir.PendingSig(), State{Version: m.Version, SHA256: m.SHA256, Size: m.Size, Healthy: true})
	os.Remove(n.dir.PendingBundle())
	os.Remove(n.dir.PendingSig())
}

func TestGossipSpreadsOnlyGoodReleases(t *testing.T) {
	private, public := testKeys(t)
	nodes := startNodes(t, public, "ewr", "fra", "syd")
	ewr, fra, syd := nodes[0], nodes[1], nodes[2]
	ctx := context.Background()
	bundle, sig := buildRelease(t, private, 100, "one")

	ewr.install(t, bundle, sig, State{Version: 100, Healthy: true, Held: true})
	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fra.pending(public); ok {
		t.Fatal("a held release was pulled before it was promoted")
	}
	resp, err := http.Get(url(ewr.addr, ewr.gossip.mustPort(), bundlePath))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("a held bundle is downloadable: %s", resp.Status)
	}

	if _, err := ewr.dir.Promote(); err != nil {
		t.Fatal(err)
	}
	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok := fra.pending(public); !ok || v != 100 {
		t.Fatalf("promoted release not pulled: version %d, ok %v", v, ok)
	}
	if info, _ := os.Stat(fra.dir.PendingBundle()); info.Mode().Perm() != 0o600 {
		t.Errorf("pending bundle mode = %v", info.Mode().Perm())
	}
	fra.acceptPending(t, public)

	ewr.dir.Save(State{Version: 100, Healthy: false, Note: "down"})
	if err := syd.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok := syd.pending(public); !ok || v != 100 {
		t.Fatalf("release did not spread through a second node: version %d, ok %v", v, ok)
	}
	syd.acceptPending(t, public)

	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fra.pending(public); ok {
		t.Error("a node pulled a release it already has")
	}

	next, nextSig := buildRelease(t, private, 200, "two")
	ewr.install(t, next, nextSig, State{Version: 200, Healthy: false, Note: "self-check failed"})
	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fra.pending(public); ok {
		t.Error("a release was pulled from a node where it is unhealthy")
	}
	ewr.dir.Save(State{Version: 200, Healthy: true})
	state, _ := fra.dir.Load()
	state.FailedVersion = 200
	fra.dir.Save(state)
	if err := fra.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := fra.pending(public); ok {
		t.Error("a release that already failed here was pulled again")
	}
	if err := syd.gossip.RoundOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok := syd.pending(public); !ok || v != 200 {
		t.Errorf("newer release not pulled: version %d, ok %v", v, ok)
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := uint16(closed.Addr().(*net.TCPAddr).Port)
	closed.Close()
	statuses := Collect(ctx, NewClient(), []Peer{{"ewr", ewr.addr, ewr.port}, {"fra", fra.addr, fra.port}, {"gone", ewr.addr, gone}}, 1)
	if statuses[0].Info.Version != 200 || statuses[0].Info.Name != "ewr" || statuses[1].Info.Version != 100 || statuses[2].Err == nil {
		t.Errorf("statuses = %+v", statuses)
	}
}

func (g *Gossip) mustPort() uint16 {
	c, _ := g.Cluster()
	return c.Listen.Port()
}

func TestGossipRejectsBadPeers(t *testing.T) {
	private, public := testKeys(t)
	ctx := context.Background()

	t.Run("forged signature", func(t *testing.T) {
		nodes := startNodes(t, public, "evil", "fra")
		forger, _ := testKeys(t)
		bundle, sig := buildRelease(t, forger, 900, "forged")
		nodes[0].install(t, bundle, sig, State{Version: 900, Healthy: true})
		if err := nodes[1].gossip.RoundOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if fileExists(nodes[1].dir.PendingSig()) || fileExists(nodes[1].dir.PendingBundle()) {
			t.Error("a release signed by another key reached the inbox")
		}
	})
	t.Run("swapped bundle", func(t *testing.T) {
		nodes := startNodes(t, public, "evil", "fra")
		_, sig := buildRelease(t, private, 900, "real")
		forger, _ := testKeys(t)
		other, _ := buildRelease(t, forger, 900, "malicious")
		nodes[0].install(t, other, sig, State{Version: 900, Healthy: true})
		if err := nodes[1].gossip.RoundOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if fileExists(nodes[1].dir.PendingSig()) || fileExists(nodes[1].dir.PendingBundle()) {
			t.Error("a bundle that does not match its signature reached the inbox")
		}
		if entries, _ := os.ReadDir(nodes[1].dir.Inbox()); len(entries) != 0 {
			t.Errorf("partial download left behind: %v", entries)
		}
	})
	t.Run("replayed old release", func(t *testing.T) {
		nodes := startNodes(t, public, "evil", "fra")
		old, oldSig := buildRelease(t, private, 50, "old")
		nodes[0].install(t, old, oldSig, State{Version: 999, Healthy: true})
		current, currentSig := buildRelease(t, private, 100, "current")
		nodes[1].install(t, current, currentSig, State{Version: 100, Healthy: true})
		if err := nodes[1].gossip.RoundOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if fileExists(nodes[1].dir.PendingSig()) {
			t.Error("an old signed release advertised under a higher version reached the inbox")
		}
	})
	t.Run("apply in progress", func(t *testing.T) {
		nodes := startNodes(t, public, "ewr", "fra")
		bundle, sig := buildRelease(t, private, 100, "one")
		nodes[0].install(t, bundle, sig, State{Version: 100, Healthy: true})
		os.WriteFile(nodes[1].dir.PendingSig(), []byte("busy"), 0o600)
		if err := nodes[1].gossip.RoundOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if fileExists(nodes[1].dir.PendingBundle()) {
			t.Error("a second release was fetched while one is pending")
		}
	})
}

func TestGossipRunConverges(t *testing.T) {
	private, public := testKeys(t)
	nodes := startNodes(t, public, "ewr", "fra", "syd", "gru")
	for _, n := range nodes {
		n.gossip.Fanout = 1
	}
	bundle, sig := buildRelease(t, private, 100, "one")
	nodes[0].install(t, bundle, sig, State{Version: 100, Healthy: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deadline := time.Now().Add(10 * time.Second)
	for {
		done := 0
		for _, n := range nodes {
			if _, ok := n.pending(public); ok {
				n.acceptPending(t, public)
			}
			if state, _ := n.dir.Load(); state.Version == 100 {
				done++
			}
			if err := n.gossip.RoundOnce(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if done == len(nodes) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d nodes converged", done, len(nodes))
		}
	}
}
