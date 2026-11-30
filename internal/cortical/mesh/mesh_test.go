package mesh

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func quiet() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testKey(t *testing.T, seed byte) (private, public string) {
	t.Helper()
	b := make([]byte, keySize)
	for i := range b {
		b[i] = seed + byte(i)
	}
	private = base64.StdEncoding.EncodeToString(b)
	public, err := PublicKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func TestPublicKeyMatchesRFC7748(t *testing.T) {
	private, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := PublicKey(base64.StdEncoding.EncodeToString(private))
	if err != nil {
		t.Fatal(err)
	}
	if got != base64.StdEncoding.EncodeToString(want) {
		t.Errorf("public key = %s", got)
	}
	for _, bad := range []string{"", "not base64", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := PublicKey(bad); err == nil {
			t.Errorf("PublicKey(%q) succeeded", bad)
		}
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mesh.key")
	private, public, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v, want 0600", info.Mode().Perm())
	}
	again, againPublic, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if again != private || againPublic != public {
		t.Error("a second call generated a different key")
	}
	if derived, _ := PublicKey(private); derived != public {
		t.Error("returned public key does not match the private key")
	}
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(path); err == nil {
		t.Error("a corrupt key file was accepted")
	}
	if data, _ := os.ReadFile(path); string(data) != "garbage\n" {
		t.Error("a corrupt key file was overwritten")
	}
}

func TestParseInventory(t *testing.T) {
	_, a := testKey(t, 1)
	_, b := testKey(t, 2)
	members, err := ParseInventory([]byte("# nodes\newr 192.0.2.1 " + a + "\n\n  fra 192.0.2.2 " + b + "  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 || members[0].Name != "ewr" || members[1].Endpoint != netip.MustParseAddr("192.0.2.2") || members[1].PublicKey != b {
		t.Errorf("members = %+v", members)
	}
	bad := map[string]string{
		"two fields":         "ewr 192.0.2.1\n",
		"ipv6 endpoint":      "ewr 2001:db8::1 " + a + "\n",
		"bad key":            "ewr 192.0.2.1 AAAA\n",
		"bad name":           "EWR! 192.0.2.1 " + a + "\n",
		"duplicate name":     "ewr 192.0.2.1 " + a + "\newr 192.0.2.2 " + b + "\n",
		"duplicate key":      "ewr 192.0.2.1 " + a + "\nfra 192.0.2.2 " + a + "\n",
		"duplicate endpoint": "ewr 192.0.2.1 " + a + "\nfra 192.0.2.1 " + b + "\n",
	}
	for name, text := range bad {
		if _, err := ParseInventory([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func testMesh(t *testing.T) (private string, cfg *warpstackv1.Mesh, members []Member) {
	t.Helper()
	private, self := testKey(t, 1)
	_, fra := testKey(t, 2)
	_, syd := testKey(t, 3)
	cfg = &warpstackv1.Mesh{}
	cfg.SetPrefix("2001:db8:f::/48")
	members = []Member{
		{Name: "syd", Endpoint: netip.MustParseAddr("192.0.2.3"), PublicKey: syd},
		{Name: "ewr", Endpoint: netip.MustParseAddr("192.0.2.1"), PublicKey: self},
		{Name: "fra", Endpoint: netip.MustParseAddr("192.0.2.2"), PublicKey: fra},
	}
	return private, cfg, members
}

func TestPlan(t *testing.T) {
	private, cfg, members := testMesh(t)
	self, _ := PublicKey(private)
	m, err := Plan(cfg, "ewr", self, members)
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("2001:db8:f::/64")
	addr := netip.MustParseAddr(m.GetAddress())
	if !prefix.Contains(addr) || addr == prefix.Addr() {
		t.Errorf("address %s is not a host in %s", addr, prefix)
	}
	if again, _ := Address(netip.MustParsePrefix("2001:db8:f::/48"), self); again != addr {
		t.Errorf("address is not stable: %s then %s", addr, again)
	}
	if m.GetPort() != DefaultPort || m.GetPrefix() != "2001:db8:f::/48" {
		t.Errorf("port %d prefix %s", m.GetPort(), m.GetPrefix())
	}
	if len(m.GetPeers()) != 2 || m.GetPeers()[0].GetName() != "fra" || m.GetPeers()[1].GetName() != "syd" {
		t.Fatalf("peers = %v", m.GetPeers())
	}
	seen := map[string]bool{m.GetAddress(): true}
	for _, p := range m.GetPeers() {
		if seen[p.GetAddress()] || !prefix.Contains(netip.MustParseAddr(p.GetAddress())) {
			t.Errorf("peer %s has address %s", p.GetName(), p.GetAddress())
		}
		seen[p.GetAddress()] = true
	}

	_, rebuilt := testKey(t, 9)
	m, err = Plan(cfg, "ewr", rebuilt, members)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.GetPeers()) != 2 {
		t.Errorf("a node with a new key kept its own stale entry as a peer: %v", m.GetPeers())
	}
	m, err = Plan(cfg, "lon", rebuilt, nil)
	if err != nil || len(m.GetPeers()) != 0 || m.GetAddress() == "" {
		t.Errorf("plan without an inventory: %v, %v", m, err)
	}
	cfg.SetPort(4000)
	if m, _ := Plan(cfg, "ewr", self, members); m.GetPort() != 4000 {
		t.Errorf("port = %d, want 4000", m.GetPort())
	}
}

func TestRender(t *testing.T) {
	private, cfg, members := testMesh(t)
	self, _ := PublicKey(private)
	m, _ := Plan(cfg, "ewr", self, members)
	conf := Render(private, m)
	if !strings.HasPrefix(conf, "[Interface]\nPrivateKey = "+private+"\nListenPort = 51820\n") {
		t.Errorf("interface section:\n%s", conf)
	}
	if strings.Count(conf, "[Peer]") != 2 || strings.Contains(conf, self) {
		t.Errorf("peer sections:\n%s", conf)
	}
	for _, p := range m.GetPeers() {
		want := "PublicKey = " + p.GetPublicKey() + "\nEndpoint = " + p.GetEndpoint() + ":51820\nAllowedIPs = " + p.GetAddress() + "/128\nPersistentKeepalive = 25\n"
		if !strings.Contains(conf, want) {
			t.Errorf("missing peer block for %s:\n%s", p.GetName(), conf)
		}
	}
	reversed := &warpstackv1.NodeMesh{}
	reversed.SetPort(m.GetPort())
	reversed.SetPeers([]*warpstackv1.MeshPeer{m.GetPeers()[1], m.GetPeers()[0]})
	if Render(private, reversed) != conf {
		t.Error("rendering depends on peer order")
	}
}

type call struct {
	stdin string
	argv  string
}

type fakeHost struct {
	calls  []call
	exists bool
	show   string
	fail   string
}

func (f *fakeHost) run(_ context.Context, stdin string, name string, args ...string) ([]byte, error) {
	argv := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call{stdin, argv})
	if f.fail != "" && strings.HasPrefix(argv, f.fail) {
		return nil, errors.New("boom")
	}
	switch {
	case strings.HasPrefix(argv, "ip -j addr show"):
		if !f.exists {
			return nil, errors.New("Device \"warp0\" does not exist.")
		}
		return []byte(f.show), nil
	case strings.HasPrefix(argv, "ip link add"):
		f.exists = true
	case strings.HasPrefix(argv, "ip link del"):
		f.exists = false
	}
	return nil, nil
}

func (f *fakeHost) argv() []string {
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.argv
	}
	return out
}

func testManager(t *testing.T) (*Manager, *fakeHost, *warpstackv1.NodeMesh, *bool) {
	t.Helper()
	private, cfg, members := testMesh(t)
	self, _ := PublicKey(private)
	want, err := Plan(cfg, "ewr", self, members)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "mesh.key")
	if err := os.WriteFile(keyPath, []byte(private+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled := true
	host := &fakeHost{}
	m := New(Device, keyPath, func() (*warpstackv1.NodeMesh, error) {
		if !enabled {
			return nil, nil
		}
		return want, nil
	}, time.Second, quiet())
	m.run = host.run
	return m, host, want, &enabled
}

func TestSyncCreatesAndConverges(t *testing.T) {
	m, host, want, enabled := testManager(t)
	ctx := context.Background()
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{
		"ip -j addr show dev warp0",
		"ip link add dev warp0 type wireguard",
		"wg syncconf warp0 /dev/stdin",
		"ip addr add " + want.GetAddress() + "/64 dev warp0",
		"ip link set dev warp0 up",
		"ip -6 route replace unreachable 2001:db8:f::/48 metric 4096",
	}
	if got := host.argv(); strings.Join(got, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("first sync ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantCalls, "\n"))
	}
	if conf := host.calls[2].stdin; !strings.Contains(conf, "[Interface]") || strings.Count(conf, "[Peer]") != 2 {
		t.Errorf("syncconf input:\n%s", conf)
	}

	host.calls = nil
	host.show = `[{"flags":["POINTOPOINT","NOARP","UP","LOWER_UP"],"addr_info":[{"family":"inet6","local":"` + want.GetAddress() + `","prefixlen":64,"scope":"global"}]}]`
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := host.argv(); len(got) != 1 {
		t.Errorf("a converged sync ran %v", got)
	}

	host.calls = nil
	want.SetPeers(want.GetPeers()[:1])
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := host.argv(); len(got) != 2 || got[1] != "wg syncconf warp0 /dev/stdin" || strings.Count(host.calls[1].stdin, "[Peer]") != 1 {
		t.Errorf("after a peer change sync ran %v", got)
	}

	host.calls = nil
	host.show = `[{"flags":["POINTOPOINT","NOARP"],"addr_info":[{"family":"inet6","local":"2001:db8:f::dead","prefixlen":64},{"family":"inet6","local":"fe80::1","prefixlen":64}]}]`
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	wantCalls = []string{
		"ip -j addr show dev warp0",
		"ip addr del 2001:db8:f::dead/64 dev warp0",
		"ip addr add " + want.GetAddress() + "/64 dev warp0",
		"ip link set dev warp0 up",
	}
	if got := host.argv(); strings.Join(got, "\n") != strings.Join(wantCalls, "\n") {
		t.Errorf("repair sync ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantCalls, "\n"))
	}

	host.calls = nil
	*enabled = false
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := host.argv(); len(got) != 2 || got[1] != "ip link del dev warp0" {
		t.Errorf("disabling the mesh ran %v", got)
	}
	host.calls = nil
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := host.argv(); len(got) != 1 {
		t.Errorf("a disabled mesh with no device ran %v", got)
	}
}

func TestSyncRetriesAfterFailure(t *testing.T) {
	m, host, _, _ := testManager(t)
	ctx := context.Background()
	host.fail = "wg syncconf"
	if err := m.Sync(ctx); err == nil {
		t.Fatal("Sync succeeded although wg failed")
	}
	host.fail = ""
	host.calls = nil
	host.show = `[{"flags":["POINTOPOINT","NOARP"],"addr_info":[]}]`
	if err := m.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(host.argv(), "\n")
	for _, want := range []string{"wg syncconf warp0 /dev/stdin", "ip link set dev warp0 up", "ip -6 route replace unreachable"} {
		if !strings.Contains(got, want) {
			t.Errorf("retry did not run %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ip link add") {
		t.Errorf("retry created the device again:\n%s", got)
	}
}

func TestSyncNeedsTheKey(t *testing.T) {
	m, host, _, _ := testManager(t)
	if err := os.Remove(m.keyPath); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(context.Background()); err == nil {
		t.Fatal("Sync succeeded without a key")
	}
	for _, c := range host.argv() {
		if strings.HasPrefix(c, "ip link add") || strings.HasPrefix(c, "wg ") {
			t.Errorf("ran %q without a key", c)
		}
	}
}

func TestCheck(t *testing.T) {
	private, cfg, members := testMesh(t)
	self, _ := PublicKey(private)
	m, _ := Plan(cfg, "ewr", self, members)
	fra, syd := m.GetPeers()[0], m.GetPeers()[1]
	now := time.Unix(1796054400, 0)
	dump := func(fraShake, sydShake string) string {
		return private + "\t" + self + "\t51820\toff\n" +
			fra.GetPublicKey() + "\t(none)\t192.0.2.2:51820\t" + fra.GetAddress() + "/128\t" + fraShake + "\t1200\t3400\t25\n" +
			syd.GetPublicKey() + "\t(none)\t192.0.2.3:51820\t" + syd.GetAddress() + "/128\t" + sydShake + "\t0\t148\t25\n"
	}
	var out string
	pingFails := ""
	var pinged []string
	run := func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
		if name == "wg" {
			return []byte(out), nil
		}
		target := args[len(args)-1]
		pinged = append(pinged, target)
		if target == pingFails {
			return nil, errors.New("100% packet loss")
		}
		return nil, nil
	}
	ctx := context.Background()

	out = dump("1796054390", "1796054300")
	peers, problems, err := Check(ctx, run, Device, m, now)
	if err != nil || len(problems) != 0 {
		t.Fatalf("healthy mesh: problems %v, err %v", problems, err)
	}
	if len(peers) != 2 || peers[0].Name != "fra" || peers[0].Received != 1200 || peers[0].Sent != 3400 || now.Sub(peers[0].Handshake) != 10*time.Second {
		t.Errorf("peers = %+v", peers)
	}
	if len(pinged) != 2 {
		t.Errorf("pinged %v", pinged)
	}

	out = dump("1796054390", "0")
	if _, problems, _ = Check(ctx, run, Device, m, now); len(problems) != 1 || !strings.Contains(problems[0], "syd: no handshake") {
		t.Errorf("problems = %v", problems)
	}
	out = dump("1796054000", "1796054390")
	if _, problems, _ = Check(ctx, run, Device, m, now); len(problems) != 1 || !strings.Contains(problems[0], "fra: last handshake 6m40s ago") {
		t.Errorf("problems = %v", problems)
	}
	out = dump("1796054390", "1796054390")
	pingFails = syd.GetAddress()
	if _, problems, _ = Check(ctx, run, Device, m, now); len(problems) != 1 || !strings.Contains(problems[0], "syd: handshake ok but no ping reply") {
		t.Errorf("problems = %v", problems)
	}
	pingFails = ""
	out = strings.SplitAfter(dump("1796054390", "1796054390"), "\n")[0] + strings.SplitAfter(dump("1796054390", "1796054390"), "\n")[1]
	if _, problems, _ = Check(ctx, run, Device, m, now); len(problems) != 1 || !strings.Contains(problems[0], "syd: not on the device yet") {
		t.Errorf("problems = %v", problems)
	}
	_, stranger := testKey(t, 7)
	out = dump("1796054390", "1796054390") + stranger + "\t(none)\t198.51.100.9:51820\t2001:db8:f::9/128\t1796054390\t0\t0\t25\n"
	if _, problems, _ = Check(ctx, run, Device, m, now); len(problems) != 1 || !strings.Contains(problems[0], "198.51.100.9:51820: peer on the device is not in the node config") {
		t.Errorf("problems = %v", problems)
	}
	out = "garbage\nmore garbage\n"
	if _, _, err := Check(ctx, run, Device, m, now); err == nil {
		t.Error("garbage dump was accepted")
	}
}
