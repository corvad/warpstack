package join

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corvad/warpstack/internal/cortical/mesh"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

func newKey(t *testing.T) string {
	t.Helper()
	_, public, err := mesh.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func TestPlanMesh(t *testing.T) {
	cfg := &warpstackv1.Mesh{}
	cfg.SetPrefix("2001:db8:f::/48")
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "mesh.key")

	first, err := planMesh(cfg, "ewr", "", nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.GetAddress() == "" || len(first.GetPeers()) != 0 {
		t.Errorf("first plan = %v", first)
	}
	_, own, err := mesh.ReadKey(keyPath)
	if err != nil {
		t.Fatalf("planMesh did not leave a usable key: %v", err)
	}

	fra, syd := newKey(t), newKey(t)
	inventory := filepath.Join(dir, "mesh.local")
	if err := os.WriteFile(inventory, []byte("ewr 192.0.2.1 "+own+"\nfra 192.0.2.2 "+fra+"\nsyd 192.0.2.3 "+syd+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	full, err := planMesh(cfg, "ewr", inventory, nil, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if full.GetAddress() != first.GetAddress() {
		t.Errorf("address changed from %s to %s", first.GetAddress(), full.GetAddress())
	}
	if len(full.GetPeers()) != 2 || full.GetPeers()[0].GetName() != "fra" || full.GetPeers()[1].GetEndpoint() != "192.0.2.3" {
		t.Fatalf("peers = %v", full.GetPeers())
	}

	old := &warpstackv1.NodeConfig{}
	old.SetMesh(full)
	kept, err := planMesh(cfg, "ewr", "", old, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.GetPeers()) != 2 || kept.GetPeers()[1].GetPublicKey() != syd {
		t.Errorf("a join without an inventory dropped the existing peers: %v", kept.GetPeers())
	}

	if err := os.WriteFile(inventory, []byte("ewr 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := planMesh(cfg, "ewr", inventory, old, keyPath); err == nil || !strings.Contains(err.Error(), "mesh inventory line 1") {
		t.Errorf("bad inventory: err = %v", err)
	}
	if _, err := planMesh(cfg, "ewr", filepath.Join(dir, "missing"), old, keyPath); err == nil {
		t.Error("a missing inventory file was accepted")
	}
}

func TestSameExceptMesh(t *testing.T) {
	node := func(name string, peers int) *warpstackv1.NodeConfig {
		n := &warpstackv1.NodeConfig{}
		n.SetName(name)
		n.SetRouterId("192.0.2.1")
		m := &warpstackv1.NodeMesh{}
		m.SetAddress("2001:db8:f::1")
		for range peers {
			m.SetPeers(append(m.GetPeers(), &warpstackv1.MeshPeer{}))
		}
		n.SetMesh(m)
		return n
	}
	a, b := node("ewr", 0), node("ewr", 3)
	if !sameExceptMesh(a, b) {
		t.Error("a peer-only change counts as a config change")
	}
	if len(a.GetMesh().GetPeers()) != 0 || len(b.GetMesh().GetPeers()) != 3 {
		t.Error("comparison modified its arguments")
	}
	if sameExceptMesh(a, node("fra", 0)) {
		t.Error("a different node name is not a config change")
	}
	if sameExceptMesh(nil, a) || sameExceptMesh(a, nil) {
		t.Error("a missing config compares equal")
	}
}
