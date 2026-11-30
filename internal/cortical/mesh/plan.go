package mesh

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

const (
	DefaultPort = 51820
	NodeBits    = 64
)

type Member struct {
	Name      string
	Endpoint  netip.Addr
	PublicKey string
}

func validName(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func ParseInventory(data []byte) ([]Member, error) {
	var out []Member
	names := make(map[string]bool)
	keys := make(map[string]bool)
	endpoints := make(map[netip.Addr]bool)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		f := strings.Fields(text)
		if len(f) != 3 {
			return nil, fmt.Errorf("mesh inventory line %d: want \"name address public-key\"", line)
		}
		m := Member{Name: f[0], PublicKey: f[2]}
		if !validName(m.Name) {
			return nil, fmt.Errorf("mesh inventory line %d: bad node name %q", line, m.Name)
		}
		addr, err := netip.ParseAddr(f[1])
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("mesh inventory line %d: %q is not an IPv4 address", line, f[1])
		}
		m.Endpoint = addr
		if !ValidKey(m.PublicKey) {
			return nil, fmt.Errorf("mesh inventory line %d: bad public key for %s", line, m.Name)
		}
		if names[m.Name] || keys[m.PublicKey] || endpoints[m.Endpoint] {
			return nil, fmt.Errorf("mesh inventory line %d: %s repeats a name, address or key", line, m.Name)
		}
		names[m.Name], keys[m.PublicKey], endpoints[m.Endpoint] = true, true, true
		out = append(out, m)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func Address(prefix netip.Prefix, publicKey string) (netip.Addr, error) {
	key, err := decodeKey(publicKey)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("public key: %w", err)
	}
	if !prefix.Addr().Is6() || prefix.Bits() > NodeBits {
		return netip.Addr{}, fmt.Errorf("mesh prefix %s cannot hold node addresses", prefix)
	}
	sum := sha256.Sum256(key)
	b := prefix.Masked().Addr().As16()
	copy(b[8:], sum[:8])
	return netip.AddrFrom16(b), nil
}

func Plan(cfg *warpstackv1.Mesh, selfName, selfKey string, members []Member) (*warpstackv1.NodeMesh, error) {
	prefix, err := netip.ParsePrefix(cfg.GetPrefix())
	if err != nil {
		return nil, fmt.Errorf("mesh prefix %q: %w", cfg.GetPrefix(), err)
	}
	self, err := Address(prefix, selfKey)
	if err != nil {
		return nil, err
	}
	port := cfg.GetPort()
	if port == 0 {
		port = DefaultPort
	}
	used := map[netip.Addr]string{self: selfName}
	var peers []*warpstackv1.MeshPeer
	for _, m := range members {
		if m.Name == selfName || m.PublicKey == selfKey {
			continue
		}
		addr, err := Address(prefix, m.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("mesh member %s: %w", m.Name, err)
		}
		if other, ok := used[addr]; ok {
			return nil, fmt.Errorf("mesh members %s and %s derive the same address %s", other, m.Name, addr)
		}
		used[addr] = m.Name
		p := &warpstackv1.MeshPeer{}
		p.SetName(m.Name)
		p.SetEndpoint(m.Endpoint.String())
		p.SetPublicKey(m.PublicKey)
		p.SetAddress(addr.String())
		peers = append(peers, p)
	}
	slices.SortFunc(peers, func(a, b *warpstackv1.MeshPeer) int { return strings.Compare(a.GetName(), b.GetName()) })
	out := &warpstackv1.NodeMesh{}
	out.SetAddress(self.String())
	out.SetPrefix(prefix.String())
	out.SetPort(port)
	out.SetPeers(peers)
	return out, nil
}

func Render(privateKey string, m *warpstackv1.NodeMesh) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", privateKey, m.GetPort())
	peers := slices.Clone(m.GetPeers())
	slices.SortFunc(peers, func(a, b *warpstackv1.MeshPeer) int { return strings.Compare(a.GetPublicKey(), b.GetPublicKey()) })
	for _, p := range peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = %s/128\nPersistentKeepalive = %d\n", p.GetPublicKey(), p.GetEndpoint(), m.GetPort(), p.GetAddress(), keepalive)
	}
	return b.String()
}
