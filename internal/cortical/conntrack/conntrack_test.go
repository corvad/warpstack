package conntrack

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeNft struct {
	table string
	calls []string
	fail  bool
}

func (f *fakeNft) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if args[0] == "list" {
		if f.table == "" {
			return nil, errors.New("no such table")
		}
		return []byte(f.table), nil
	}
	if f.fail {
		return nil, errors.New("syntax error")
	}
	f.table = stdin
	return nil, nil
}

func root(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func manager(dir string, nft *fakeNft, ports ...uint16) *Manager {
	m := New(ports, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.root, m.nft = dir, nft.run
	return m
}

func read(t *testing.T, dir, file string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

func TestRuleset(t *testing.T) {
	want := `table inet warpstack_untracked
delete table inet warpstack_untracked
table inet warpstack_untracked {
	chain prerouting {
		type filter hook prerouting priority raw; policy accept;
		fib daddr type local udp dport { 53, 123 } notrack comment "` + Tag([]uint16{53, 123}) + `"
	}
	chain output {
		type filter hook output priority raw; policy accept;
		udp sport { 53, 123 } notrack
	}
}
`
	if got := Ruleset([]uint16{53, 123}); got != want {
		t.Errorf("ruleset:\n%s\nwant:\n%s", got, want)
	}
	if Tag([]uint16{53, 123}) == Tag([]uint16{53}) {
		t.Error("the tag must change with the port list")
	}
}

func TestSync(t *testing.T) {
	dir := root(t, map[string]string{
		maxFile:     "7680\n",
		countFile:   "7679\n",
		bucketsFile: "7680\n",
		rmemFile:    "212992\n",
		wmemFile:    "212992\n",
		backlogFile: "1000\n",
	})
	nft := &fakeNft{}
	m := manager(dir, nft, 53, 123)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(t, dir, rmemFile) != "16777216" || read(t, dir, wmemFile) != "16777216" || read(t, dir, backlogFile) != "16384" {
		t.Errorf("socket limits not raised: rmem=%s wmem=%s backlog=%s", read(t, dir, rmemFile), read(t, dir, wmemFile), read(t, dir, backlogFile))
	}
	if read(t, dir, maxFile) != "131072" || read(t, dir, bucketsFile) != "32768" {
		t.Errorf("limits not raised: max %s buckets %s", read(t, dir, maxFile), read(t, dir, bucketsFile))
	}
	if nft.table != Ruleset([]uint16{53, 123}) {
		t.Errorf("ruleset not loaded, calls %v", nft.calls)
	}
	nft.calls = nil
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(nft.calls) != 1 || !strings.HasPrefix(nft.calls[0], "list ") {
		t.Errorf("a second sync must only list, got %v", nft.calls)
	}

	nft.calls = nil
	other := manager(dir, nft, 53)
	if err := other.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(nft.calls) != 2 || nft.table != Ruleset([]uint16{53}) {
		t.Errorf("a changed port list must reload, got %v", nft.calls)
	}
}

func TestSyncKeepsLargerLimits(t *testing.T) {
	dir := root(t, map[string]string{maxFile: "262144\n", bucketsFile: "65536\n"})
	if err := manager(dir, &fakeNft{}, 123).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(t, dir, maxFile) != "262144" || read(t, dir, bucketsFile) != "65536" {
		t.Error("limits above the floor must be left alone")
	}
}

func TestSyncWithoutConntrack(t *testing.T) {
	nft := &fakeNft{}
	if err := manager(t.TempDir(), nft, 53, 123).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(nft.calls) != 0 {
		t.Errorf("nothing to exempt when the kernel does not track, got %v", nft.calls)
	}
}

func TestSyncReportsFailure(t *testing.T) {
	dir := root(t, map[string]string{maxFile: "7680\n", bucketsFile: "7680\n"})
	if err := manager(dir, &fakeNft{fail: true}, 123).Sync(context.Background()); err == nil {
		t.Error("a failed load must be reported")
	}
	if read(t, dir, maxFile) != "131072" {
		t.Error("the limit is raised even when the rules fail to load")
	}
}

func TestRead(t *testing.T) {
	dir := root(t, map[string]string{
		maxFile:   "7680\n",
		countFile: "5295\n",
		udpFile: "Ip: Forwarding DefaultTTL\nIp: 1 64\n" +
			"Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n" +
			"Udp: 900 3 4622400 800 4622393 42\n" +
			"UdpLite: InDatagrams NoPorts\nUdpLite: 0 0\n",
	})
	if st, ok := Read(dir); !ok || st.Entries != 5295 || st.Max != 7680 {
		t.Errorf("stats %+v ok %v", st, ok)
	}
	if v, ok := UDPReceiveErrors(dir); !ok || v != 4622393 {
		t.Errorf("udp receive errors %d ok %v", v, ok)
	}
	if v, ok := UDPSendErrors(dir); !ok || v != 42 {
		t.Errorf("udp send errors %d ok %v", v, ok)
	}
	if _, ok := Read(t.TempDir()); ok {
		t.Error("no stats without conntrack")
	}
}
