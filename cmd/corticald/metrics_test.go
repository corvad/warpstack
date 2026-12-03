package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/prototext"

	"github.com/corvad/warpstack/internal/cortical/netd"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

type fakeSessions struct{}

func (fakeSessions) Sessions(context.Context) ([]netd.Session, error) {
	return []netd.Session{
		{Address: netip.MustParseAddr("192.0.2.1"), ASN: 64515, Established: true, Since: 1796054400, Received: 2},
		{Address: netip.MustParseAddr("2001:db8::1"), ASN: 64515},
	}, nil
}

func TestExporter(t *testing.T) {
	e := newExporter(slog.New(slog.NewTextHandler(io.Discard, nil)), fakeSessions{}, func() bool { return true })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{
		"warpstack_bgp_announcing 1\n",
		`warpstack_bgp_session_up{peer="192.0.2.1",asn="64515"} 1` + "\n",
		`warpstack_bgp_session_up{peer="2001:db8::1",asn="64515"} 0` + "\n",
		`warpstack_bgp_session_established_timestamp_seconds{peer="192.0.2.1"} 1.7960544e+09` + "\n",
		`warpstack_bgp_received_routes{peer="192.0.2.1"} 2` + "\n",
		`warpstack_daemon_up{daemon="dnsd"} `,
		`warpstack_daemon_up{daemon="httpd"} `,
		`warpstack_daemon_up{daemon="ntpd"} `,
		"# TYPE warpstack_bgp_session_up gauge\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Count(body, "# TYPE warpstack_daemon_up ") != 1 {
		t.Error("a metric family is declared more than once")
	}

	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("only /metrics is served, got %d for /", rec.Code)
	}
}

func TestScrapeTargets(t *testing.T) {
	node := &warpstackv1.NodeConfig{}
	if err := prototext.Unmarshal([]byte(`name: "ewr"
mesh { address: "2001:db8:f::a" peers { name: "sjc" address: "2001:db8:f::c" } peers { name: "dfw" address: "2001:db8:f::b" } }`), node); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(scrapeTargets(node))
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"targets":["[2001:db8:f::b]:7401"],"labels":{"node":"dfw"}},{"targets":["[2001:db8:f::a]:7401"],"labels":{"node":"ewr"}},{"targets":["[2001:db8:f::c]:7401"],"labels":{"node":"sjc"}}]`
	if string(data) != want {
		t.Errorf("targets = %s", data)
	}
}

func TestUnitPrints(t *testing.T) {
	old := daemonPrints
	defer func() { daemonPrints = old }()
	daemonPrints = "bgpd=aaa,dnsd=,ntpd=ccc,bogus=x"
	got := unitPrints()
	if len(got) != 2 || got["warpstack-bgpd.service"] != "aaa" || got["warpstack-ntpd.service"] != "ccc" {
		t.Errorf("unitPrints = %v", got)
	}
	daemonPrints = ""
	if len(unitPrints()) != 0 {
		t.Error("a build without prints must report none")
	}
}

func TestHostStatsParsers(t *testing.T) {
	dir := t.TempDir()
	statPath := dir + "/stat"
	if err := os.WriteFile(statPath, []byte("cpu  1000 50 300 8000 20 10 400 15 0 0\ncpu0 1000 50 300 8000 20 10 400 15 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cpu, ok := readCPUStat(statPath)
	if !ok || cpu["user"] != 10.5 || cpu["system"] != 3.0 || cpu["idle"] != 80.0 || cpu["softirq"] != 4.0 || cpu["steal"] != 0.15 {
		t.Fatalf("readCPUStat = %v, %v", cpu, ok)
	}

	netPath := dir + "/dev"
	netContent := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 12345 100 0 0 0 0 0 0 12345 100 0 0 0 0 0 0
enp1s0: 987654321 1000 0 0 0 0 0 0 123456789 900 0 0 0 0 0 0
 warp0: 555 5 0 0 0 0 0 0 666 6 0 0 0 0 0 0
`
	if err := os.WriteFile(netPath, []byte(netContent), 0o644); err != nil {
		t.Fatal(err)
	}
	devs, ok := readNetDev(netPath)
	if !ok || len(devs) != 2 || devs[0].Iface != "enp1s0" || devs[0].RxBytes != 987654321 || devs[0].TxBytes != 123456789 || devs[1].Iface != "warp0" {
		t.Fatalf("readNetDev = %+v, %v", devs, ok)
	}
}
