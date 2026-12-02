package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
