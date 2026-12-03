package ntpd

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corvad/warpstack/internal/cortical/geoip"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

func TestTally(t *testing.T) {
	now := time.Unix(1796090000, 0)
	tl := newTally(now)
	kr := geoip.Info{Country: "KR", ASN: 4766, Name: "Korea Telecom"}
	mx := geoip.Info{Country: "MX", ASN: 8151, Name: "UNINET"}
	for i := 0; i < 120; i++ {
		tl.add(kr, now.Add(time.Duration(i)*time.Millisecond))
	}
	for i := 0; i < tallyThreshold-1; i++ {
		tl.add(mx, now)
	}
	if c, a := tl.samples(now.Add(30 * time.Second)); c != nil || a != nil {
		t.Fatalf("nothing is reported before the first window closes: %v %v", c, a)
	}
	c, a := tl.samples(now.Add(time.Minute))
	if len(c) != 1 || c[0].Labels[0] != "KR" || c[0].Value != 2 {
		t.Errorf("countries %+v, want KR at 2/s and MX hidden below the threshold", c)
	}
	if len(a) != 1 || a[0].Labels[0] != "4766" || a[0].Labels[1] != "Korea Telecom" || a[0].Value != 2 {
		t.Errorf("networks %+v", a)
	}
	if c, _ := tl.samples(now.Add(3 * time.Minute)); c != nil {
		t.Errorf("an idle window reports nothing, got %+v", c)
	}
	w := newTally(now)
	for range 10 {
		w.addWeighted(kr, now, 16)
	}
	wc, wa := w.samples(now.Add(time.Minute))
	if len(wc) != 1 || wc[0].Value != 160.0/60.0 || len(wa) != 1 || wa[0].Value != 160.0/60.0 {
		t.Errorf("weighted tally: countries=%+v asns=%+v", wc, wa)
	}
}

func TestGeoUpdater(t *testing.T) {
	db, err := os.ReadFile("../geoip/testdata/ipinfo_lite.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.URL.Query().Get("token")
		if gotToken == "bad" {
			w.Write([]byte("not a database"))
			return
		}
		w.Write(db)
	}))
	defer srv.Close()
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := NewServer(logger, func(time.Time) Status { return Status{} })
	u := &GeoUpdater{Dir: dir, Token: "bad", URL: srv.URL, Logger: logger}
	if err := u.fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "downloaded database") {
		t.Fatalf("a bad download must be rejected, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a rejected download leaves files behind: %v", entries)
	}
	u.Token = "t&k=1"
	if err := u.fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotToken != "t&k=1" {
		t.Errorf("token sent as %q", gotToken)
	}
	if _, ok := u.load(s); !ok {
		t.Fatal("downloaded database did not load")
	}
	info, ok := s.geo.Load().Lookup(netip.MustParseAddr("198.51.100.9"))
	if !ok || info.Country != "KR" {
		t.Errorf("lookup after load: %+v %v", info, ok)
	}
	if st, err := os.Stat(filepath.Join(dir, GeoFile)); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("database file: %v %v", st, err)
	}
	reg := metrics.New()
	s.Export(reg)
	var b strings.Builder
	reg.Write(&b)
	if !strings.Contains(b.String(), "warpstack_ntp_geoip_loaded 1") {
		t.Errorf("geoip gauge missing:\n%s", b.String())
	}
}
