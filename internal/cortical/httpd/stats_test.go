package httpd

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func fakeStore(t *testing.T, fail *atomic.Bool, calls *atomic.Int32) (string, func()) {
	t.Helper()
	vector := func(w http.ResponseWriter, result string) {
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":` + result + `}}`))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		q := r.URL.Query().Get("query")
		if r.URL.Path == "/api/v1/query_range" {
			w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[[1796090000,"5300"],[1796090015,"NaN"],[1796090030,"5342.7"]]}]}}`))
			return
		}
		switch q {
		case qRate:
			vector(w, `[{"metric":{},"value":[1796090030,"5342.7"]}]`)
		case qPops:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"2346.6"]},{"metric":{"node":"mex"},"value":[1796090030,"2207.3"]}]`)
		case qDay:
			vector(w, `[{"metric":{},"value":[1796090030,"363300000"]}]`)
		case qServed:
			vector(w, `[{"metric":{},"value":[1796090030,"1234567890"]}]`)
		case qServedRate:
			vector(w, `[{"metric":{},"value":[1796090030,"5300"]}]`)
		case qCountries:
			vector(w, `[{"metric":{"country":"MX"},"value":[1796090030,"300"]},{"metric":{"country":"KR"},"value":[1796090030,"500"]},{"metric":{"country":"bogus"},"value":[1796090030,"1"]}]`)
		case qNetworks:
			vector(w, `[{"metric":{"asn":"4766","name":"Korea Telecom"},"value":[1796090030,"250"]}]`)
		case qCounted:
			vector(w, `[{"metric":{},"value":[1796090030,"1000"]}]`)
		case qCountryN:
			vector(w, `[{"metric":{},"value":[1796090030,"84"]}]`)
		case qNetworkN:
			vector(w, `[]`)
		case qPeak:
			vector(w, `[{"metric":{},"value":[1796090030,"7100"]}]`)
		case qNodeCountries:
			vector(w, `[{"metric":{"node":"tyo","country":"KR"},"value":[1796090030,"300"]},{"metric":{"node":"tyo","country":"JP"},"value":[1796090030,"100"]},{"metric":{"node":"gone","country":"US"},"value":[1796090030,"5"]}]`)
		case qNodeNetworks:
			vector(w, `[{"metric":{"node":"tyo","asn":"4766","name":"Korea Telecom"},"value":[1796090030,"200"]}]`)
		case qNodeCounted:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"400"]},{"metric":{"node":"mex"},"value":[1796090030,"350"]}]`)
		case qNodeDay:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"150000000"]}]`)
		case qRoughRate:
			vector(w, `[{"metric":{},"value":[1796090030,"3.5"]}]`)
		case qRoughTotal:
			vector(w, `[{"metric":{},"value":[1796090030,"5000"]}]`)
		case qSTUNDay:
			vector(w, `[{"metric":{},"value":[1796090030,"86400"]}]`)
		case qVersions:
			vector(w, `[{"metric":{"version":"google"},"value":[1796090030,"10"]},{"metric":{"version":"rfc10049"},"value":[1796090030,"90"]}]`)
		case `sum(rate(warpstack_ntp_replies_total[24h]))`:
			vector(w, `[{"metric":{},"value":[1796090030,"7357.5"]}]`)
		case `sum by (node) (rate(warpstack_ntp_replies_total[24h]))`:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"1900"]}]`)
		case `sum by (node) (rate(warpstack_roughtime_replies_total[1m]))`:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"2.5"]},{"metric":{"node":"mex"},"value":[1796090030,"1"]}]`)
		case qPeakAt:
			vector(w, `[{"metric":{},"value":[1796090030,"1796080000"]}]`)
		case qSince:
			vector(w, `[{"metric":{},"value":[1796090030,"1796000000"]}]`)
		case qLiveCountries:
			vector(w, `[{"metric":{"country":"KR"},"value":[1796090030,"1500"]},{"metric":{"country":"MX"},"value":[1796090030,"3500"]}]`)
		case qLiveNodeCountries:
			vector(w, `[{"metric":{"node":"icn","country":"KR"},"value":[1796090030,"1500"]},{"metric":{"node":"mex","country":"MX"},"value":[1796090030,"3500"]}]`)
		case qLiveNodeCounted:
			vector(w, `[{"metric":{"node":"icn"},"value":[1796090030,"1500"]},{"metric":{"node":"mex"},"value":[1796090030,"3500"]}]`)
		case `sum(warpstack_bgp_announcing)`:
			vector(w, `[{"metric":{},"value":[1796090030,"18"]}]`)
		case `sum(warpstack_bgp_session_up)`:
			vector(w, `[{"metric":{},"value":[1796090030,"36"]}]`)
		case `max by (node) (warpstack_bgp_announcing)`:
			vector(w, `[{"metric":{"node":"tyo"},"value":[1796090030,"1"]}]`)
		default:
			w.Write([]byte(`{"status":"error","error":"unknown query"}`))
		}
	}))
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return port, srv.Close
}

func TestStats(t *testing.T) {
	var fail atomic.Bool
	var calls atomic.Int32
	port, stop := fakeStore(t, &fail, &calls)
	defer stop()
	web := filepath.Join(t.TempDir(), "www")
	writeFile(t, filepath.Join(web, "time.example.org", "index.html"), "page")
	writeFile(t, filepath.Join(web, "time.example.org", StatsFile), "store:"+port+"\n")
	h, err := NewHandler(Config{WebDir: web, TLSDir: filepath.Join(t.TempDir(), "tls"), Backends: map[string][]string{"store": {"192.0.2.1", "127.0.0.1"}}}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "time.example.org"
		r.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		h.HTTPS().ServeHTTP(w, r)
		return w
	}
	if w := get("/"); w.Code != http.StatusOK || w.Body.String() != "page" {
		t.Errorf("static page: %d %q", w.Code, w.Body.String())
	}
	if w := get("/" + StatsFile); w.Code != http.StatusNotFound {
		t.Errorf("the stats file itself is served: %d", w.Code)
	}
	w := get(StatsPath)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("stats: %d %s", w.Code, w.Body.String())
	}
	st := h.state.Load().sites["time.example.org"].(withStats).stats.(*statsSource)
	deadline := time.Now().Add(5 * time.Second)
	for {
		st.periodMu.Lock()
		ready := st.period != nil
		st.periodMu.Unlock()
		if ready || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	age := func(d time.Duration) {
		st.mu.Lock()
		st.at = st.at.Add(-d)
		st.mu.Unlock()
	}
	age(statsStale)
	w = get(StatsPath)
	if w.Header().Get("X-Stats-Age") == "" {
		t.Error("no age header")
	}
	var body statsBody
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.QPS != 5342.7 || len(body.Pops) != 2 || body.Pops[0].Node != "tyo" || body.Today == nil || *body.Today != 363300000 {
		t.Errorf("body %+v", body)
	}
	if body.RoughQPS == nil || *body.RoughQPS != 3.5 || body.STUNDay == nil || *body.STUNDay != 86400 || body.RoughDay != nil {
		t.Errorf("roughtime and stun figures %v %v %v", body.RoughQPS, body.STUNDay, body.RoughDay)
	}
	if body.RoughAll == nil || *body.RoughAll != 5000 {
		t.Errorf("roughtime served %v", body.RoughAll)
	}
	w = get(MetricsPath)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("metrics: %d %s", w.Code, w.Body.String())
	}
	var detail detailBody
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if v := detail.Services["roughtime"]["replies_per_second"]; v == nil || *v != 3.5 {
		t.Errorf("roughtime rate %v", v)
	}
	if v, ok := detail.Services["stun"]["invalid_24h"]; !ok || v != nil {
		t.Errorf("a failed query should be null, got %v %v", v, ok)
	}
	if len(detail.Versions) != 2 || detail.Versions[0].Version != "rfc10049" || detail.Sites["tyo"]["roughtime"] != 2.5 || detail.Sites["tyo"]["ntp"] != 0 {
		t.Errorf("detail %+v", detail)
	}
	if v := detail.Services["ntp"]["average_per_second_24h"]; v == nil || *v != 7357.5 || detail.Sites["tyo"]["ntp_average"] != 1900 {
		t.Errorf("24h averages %v %v", v, detail.Sites["tyo"]["ntp_average"])
	}
	if v := detail.Services["bgp"]["announcing_sites"]; v == nil || *v != 18 || detail.Sites["tyo"]["bgp_announcing"] != 1 {
		t.Errorf("bgp detail %v %v", v, detail.Sites["tyo"]["bgp_announcing"])
	}
	if detail.Flow == nil || detail.Flow.QPS != 5000 || len(detail.Flow.Countries) != 2 || detail.Flow.Countries[0].Code != "MX" || detail.Flow.Nodes["icn"] == nil || detail.Flow.Nodes["icn"].QPS != 1500 {
		t.Errorf("live flow %+v", detail.Flow)
	}
	if served := detail.Services["ntp"]["served_total"]; served == nil || *served != 1234567890 {
		t.Errorf("served %v", served)
	}
	if body.Served == nil || *body.Served != 1234567890 || body.ServedQPS == nil || *body.ServedQPS != 5300 {
		t.Errorf("served %v %v", body.Served, body.ServedQPS)
	}
	if len(body.History) != 2 || body.History[1][1] != 5342.7 {
		t.Errorf("history %v, want the NaN point dropped", body.History)
	}
	p := body.Period
	if p == nil {
		t.Fatal("no monthly figures")
	}
	if len(p.Countries) != 2 || p.Countries[0].Code != "KR" || p.Countries[0].Share != 0.5 || p.Countries[1].Share != 0.3 {
		t.Errorf("countries %+v, want KR 50%% then MX 30%%", p.Countries)
	}
	if len(p.Networks) != 1 || p.Networks[0].ASN != 4766 || p.Networks[0].Share != 0.25 {
		t.Errorf("networks %+v", p.Networks)
	}
	if p.CountryCount == nil || *p.CountryCount != 84 || p.NetworkCount != nil {
		t.Errorf("counts %v %v", p.CountryCount, p.NetworkCount)
	}
	tyo := p.Nodes["tyo"]
	if tyo == nil || tyo.Share != 0.4 || tyo.Day == nil || *tyo.Day != 150000000 || len(tyo.Countries) != 2 || tyo.Countries[0].Code != "KR" || tyo.Countries[0].Share != 0.75 || len(tyo.Networks) != 1 || tyo.Networks[0].Share != 0.5 {
		t.Errorf("tyo %+v", tyo)
	}
	if mex := p.Nodes["mex"]; mex == nil || len(mex.Countries) != 0 || mex.Day != nil {
		t.Errorf("mex %+v", mex)
	}
	if p.Nodes["gone"] != nil {
		t.Error("a site with no counted traffic got an entry")
	}
	if p.PeakAt == nil || *p.PeakAt != 1796080000 {
		t.Errorf("peak time %v", p.PeakAt)
	}
	if p.Peak == nil || *p.Peak != 7100 || p.Since == nil || *p.Since != 1796000000 {
		t.Errorf("peak %v since %v", p.Peak, p.Since)
	}
	before := calls.Load()
	get(StatsPath)
	if calls.Load() != before {
		t.Error("a second request within the cache window queried the store again")
	}
	fail.Store(true)
	age(statsFresh)
	if w := get(StatsPath); w.Code != http.StatusOK {
		t.Errorf("a recent copy should be served while the store is down: %d", w.Code)
	}
	for {
		st.mu.Lock()
		busy := st.refreshing
		st.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	age(statsStale)
	if w := get(StatsPath); w.Code != http.StatusServiceUnavailable {
		t.Errorf("an old copy must not be served: %d", w.Code)
	}
}

func TestStatsSharedSource(t *testing.T) {
	var fail atomic.Bool
	var calls atomic.Int32
	port, stop := fakeStore(t, &fail, &calls)
	defer stop()
	web := filepath.Join(t.TempDir(), "www")
	for _, host := range []string{"example.org", "time.example.org"} {
		writeFile(t, filepath.Join(web, host, "index.html"), "page")
		writeFile(t, filepath.Join(web, host, StatsFile), "store:"+port+"\n")
	}
	h, err := NewHandler(Config{WebDir: web, TLSDir: filepath.Join(t.TempDir(), "tls"), Backends: map[string][]string{"store": {"127.0.0.1"}}}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	st := h.state.Load()
	a := st.sites["example.org"].(withStats)
	b := st.sites["time.example.org"].(withStats)
	if a.stats != b.stats || a.detail != b.detail {
		t.Error("sites with the same _stats upstream should share one statsSource and detailCache")
	}
}

func TestStatsQueryRetry429AndPeriodRequiresNodes(t *testing.T) {
	var attempts atomic.Int32
	var failNodes atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if q == qRate && attempts.Add(1) == 1 {
			http.Error(w, "cannot execute more than N concurrent requests", http.StatusTooManyRequests)
			return
		}
		if failNodes.Load() && q == qNodeCounted {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		switch q {
		case qRate, qCounted:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1796090030,"1000"]}]}}`))
		case qCountries:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"country":"MX"},"value":[1796090030,"500"]}]}}`))
		case qNetworks:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"asn":"4766","name":"KT"},"value":[1796090030,"250"]}]}}`))
		case qNodeCountries:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"mia","country":"MX"},"value":[1796090030,"500"]}]}}`))
		case qNodeCounted:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"mia"},"value":[1796090030,"500"]}]}}`))
		default:
			w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	web := filepath.Join(t.TempDir(), "www")
	writeFile(t, filepath.Join(web, "example.org", "index.html"), "page")
	writeFile(t, filepath.Join(web, "example.org", StatsFile), "store:"+port+"\n")
	h, err := NewHandler(Config{WebDir: web, TLSDir: filepath.Join(t.TempDir(), "tls"), Backends: map[string][]string{"store": {"127.0.0.1"}}}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	st := h.state.Load().sites["example.org"].(withStats).stats.(*statsSource)
	rs, err := st.query(t.Context(), "/api/v1/query", map[string][]string{"query": {qRate}})
	if err != nil || len(rs) != 1 {
		t.Fatalf("expected 429 retry to succeed, got rs=%v err=%v", rs, err)
	}
	failNodes.Store(true)
	if p, err := st.collectPeriod(t.Context()); err == nil || p != nil {
		t.Fatalf("expected collectPeriod to fail when qNodeCounted fails, got p=%+v err=%v", p, err)
	}
}
