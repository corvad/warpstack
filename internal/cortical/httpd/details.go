package httpd

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	MetricsPath  = "/api/metrics.json"
	detailFresh  = 15 * time.Second
	detailStale  = 2 * time.Minute
	detailWait   = 20 * time.Second
	detailSeries = "node"
)

type detailQuery struct {
	service, key, query string
}

func serviceQueries(service, requests, replies, limited, invalid string) []detailQuery {
	return []detailQuery{
		{service, "requests_per_second", `sum(rate(` + requests + `[1m]))`},
		{service, "replies_per_second", `sum(rate(` + replies + `[1m]))`},
		{service, "replies_24h", `sum(increase(` + replies + `[24h]))`},
		{service, "average_per_second_24h", `sum(rate(` + replies + `[24h]))`},
		{service, "replies_30d", `sum(increase(` + replies + `[30d]))`},
		{service, "peak_per_second_30d", `max_over_time(sum(rate(` + replies + `[1m]))[30d:1m])`},
		{service, "rate_limited_24h", `sum(increase(` + limited + `[24h]))`},
		{service, "invalid_24h", `sum(increase(` + invalid + `[24h]))`},
		{service, "sites", `count(rate(` + replies + `[5m]) > 0)`},
	}
}

var detailScalars = slices.Concat(
	serviceQueries("ntp", "warpstack_ntp_requests_total", "warpstack_ntp_replies_total", "warpstack_ntp_rate_limited_total", "warpstack_ntp_invalid_total"),
	[]detailQuery{
		{"ntp", "served_total", qServed},
		{"ntp", "max_offset_seconds", `max(abs(warpstack_ntp_clock_offset_seconds))`},
		{"ntp", "max_root_dispersion_seconds", `max(warpstack_ntp_root_dispersion_seconds)`},
		{"ntp", "synced_sites", `sum(warpstack_ntp_synced)`},
	},
	[]detailQuery{
		{"nts", "requests_per_second", `sum(rate(warpstack_nts_requests_total[1m]))`},
		{"nts", "replies_per_second", `sum(rate(warpstack_nts_replies_total[1m]))`},
		{"nts", "average_per_second_24h", `sum(rate(warpstack_nts_replies_total[24h]))`},
		{"nts", "replies_24h", `sum(increase(warpstack_nts_replies_total[24h]))`},
		{"nts", "replies_30d", `sum(increase(warpstack_nts_replies_total[30d]))`},
		{"nts", "served_total", `sum(warpstack_nts_served_total)`},
		{"nts", "key_exchanges_24h", `sum(increase(warpstack_nts_ke_total[24h]))`},
		{"nts", "key_exchanges_failed_24h", `sum(increase(warpstack_nts_ke_failed_total[24h]))`},
		{"nts", "naks_24h", `sum(increase(warpstack_nts_naks_total[24h]))`},
		{"nts", "invalid_24h", `sum(increase(warpstack_nts_invalid_total[24h]))`},
		{"nts", "sites", `count(rate(warpstack_nts_replies_total[5m]) > 0)`},
	},
	serviceQueries("roughtime", "warpstack_roughtime_requests_total", "warpstack_roughtime_replies_total", "warpstack_roughtime_rate_limited_total", "warpstack_roughtime_invalid_total"),
	[]detailQuery{
		{"roughtime", "served_total", `sum(warpstack_roughtime_served_total)`},
		{"roughtime", "signatures_24h", `sum(increase(warpstack_roughtime_signatures_total[24h]))`},
		{"roughtime", "greased_24h", `sum(increase(warpstack_roughtime_greased_total[24h]))`},
		{"roughtime", "unsynced_24h", `sum(increase(warpstack_roughtime_unsynced_total[24h]))`},
		{"roughtime", "tcp_connections", `sum(warpstack_roughtime_tcp_connections)`},
		{"roughtime", "delegation_expires", `min(warpstack_roughtime_delegation_expiry_timestamp_seconds)`},
	},
	serviceQueries("stun", "warpstack_stun_requests_total", "warpstack_stun_replies_total", "warpstack_stun_rate_limited_total", "warpstack_stun_invalid_total"),
	[]detailQuery{
		{"stun", "served_total", `sum(warpstack_stun_served_total)`},
	},
)

var detailSites = []detailQuery{
	{"", "ntp", `sum by (node) (rate(warpstack_ntp_replies_total[1m]))`},
	{"", "ntp_average", `sum by (node) (rate(warpstack_ntp_replies_total[24h]))`},
	{"", "roughtime", `sum by (node) (rate(warpstack_roughtime_replies_total[1m]))`},
	{"", "stun", `sum by (node) (rate(warpstack_stun_replies_total[1m]))`},
	{"", "offset", `max by (node) (warpstack_ntp_clock_offset_seconds)`},
	{"", "dispersion", `max by (node) (warpstack_ntp_root_dispersion_seconds)`},
	{"", "stratum", `max by (node) (warpstack_ntp_stratum)`},
	{"", "synced", `max by (node) (warpstack_ntp_synced)`},
}

const qVersions = `sum by (version) (increase(warpstack_roughtime_replies_by_version_total[30d]))`

type detailVersion struct {
	Version string  `json:"version"`
	Replies float64 `json:"replies"`
}

type detailBody struct {
	Updated   int64                          `json:"updated"`
	Services  map[string]map[string]*float64 `json:"services"`
	Versions  []detailVersion                `json:"roughtime_versions"`
	Sites     map[string]map[string]float64  `json:"sites"`
	Uncounted []string                       `json:"unavailable,omitempty"`
}

type detailCache struct {
	src        *statsSource
	mu         sync.Mutex
	body       []byte
	at         time.Time
	refreshing bool
}

func (s *statsSource) collectDetail(ctx context.Context) ([]byte, error) {
	now := s.now()
	at := strconv.FormatInt(now.Unix(), 10)
	queries := []string{qVersions}
	for _, q := range detailScalars {
		queries = append(queries, q.query)
	}
	for _, q := range detailSites {
		queries = append(queries, q.query)
	}
	results, errs := s.parallel(ctx, queries, at)
	body := detailBody{Updated: now.Unix(), Services: map[string]map[string]*float64{}, Versions: []detailVersion{}, Sites: map[string]map[string]float64{}}
	failed := 0
	for i, err := range errs {
		if err != nil {
			failed++
			body.Uncounted = append(body.Uncounted, queries[i])
		}
	}
	if failed == len(queries) {
		return nil, errs[0]
	}
	for _, r := range results[0] {
		if v, ok := sampleValue(r.Value[1]); ok && r.Metric["version"] != "" {
			body.Versions = append(body.Versions, detailVersion{Version: r.Metric["version"], Replies: v})
		}
	}
	slices.SortFunc(body.Versions, func(a, b detailVersion) int { return cmp.Compare(b.Replies, a.Replies) })
	for i, q := range detailScalars {
		m := body.Services[q.service]
		if m == nil {
			m = map[string]*float64{}
			body.Services[q.service] = m
		}
		if v, ok := scalar(results[1+i]); ok {
			m[q.key] = &v
		} else {
			m[q.key] = nil
		}
	}
	base := 1 + len(detailScalars)
	for i, q := range detailSites {
		for _, r := range results[base+i] {
			node := r.Metric[detailSeries]
			v, ok := sampleValue(r.Value[1])
			if !ok || node == "" {
				continue
			}
			site := body.Sites[node]
			if site == nil {
				site = map[string]float64{}
				body.Sites[node] = site
			}
			site[q.key] = v
		}
	}
	return json.Marshal(body)
}

func (c *detailCache) refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), detailWait)
	defer cancel()
	data, err := c.src.collectDetail(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refreshing = false
	if err != nil {
		c.src.logger.Warn("detailed metrics unavailable", "job", c.src.up.Job, "error", err)
		return err
	}
	c.body, c.at = data, c.src.now()
	return nil
}

func (c *detailCache) current() ([]byte, time.Duration, error) {
	c.mu.Lock()
	age := c.src.now().Sub(c.at)
	if c.body != nil && age < detailStale {
		if age >= detailFresh && !c.refreshing {
			c.refreshing = true
			go c.refresh()
		}
		body := c.body
		c.mu.Unlock()
		return body, age, nil
	}
	c.refreshing = true
	c.mu.Unlock()
	if err := c.refresh(); err != nil {
		return nil, 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.body, c.src.now().Sub(c.at), nil
}

func (c *detailCache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, age, err := c.current()
	if err != nil {
		http.Error(w, "metrics are not available right now", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Stats-Age", strconv.FormatInt(age.Milliseconds(), 10))
	w.Write(data)
}
