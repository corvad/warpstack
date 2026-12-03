package httpd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	StatsFile    = "_stats"
	StatsPath    = "/api/stats.json"
	statsFresh   = 5 * time.Second
	statsStale   = time.Minute
	statsQuery   = 4 * time.Second
	statsSpan    = 15 * time.Minute
	statsStep    = 15 * time.Second
	periodAge    = 10 * time.Minute
	periodJitter = 3 * time.Minute
	periodWait   = time.Minute
	queryRetries = 3
	retryBase    = 250 * time.Millisecond
)

const (
	qRate       = `sum(rate(warpstack_ntp_requests_total[1m]))`
	qPops       = `sum by (node) (rate(warpstack_ntp_requests_total[1m]))`
	qDay        = `sum(increase(warpstack_ntp_requests_total[24h]))`
	qServed     = `sum(last_over_time(warpstack_ntp_served_total[5m]) + rate(warpstack_ntp_replies_total[2m]) * (time() - timestamp(last_over_time(warpstack_ntp_served_total[5m]))))`
	qServedRate = `sum(rate(warpstack_ntp_replies_total[2m]))`
	qRoughRate  = `sum(rate(warpstack_roughtime_replies_total[1m]))`
	qRoughDay   = `sum(increase(warpstack_roughtime_replies_total[24h]))`
	qSTUNRate   = `sum(rate(warpstack_stun_replies_total[1m]))`
	qSTUNDay    = `sum(increase(warpstack_stun_replies_total[24h]))`
	qRoughTotal = `sum(warpstack_roughtime_served_total)`

	qCountries = `sum by (country) (sum_over_time(warpstack_ntp_country_requests_per_second[30d]))`
	qNetworks  = `topk(50, sum by (asn, name) (sum_over_time(warpstack_ntp_asn_requests_per_second[30d])))`
	qCounted   = `sum(sum_over_time(warpstack_ntp_country_requests_per_second[30d]))`
	qCountryN  = `count(sum by (country) (count_over_time(warpstack_ntp_country_requests_per_second[30d])))`
	qNetworkN  = `count(sum by (asn) (count_over_time(warpstack_ntp_asn_requests_per_second[30d])))`
	qPeak      = `max_over_time(sum(rate(warpstack_ntp_requests_total[1m]))[30d:1m])`
	qPeakAt    = `tmax_over_time(sum(rate(warpstack_ntp_requests_total[1m]))[30d:1m])`
	qSince     = `min(tfirst_over_time(warpstack_ntp_country_requests_per_second[30d]))`

	qNodeCountries = `topk by (node) (8, sum by (node, country) (sum_over_time(warpstack_ntp_country_requests_per_second[30d])))`
	qNodeNetworks  = `topk by (node) (8, sum by (node, asn, name) (sum_over_time(warpstack_ntp_asn_requests_per_second[30d])))`
	qNodeCounted   = `sum by (node) (sum_over_time(warpstack_ntp_country_requests_per_second[30d]))`
	qNodeDay       = `sum by (node) (increase(warpstack_ntp_requests_total[24h]))`
)

type statsPop struct {
	Node string  `json:"node"`
	QPS  float64 `json:"qps"`
}

type statsCountry struct {
	Code  string  `json:"code"`
	Share float64 `json:"share"`
}

type statsNetwork struct {
	ASN   uint64  `json:"asn"`
	Name  string  `json:"name"`
	Share float64 `json:"share"`
}

type statsNode struct {
	Share     float64        `json:"share"`
	Day       *float64       `json:"day,omitempty"`
	Countries []statsCountry `json:"countries"`
	Networks  []statsNetwork `json:"networks"`
}

type statsPeriod struct {
	Since        *int64                `json:"since,omitempty"`
	Peak         *float64              `json:"peak,omitempty"`
	PeakAt       *int64                `json:"peak_at,omitempty"`
	CountryCount *int                  `json:"country_count,omitempty"`
	NetworkCount *int                  `json:"network_count,omitempty"`
	Countries    []statsCountry        `json:"countries"`
	Networks     []statsNetwork        `json:"networks"`
	Nodes        map[string]*statsNode `json:"nodes"`
}

type statsBody struct {
	Updated   int64        `json:"updated"`
	QPS       float64      `json:"qps"`
	Today     *float64     `json:"today,omitempty"`
	Served    *float64     `json:"served,omitempty"`
	ServedQPS *float64     `json:"served_qps,omitempty"`
	RoughQPS  *float64     `json:"roughtime_qps,omitempty"`
	RoughDay  *float64     `json:"roughtime_today,omitempty"`
	STUNQPS   *float64     `json:"stun_qps,omitempty"`
	STUNDay   *float64     `json:"stun_today,omitempty"`
	RoughAll  *float64     `json:"roughtime_served,omitempty"`
	History   [][2]float64 `json:"history"`
	Pops      []statsPop   `json:"pops"`
	Period    *statsPeriod `json:"period,omitempty"`
}

type promSample struct {
	Metric map[string]string `json:"metric"`
	Value  [2]any            `json:"value"`
	Values [][2]any          `json:"values"`
}

type promResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		Result []promSample `json:"result"`
	} `json:"data"`
}

func sampleValue(v any) (float64, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func sampleTime(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

type statsSource struct {
	up     Upstream
	client *http.Client
	logger *slog.Logger
	now    func() time.Time

	mu         sync.Mutex
	body       []byte
	at         time.Time
	refreshing bool

	periodMu      sync.Mutex
	period        *statsPeriod
	periodAt      time.Time
	periodTTL     time.Duration
	periodRunning bool
}

func (h *Handler) statsSource(up Upstream) *statsSource {
	backends := h.cfg.Backends[up.Job]
	port := strconv.Itoa(int(up.Port))
	dialer := &net.Dialer{Timeout: proxyDial}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			err := fmt.Errorf("job %s is not placed on any node", up.Job)
			for _, addr := range backends {
				var conn net.Conn
				if conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(addr, port)); err == nil {
					return conn, nil
				}
			}
			return nil, err
		},
		MaxIdleConns:    8,
		IdleConnTimeout: 90 * time.Second,
	}
	src := &statsSource{up: up, client: &http.Client{Transport: transport}, logger: h.logger, now: time.Now, refreshing: true}
	go src.refresh()
	return src
}

func (s *statsSource) query(ctx context.Context, path string, params url.Values) ([]promSample, error) {
	u := "http://" + s.up.Job + path + "?" + params.Encode()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		res, err := s.client.Do(req)
		if err != nil {
			return nil, err
		}
		if (res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable) && attempt < queryRetries {
			io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
			backoff := retryBase<<attempt + rand.N(retryBase)
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
				continue
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			}
		}
		var pr promResponse
		err = json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&pr)
		res.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: HTTP %d: %w", params.Get("query"), res.StatusCode, err)
		}
		if pr.Status != "success" {
			return nil, fmt.Errorf("%s: %s", params.Get("query"), pr.Error)
		}
		return pr.Data.Result, nil
	}
}

func (s *statsSource) parallel(ctx context.Context, queries []string, at string) ([][]promSample, []error) {
	return s.parallelLimit(ctx, queries, at, 8)
}

func (s *statsSource) parallelLimit(ctx context.Context, queries []string, at string, limit int) ([][]promSample, []error) {
	results := make([][]promSample, len(queries))
	errs := make([]error, len(queries))
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			results[i], errs[i] = s.query(ctx, "/api/v1/query", url.Values{"query": {q}, "time": {at}})
		}()
	}
	wg.Wait()
	return results, errs
}

func scalar(rs []promSample) (float64, bool) {
	if len(rs) == 0 {
		return 0, false
	}
	return sampleValue(rs[0].Value[1])
}

func (s *statsSource) collect(ctx context.Context) (statsBody, error) {
	now := s.now()
	at := strconv.FormatInt(now.Unix(), 10)
	var history []promSample
	var historyErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		start := now.Add(-statsSpan).Truncate(statsStep)
		history, historyErr = s.query(ctx, "/api/v1/query_range", url.Values{
			"query": {qRate},
			"start": {strconv.FormatInt(start.Unix(), 10)},
			"end":   {at},
			"step":  {strconv.Itoa(int(statsStep / time.Second))},
		})
	}()
	instant := []string{qRate, qPops, qDay, qServed, qServedRate, qRoughRate, qRoughDay, qSTUNRate, qSTUNDay, qRoughTotal}
	results, errs := s.parallel(ctx, instant, at)
	<-done
	if err := errors.Join(errs[0], errs[1], historyErr); err != nil {
		return statsBody{}, err
	}
	for i := 2; i < len(instant); i++ {
		if errs[i] != nil {
			s.logger.Warn("stats query failed", "query", instant[i], "error", errs[i])
		}
	}
	body := statsBody{Updated: now.Unix(), History: [][2]float64{}, Pops: []statsPop{}}
	body.QPS, _ = scalar(results[0])
	for _, r := range results[1] {
		if v, ok := sampleValue(r.Value[1]); ok && r.Metric["node"] != "" {
			body.Pops = append(body.Pops, statsPop{Node: r.Metric["node"], QPS: v})
		}
	}
	optional := func(rs []promSample) *float64 {
		if v, ok := scalar(rs); ok {
			return &v
		}
		return nil
	}
	body.Today = optional(results[2])
	body.Served = optional(results[3])
	body.ServedQPS = optional(results[4])
	body.RoughQPS = optional(results[5])
	body.RoughDay = optional(results[6])
	body.STUNQPS = optional(results[7])
	body.STUNDay = optional(results[8])
	body.RoughAll = optional(results[9])
	if len(history) > 0 {
		for _, p := range history[0].Values {
			t, ok1 := sampleTime(p[0])
			v, ok2 := sampleValue(p[1])
			if ok1 && ok2 {
				body.History = append(body.History, [2]float64{t, v})
			}
		}
	}
	return body, nil
}

func (s *statsSource) collectPeriod(ctx context.Context) (*statsPeriod, error) {
	at := strconv.FormatInt(s.now().Unix(), 10)
	queries := []string{qCountries, qNetworks, qCounted, qCountryN, qNetworkN, qPeak, qSince, qNodeCountries, qNodeNetworks, qNodeCounted, qNodeDay, qPeakAt}
	results, errs := s.parallelLimit(ctx, queries, at, 2)
	if err := errors.Join(errs[0], errs[1], errs[2], errs[7], errs[9]); err != nil {
		return nil, err
	}
	for i := 3; i < len(queries); i++ {
		if errs[i] != nil {
			s.logger.Warn("stats query failed", "query", queries[i], "error", errs[i])
		}
	}
	p := &statsPeriod{Countries: []statsCountry{}, Networks: []statsNetwork{}, Nodes: map[string]*statsNode{}}
	counted, ok := scalar(results[2])
	if !ok || counted <= 0 {
		return p, nil
	}
	for _, r := range results[0] {
		if v, ok := sampleValue(r.Value[1]); ok && len(r.Metric["country"]) == 2 {
			p.Countries = append(p.Countries, statsCountry{Code: r.Metric["country"], Share: v / counted})
		}
	}
	slices.SortFunc(p.Countries, func(a, b statsCountry) int { return cmp.Compare(b.Share, a.Share) })
	p.Countries = p.Countries[:min(len(p.Countries), 20)]
	for _, r := range results[1] {
		asn, err := strconv.ParseUint(r.Metric["asn"], 10, 32)
		if v, ok := sampleValue(r.Value[1]); ok && err == nil {
			p.Networks = append(p.Networks, statsNetwork{ASN: asn, Name: r.Metric["name"], Share: v / counted})
		}
	}
	slices.SortFunc(p.Networks, func(a, b statsNetwork) int { return cmp.Compare(b.Share, a.Share) })
	count := func(rs []promSample) *int {
		if v, ok := scalar(rs); ok {
			n := int(v)
			return &n
		}
		return nil
	}
	p.CountryCount = count(results[3])
	p.NetworkCount = count(results[4])
	if v, ok := scalar(results[5]); ok {
		p.Peak = &v
		if at, ok := scalar(results[11]); ok && at > 0 {
			t := int64(at)
			p.PeakAt = &t
		}
	}
	if v, ok := scalar(results[6]); ok && v > 0 {
		since := int64(v)
		p.Since = &since
	}
	nodeTotals := map[string]float64{}
	for _, r := range results[9] {
		if v, ok := sampleValue(r.Value[1]); ok && v > 0 && r.Metric["node"] != "" {
			nodeTotals[r.Metric["node"]] = v
			p.Nodes[r.Metric["node"]] = &statsNode{Share: v / counted, Countries: []statsCountry{}, Networks: []statsNetwork{}}
		}
	}
	for _, r := range results[10] {
		if v, ok := sampleValue(r.Value[1]); ok && r.Metric["node"] != "" {
			n := p.Nodes[r.Metric["node"]]
			if n == nil {
				n = &statsNode{Countries: []statsCountry{}, Networks: []statsNetwork{}}
				p.Nodes[r.Metric["node"]] = n
			}
			n.Day = &v
		}
	}
	for _, r := range results[7] {
		n, total := p.Nodes[r.Metric["node"]], nodeTotals[r.Metric["node"]]
		if v, ok := sampleValue(r.Value[1]); ok && n != nil && total > 0 && len(r.Metric["country"]) == 2 {
			n.Countries = append(n.Countries, statsCountry{Code: r.Metric["country"], Share: v / total})
		}
	}
	for _, r := range results[8] {
		n, total := p.Nodes[r.Metric["node"]], nodeTotals[r.Metric["node"]]
		asn, err := strconv.ParseUint(r.Metric["asn"], 10, 32)
		if v, ok := sampleValue(r.Value[1]); ok && n != nil && total > 0 && err == nil {
			n.Networks = append(n.Networks, statsNetwork{ASN: asn, Name: r.Metric["name"], Share: v / total})
		}
	}
	for _, n := range p.Nodes {
		slices.SortFunc(n.Countries, func(a, b statsCountry) int { return cmp.Compare(b.Share, a.Share) })
		slices.SortFunc(n.Networks, func(a, b statsNetwork) int { return cmp.Compare(b.Share, a.Share) })
	}
	return p, nil
}

func (s *statsSource) currentPeriod() *statsPeriod {
	s.periodMu.Lock()
	defer s.periodMu.Unlock()
	ttl := s.periodTTL
	if ttl == 0 {
		ttl = periodAge
	}
	if !s.periodRunning && (s.period == nil || s.now().Sub(s.periodAt) >= ttl) {
		s.periodRunning = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), periodWait)
			defer cancel()
			p, err := s.collectPeriod(ctx)
			s.periodMu.Lock()
			defer s.periodMu.Unlock()
			s.periodRunning = false
			if err != nil {
				s.logger.Warn("monthly stats unavailable", "job", s.up.Job, "error", err)
				return
			}
			s.period, s.periodAt = p, s.now()
			s.periodTTL = periodAge + rand.N(periodJitter)
		}()
	}
	return s.period
}

func (s *statsSource) refresh() error {
	ctx, cancel := context.WithTimeout(context.Background(), statsQuery)
	defer cancel()
	body, err := s.collect(ctx)
	body.Period = s.currentPeriod()
	var data []byte
	if err == nil {
		data, err = json.Marshal(body)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshing = false
	if err != nil {
		s.logger.Warn("stats unavailable", "job", s.up.Job, "error", err)
		return err
	}
	s.body, s.at = data, s.now()
	return nil
}

func (s *statsSource) current() ([]byte, time.Duration, error) {
	s.mu.Lock()
	age := s.now().Sub(s.at)
	if s.body != nil && age < statsFresh {
		body := s.body
		s.mu.Unlock()
		return body, age, nil
	}
	if s.body != nil && age < statsStale {
		if !s.refreshing {
			s.refreshing = true
			go s.refresh()
		}
		body := s.body
		s.mu.Unlock()
		return body, age, nil
	}
	s.refreshing = true
	s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body, s.now().Sub(s.at), nil
}

func (s *statsSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, age, err := s.current()
	if err != nil {
		http.Error(w, "stats are not available right now", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Stats-Age", strconv.FormatInt(age.Milliseconds(), 10))
	w.Write(data)
}

type withStats struct {
	site   http.Handler
	stats  http.Handler
	detail http.Handler
}

func (h withStats) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case StatsPath:
		h.stats.ServeHTTP(w, r)
	case MetricsPath:
		h.detail.ServeHTTP(w, r)
	case "/" + StatsFile:
		http.Error(w, "not found", http.StatusNotFound)
	default:
		h.site.ServeHTTP(w, r)
	}
}

func LoadStats(roots map[string]*os.Root) (map[string]Upstream, error) {
	stats := make(map[string]Upstream)
	for host, root := range roots {
		f, err := root.Open(StatsFile)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stats for %s: %w", host, err)
		}
		data, err := io.ReadAll(io.LimitReader(f, 4096))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("stats for %s: %w", host, err)
		}
		up, err := parseProxy(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("stats for %s: %w", host, err)
		}
		stats[host] = up
	}
	return stats, nil
}
