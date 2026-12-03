package ntpd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/corvad/warpstack/internal/cortical/geoip"
	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	GeoFile        = "ipinfo_lite.mmdb"
	geoURL         = "https://ipinfo.io/data/ipinfo_lite.mmdb"
	geoMaxAge      = 24 * time.Hour
	geoRetry       = time.Hour
	geoMaxSize     = 512 << 20
	geoCloseDelay  = time.Minute
	tallyWindow    = time.Minute
	tallyThreshold = 30
	tallyMaxASNs   = 20000
)

type asnCount struct {
	name string
	n    uint64
}

type counts struct {
	countries map[string]uint64
	asns      map[uint32]*asnCount
}

func newCounts() counts {
	return counts{countries: make(map[string]uint64), asns: make(map[uint32]*asnCount)}
}

type tally struct {
	mu    sync.Mutex
	start time.Time
	cur   counts
	prev  counts
	span  time.Duration
}

func newTally(now time.Time) *tally {
	return &tally{start: now, cur: newCounts(), prev: newCounts()}
}

func (t *tally) rotate(now time.Time) {
	if elapsed := now.Sub(t.start); elapsed >= tallyWindow {
		t.prev, t.span = t.cur, elapsed
		t.cur, t.start = newCounts(), now
	}
}

func (t *tally) add(info geoip.Info, now time.Time) {
	t.addWeighted(info, now, 1)
}

func (t *tally) addWeighted(info geoip.Info, now time.Time, weight uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rotate(now)
	if info.Country != "" {
		t.cur.countries[info.Country] += weight
	}
	if info.ASN != 0 {
		if c := t.cur.asns[info.ASN]; c != nil {
			c.n += weight
		} else if len(t.cur.asns) < tallyMaxASNs {
			t.cur.asns[info.ASN] = &asnCount{name: info.Name, n: weight}
		}
	}
}

func (t *tally) samples(now time.Time) (countries, asns []metrics.Sample) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rotate(now)
	if t.span <= 0 {
		return nil, nil
	}
	secs := t.span.Seconds()
	for code, n := range t.prev.countries {
		if n >= tallyThreshold {
			countries = append(countries, metrics.Sample{Labels: []string{code}, Value: float64(n) / secs})
		}
	}
	for asn, c := range t.prev.asns {
		if c.n >= tallyThreshold {
			asns = append(asns, metrics.Sample{Labels: []string{strconv.FormatUint(uint64(asn), 10), c.name}, Value: float64(c.n) / secs})
		}
	}
	return countries, asns
}

func (s *Server) exportGeo(reg *metrics.Registry) {
	reg.Collect(metrics.KindGauge, "warpstack_ntp_country_requests_per_second", "NTP requests per second over the last minute by client country, for countries above a minimum count.", []string{"country"}, func() []metrics.Sample {
		c, _ := s.tally.samples(time.Now())
		return c
	})
	reg.Collect(metrics.KindGauge, "warpstack_ntp_asn_requests_per_second", "NTP requests per second over the last minute by client network, for networks above a minimum count.", []string{"asn", "name"}, func() []metrics.Sample {
		_, a := s.tally.samples(time.Now())
		return a
	})
	reg.Collect(metrics.KindGauge, "warpstack_ntp_geoip_loaded", "1 while an IP-to-country and network database is loaded.", nil, func() []metrics.Sample {
		v := 0.0
		if s.geo.Load() != nil {
			v = 1
		}
		return []metrics.Sample{{Value: v}}
	})
}

func (s *Server) setGeo(db *geoip.DB) {
	if old := s.geo.Swap(db); old != nil {
		time.AfterFunc(geoCloseDelay, func() { old.Close() })
	}
}

type GeoUpdater struct {
	Dir    string
	Token  string
	URL    string
	Client *http.Client
	Logger *slog.Logger
}

func (u *GeoUpdater) path() string {
	return filepath.Join(u.Dir, GeoFile)
}

func (u *GeoUpdater) fetch(ctx context.Context) error {
	src := u.URL
	if src == "" {
		src = geoURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src+"?token="+url.QueryEscape(u.Token), nil)
	if err != nil {
		return err
	}
	client := u.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("download: %w", ue.Err)
		}
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", res.StatusCode)
	}
	tmp, err := os.CreateTemp(u.Dir, GeoFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(res.Body, geoMaxSize+1))
	if err == nil && n > geoMaxSize {
		err = fmt.Errorf("download is larger than %d bytes", geoMaxSize)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	db, err := geoip.Open(tmp.Name())
	if err != nil {
		return fmt.Errorf("downloaded database: %w", err)
	}
	db.Close()
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), u.path())
}

func (u *GeoUpdater) load(s *Server) (time.Time, bool) {
	st, err := os.Stat(u.path())
	if err != nil {
		return time.Time{}, false
	}
	db, err := geoip.Open(u.path())
	if err != nil {
		u.Logger.Warn("geoip database unusable", "path", u.path(), "error", err)
		return time.Time{}, false
	}
	s.setGeo(db)
	return st.ModTime(), true
}

func (u *GeoUpdater) Run(ctx context.Context, s *Server) {
	modified, ok := u.load(s)
	if ok {
		u.Logger.Info("geoip database loaded", "path", u.path(), "age", time.Since(modified).Round(time.Minute))
	}
	if u.Token == "" {
		if !ok {
			u.Logger.Info("no ipinfo_token secret, client countries and networks are not counted")
		}
		return
	}
	wait := time.Duration(0)
	if ok && time.Since(modified) < geoMaxAge {
		wait = geoMaxAge - time.Since(modified)
	}
	wait += rand.N(15 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := u.fetch(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			u.Logger.Warn("geoip update failed", "error", err)
			wait = geoRetry
			continue
		}
		if _, ok := u.load(s); ok {
			u.Logger.Info("geoip database updated", "path", u.path())
		}
		wait = geoMaxAge + rand.N(15*time.Minute)
	}
}
