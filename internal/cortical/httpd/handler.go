package httpd

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corvad/warpstack/internal/cortical/metrics"
)

const (
	TimePath        = "/api/time"
	expiryWarning   = 21 * 24 * time.Hour
	challengePrefix = "/.well-known/acme-challenge/"
	maxTokenLength  = 128
	strictTransport = "max-age=31536000"
)

type state struct {
	sites     map[string]http.Handler
	redirects map[string]string
	proxies   map[string]http.Handler
	deploys   map[string]bool
	certs     map[string]*tls.Certificate
	version   string
}

func (s *state) cert(host string) *tls.Certificate {
	if c := s.certs[host]; c != nil {
		return c
	}
	if _, parent, ok := strings.Cut(host, "."); ok {
		if c := s.certs[parent]; c != nil && c.Leaf.VerifyHostname(host) == nil {
			return c
		}
	}
	return nil
}

const (
	proxyDial     = 3 * time.Second
	proxyHeaders  = 2 * time.Minute
	proxyRequest  = 2 * time.Minute
	proxyResponse = 10 * time.Minute
)

func (h *Handler) proxy(host string, up Upstream) http.Handler {
	port := strconv.Itoa(int(up.Port))
	backends := h.cfg.Backends[up.Job]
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
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: proxyHeaders,
	}
	forward := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = up.Job
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		},
		Transport: transport,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			return nil
		},
		ErrorLog: slog.NewLogLogger(h.logger.Handler(), slog.LevelDebug),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			h.logger.Warn("proxied site is not reachable", "host", host, "job", up.Job, "error", err)
			http.Error(w, "the service behind this site is not reachable", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(proxyRequest))
		rc.SetWriteDeadline(time.Now().Add(proxyResponse))
		forward.ServeHTTP(w, r)
	})
}

type Handler struct {
	cfg      Config
	logger   *slog.Logger
	state    atomic.Pointer[state]
	requests *metrics.CounterVec
	sent     *metrics.CounterVec
}

type recorder struct {
	http.ResponseWriter
	code  int
	bytes uint64
}

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += uint64(n)
	return n, err
}

func (r *recorder) ReadFrom(src io.Reader) (int64, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	n, err := io.Copy(r.ResponseWriter, src)
	r.bytes += uint64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (h *Handler) counted(scheme string, plain bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w}
		h.serve(rec, r, plain)
		st := h.state.Load()
		host := hostOf(r.Host)
		if _, redirected := st.redirects[host]; st.sites[host] == nil && st.proxies[host] == nil && !redirected && !st.deploys[host] {
			host = "unknown"
		}
		if rec.code == 0 {
			rec.code = http.StatusOK
		}
		h.requests.With(scheme, host, strconv.Itoa(rec.code)).Inc()
		h.sent.With(scheme, host).Add(rec.bytes)
	})
}

func NewHandler(cfg Config, logger *slog.Logger) (*Handler, error) {
	reg := metrics.Default()
	h := &Handler{
		cfg:      cfg,
		logger:   logger,
		requests: reg.Counter("warpstack_http_requests_total", "HTTP requests answered, by scheme, site and status code.", "scheme", "host", "code"),
		sent:     reg.Counter("warpstack_http_response_bytes_total", "HTTP response body bytes written, by scheme and site.", "scheme", "host"),
	}
	if err := h.Reload(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *Handler) Reload() error {
	roots, err := LoadSites(h.cfg.WebDir)
	if err != nil {
		return err
	}
	redirects, err := LoadRedirects(roots)
	if err != nil {
		CloseSites(roots)
		return err
	}
	upstreams, err := LoadProxies(roots)
	if err != nil {
		CloseSites(roots)
		return err
	}
	stats, err := LoadStats(roots)
	if err != nil {
		CloseSites(roots)
		return err
	}
	deploys, err := LoadDeploys(roots)
	if err != nil {
		CloseSites(roots)
		return err
	}
	certs, err := LoadCerts(h.cfg.TLSDir)
	if err != nil {
		CloseSites(roots)
		return err
	}
	sites := make(map[string]http.Handler, len(roots))
	proxies := make(map[string]http.Handler, len(upstreams))
	type sharedStats struct {
		stats  *statsSource
		detail *detailCache
	}
	statsByUp := make(map[Upstream]sharedStats)
	for host, root := range roots {
		if _, ok := redirects[host]; ok {
			root.Close()
			continue
		}
		if deploys[host] {
			root.Close()
			continue
		}
		if up, ok := upstreams[host]; ok {
			root.Close()
			proxies[host] = h.proxy(host, up)
			continue
		}
		sites[host] = staticSite(root)
		if up, ok := stats[host]; ok {
			sh, ok := statsByUp[up]
			if !ok {
				src := h.statsSource(up)
				sh = sharedStats{stats: src, detail: &detailCache{src: src}}
				statsByUp[up] = sh
			}
			sites[host] = withStats{site: sites[host], stats: sh.stats, detail: sh.detail}
		}
	}
	for host, cert := range certs {
		if time.Until(cert.Leaf.NotAfter) < expiryWarning {
			h.logger.Warn("certificate expires soon", "host", host, "not_after", cert.Leaf.NotAfter)
		}
	}
	var version string
	if h.cfg.Version != nil {
		version = h.cfg.Version()
	}
	h.state.Store(&state{sites: sites, redirects: redirects, proxies: proxies, deploys: deploys, certs: certs, version: version})
	h.logger.Info("sites loaded", "sites", len(sites), "redirects", len(redirects), "proxies", len(proxies), "certificates", len(certs))
	return nil
}

func hostOf(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

type notFoundCatcher struct {
	http.ResponseWriter
	notFound bool
}

func (c *notFoundCatcher) WriteHeader(code int) {
	if code == http.StatusNotFound {
		c.notFound = true
		return
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *notFoundCatcher) Write(p []byte) (int, error) {
	if c.notFound {
		return len(p), nil
	}
	return c.ResponseWriter.Write(p)
}

var gzipPool = sync.Pool{
	New: func() any { return gzip.NewWriter(io.Discard) },
}

func cacheControlFor(urlPath string) string {
	ext := strings.ToLower(path.Ext(urlPath))
	if ext == ".woff2" || ext == ".woff" || hasContentHash(path.Base(urlPath)) {
		return "public, max-age=31536000, immutable"
	}
	switch ext {
	case ".jpg", ".jpeg", ".png", ".webp", ".gif", ".svg", ".ico":
		return "public, max-age=86400"
	case ".css", ".js":
		return "public, max-age=3600"
	default:
		return "public, max-age=60"
	}
}

func hasContentHash(base string) bool {
	parts := strings.Split(base, ".")
	if len(parts) < 3 {
		return false
	}
	for _, seg := range parts[1 : len(parts)-1] {
		if len(seg) < 16 {
			continue
		}
		hex := true
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				hex = false
				break
			}
		}
		if hex {
			return true
		}
	}
	return false
}

func compressiblePath(urlPath string) bool {
	switch strings.ToLower(path.Ext(urlPath)) {
	case "", ".html", ".htm", ".css", ".js", ".svg", ".json", ".xml", ".txt", ".webmanifest":
		return true
	default:
		return false
	}
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compress    bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	h := g.ResponseWriter.Header()
	if code == http.StatusOK && h.Get("Content-Encoding") == "" {
		g.compress = true
		h.Del("Content-Length")
		h.Del("Accept-Ranges")
		h.Set("Content-Encoding", "gzip")
		h.Add("Vary", "Accept-Encoding")
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(g.ResponseWriter)
		g.gz = gz
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if g.compress && g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipResponseWriter) Close() {
	if g.gz != nil {
		_ = g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

func staticSite(root *os.Root) http.Handler {
	fs := http.FileServerFS(indexOnly{root.FS()})
	var custom404 []byte
	if f, err := root.Open("404.html"); err == nil {
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Size() <= 1<<20 {
			custom404, _ = io.ReadAll(io.LimitReader(f, 1<<20))
		}
		f.Close()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w.Header().Get("Cache-Control") == "" {
			w.Header().Set("Cache-Control", cacheControlFor(r.URL.Path))
		}
		useGzip := r.Method == http.MethodGet &&
			r.Header.Get("Range") == "" &&
			compressiblePath(r.URL.Path) &&
			strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")

		if len(custom404) == 0 {
			if useGzip {
				gw := &gzipResponseWriter{ResponseWriter: w}
				defer gw.Close()
				fs.ServeHTTP(gw, r)
				return
			}
			fs.ServeHTTP(w, r)
			return
		}

		c := &notFoundCatcher{ResponseWriter: w}
		if useGzip {
			gw := &gzipResponseWriter{ResponseWriter: w}
			c.ResponseWriter = gw
			fs.ServeHTTP(c, r)
			gw.Close()
		} else {
			fs.ServeHTTP(c, r)
		}
		if c.notFound {
			h := w.Header()
			h.Del("Content-Length")
			h.Del("Content-Encoding")
			h.Set("Cache-Control", "no-store")
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusNotFound)
			if r.Method != http.MethodHead {
				_, _ = w.Write(custom404)
			}
		}
	})
}

func hidden(urlPath string) bool {
	for _, segment := range strings.Split(urlPath, "/") {
		if strings.HasPrefix(segment, ".") && segment != ".well-known" {
			return true
		}
	}
	return false
}

func challengeToken(urlPath string) (string, bool) {
	token, ok := strings.CutPrefix(urlPath, challengePrefix)
	if !ok || len(token) == 0 || len(token) > maxTokenLength {
		return "", false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	return token, true
}

type timeBody struct {
	Site    string  `json:"site"`
	Version string  `json:"version,omitempty"`
	Recv    float64 `json:"recv"`
	Xmit    float64 `json:"xmit"`
}

func unixMillis(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e6
}

func (h *Handler) serveTime(w http.ResponseWriter, r *http.Request, received time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := json.Marshal(timeBody{
		Site:    h.cfg.NodeName,
		Version: h.state.Load().version,
		Recv:    unixMillis(received),
		Xmit:    unixMillis(time.Now()),
	})
	w.Write(body)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, plain bool) {
	received := time.Now()
	st := h.state.Load()
	header := w.Header()
	header.Set("Server", "warpstack")
	header.Set("X-Served-By", h.cfg.NodeName)
	if st.version != "" {
		header.Set("X-Release", st.version)
	}
	host := hostOf(r.Host)
	site := st.sites[host]
	proxied := st.proxies[host]
	deploy := st.deploys[host]
	target, redirected := st.redirects[host]
	if site == nil && proxied == nil && !redirected && !deploy {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !plain && st.cert(host) != nil {
		header.Set("Strict-Transport-Security", strictTransport)
	}
	if token, ok := challengeToken(r.URL.Path); ok && h.cfg.ACMEThumbprint != "" && r.Method == http.MethodGet {
		header.Set("Content-Type", "text/plain")
		io.WriteString(w, token+"."+h.cfg.ACMEThumbprint)
		return
	}
	if redirected {
		http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
		return
	}
	if plain && st.cert(host) != nil {
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
		return
	}
	if deploy {
		if plain || h.cfg.SiteDeploy == nil {
			http.Error(w, "site deploy requires HTTPS", http.StatusServiceUnavailable)
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(proxyRequest))
		_ = rc.SetWriteDeadline(time.Now().Add(proxyRequest))
		h.cfg.SiteDeploy.ServeHTTP(w, r)
		return
	}
	if proxied != nil {
		if plain {
			http.Error(w, "this site is only served over HTTPS and its certificate is not installed yet", http.StatusServiceUnavailable)
			return
		}
		proxied.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if hidden(r.URL.Path) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	header.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == TimePath {
		h.serveTime(w, r, received)
		return
	}
	site.ServeHTTP(w, r)
}

func (h *Handler) HTTP() http.Handler {
	return h.counted("http", true)
}

func (h *Handler) HTTPS() http.Handler {
	return h.counted("https", false)
}

func (h *Handler) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert := h.state.Load().cert(strings.ToLower(hello.ServerName)); cert != nil {
				return cert, nil
			}
			return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
		},
	}
}
