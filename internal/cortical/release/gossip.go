package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	infoPath      = "/v1/release"
	bundlePath    = "/v1/release/bundle"
	signaturePath = "/v1/release/signature"
	certsPath     = "/v1/certs/"
	sitesPath     = "/v1/sites/"
	challengePath = "/v1/challenge"
	chainName     = "fullchain.pem"
	keyName       = "privkey.pem"
	maxCertFile   = 64 << 10
	DefaultRound  = 5 * time.Second
	DefaultFanout = 3
	bindRetry     = 2 * time.Second
)

type Peer struct {
	Name string
	Addr netip.Addr
	Port uint16
}

func (p Peer) port(fallback uint16) uint16 {
	if p.Port != 0 {
		return p.Port
	}
	return fallback
}

type CertInfo struct {
	Host     string `json:"host"`
	NotAfter int64  `json:"not_after"`
	Sum      string `json:"sum,omitempty"`
}

type Challenge struct {
	Domain  string   `json:"domain"`
	Values  []string `json:"values"`
	Expires int64    `json:"expires"`
}

type CertStore interface {
	List() ([]CertInfo, error)
	Read(host string) (chain, key []byte, err error)
	Stage(host string, chain, key []byte) error
	StageChallenge(c Challenge) error
}

type SiteInfo struct {
	Host    string `json:"host"`
	Version int64  `json:"version"`
	SHA256  string `json:"sha256,omitempty"`
}

type SiteStore interface {
	ListSites() ([]SiteInfo, error)
	SiteBundlePath(host string) string
	SiteSigPath(host string) string
	StageSite(host string, sig []byte, body io.Reader) error
}

type Info struct {
	Name    string     `json:"name"`
	Version int64      `json:"version"`
	Held    bool       `json:"held"`
	Healthy bool       `json:"healthy"`
	Note    string     `json:"note,omitempty"`
	Certs   []CertInfo `json:"certs,omitempty"`
	Sites   []SiteInfo `json:"sites,omitempty"`
}

type Cluster struct {
	Name       string
	Listen     netip.AddrPort
	Peers      []Peer
	PublicKey  ed25519.PublicKey
	PublicKeys []ed25519.PublicKey
}

func (c Cluster) keys() []ed25519.PublicKey {
	if len(c.PublicKeys) > 0 {
		return c.PublicKeys
	}
	if len(c.PublicKey) > 0 {
		return []ed25519.PublicKey{c.PublicKey}
	}
	return nil
}

type Gossip struct {
	Dir     Dir
	Cluster func() (Cluster, error)
	Round   time.Duration
	Fanout  int
	Logger  *slog.Logger
	Client  *http.Client
	Certs   CertStore
	Sites   SiteStore
}

func NewClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConnsPerHost:   1,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

func (g *Gossip) Handler(name string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+infoPath, func(w http.ResponseWriter, r *http.Request) {
		state, err := g.Dir.Load()
		if err != nil {
			http.Error(w, "state unavailable", http.StatusInternalServerError)
			return
		}
		info := Info{Name: name, Version: state.Version, Held: state.Held, Healthy: state.Healthy, Note: state.Note}
		if g.Certs != nil {
			info.Certs, _ = g.Certs.List()
		}
		if g.Sites != nil {
			info.Sites, _ = g.Sites.ListSites()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("GET "+sitesPath+"{host}/{file}", func(w http.ResponseWriter, r *http.Request) {
		if g.Sites == nil {
			http.NotFound(w, r)
			return
		}
		host := r.PathValue("host")
		switch r.PathValue("file") {
		case "signature":
			http.ServeFile(w, r, g.Sites.SiteSigPath(host))
		case "bundle":
			http.ServeFile(w, r, g.Sites.SiteBundlePath(host))
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("GET "+certsPath+"{host}/{file}", func(w http.ResponseWriter, r *http.Request) {
		if g.Certs == nil {
			http.NotFound(w, r)
			return
		}
		chain, key, err := g.Certs.Read(r.PathValue("host"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		switch r.PathValue("file") {
		case chainName:
			w.Write(chain)
		case keyName:
			w.Write(key)
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("POST "+challengePath, func(w http.ResponseWriter, r *http.Request) {
		if g.Certs == nil {
			http.NotFound(w, r)
			return
		}
		var c Challenge
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&c); err != nil {
			http.Error(w, "bad challenge", http.StatusBadRequest)
			return
		}
		if err := g.Certs.StageChallenge(c); err != nil {
			g.Logger.Warn("refused a DNS challenge offered by a peer", "domain", c.Domain, "error", err)
			http.Error(w, "challenge refused", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	serve := func(path func() string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			state, err := g.Dir.Load()
			if err != nil || !state.Shareable() {
				http.Error(w, "no release to share", http.StatusNotFound)
				return
			}
			w.Header().Set("X-Release-Version", fmt.Sprint(state.Version))
			http.ServeFile(w, r, path())
		}
	}
	mux.HandleFunc("GET "+bundlePath, serve(g.Dir.Bundle))
	mux.HandleFunc("GET "+signaturePath, serve(g.Dir.Signature))
	return mux
}

func url(addr netip.Addr, port uint16, path string) string {
	return "http://" + netip.AddrPortFrom(addr, port).String() + path
}

func PostChallenge(ctx context.Context, client *http.Client, addr netip.Addr, port uint16, c Challenge) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	body, err := json.Marshal(c)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url(addr, port, challengePath), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("peer answered %s", resp.Status)
	}
	return nil
}

func Ask(ctx context.Context, client *http.Client, addr netip.Addr, port uint16) (Info, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url(addr, port, infoPath), nil)
	if err != nil {
		return Info{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("peer answered %s", resp.Status)
	}
	var info Info
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&info); err != nil {
		return Info{}, err
	}
	return info, nil
}

func (g *Gossip) get(ctx context.Context, addr netip.Addr, port uint16, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url(addr, port, path), nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("peer answered %s for %s", resp.Status, path)
	}
	return resp, nil
}

func (g *Gossip) fetch(ctx context.Context, c Cluster, peer Peer, state State) error {
	port := peer.port(c.Listen.Port())
	resp, err := g.get(ctx, peer.Addr, port, signaturePath)
	if err != nil {
		return err
	}
	sig, err := io.ReadAll(io.LimitReader(resp.Body, MaxSignature+1))
	resp.Body.Close()
	if err != nil {
		return err
	}
	m, err := VerifyAny(c.keys(), sig)
	if err != nil {
		return err
	}
	if m.Version <= state.Version || m.Version == state.FailedVersion {
		return nil
	}
	if m.Size > MaxBundle {
		return fmt.Errorf("release %d is %d bytes, over the limit", m.Version, m.Size)
	}
	resp, err = g.get(ctx, peer.Addr, port, bundlePath)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	part := g.Dir.partial("bundle")
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, m.Size+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return fmt.Errorf("release %d from %s does not match its signed checksum", m.Version, peer.Name)
	}
	if err := os.Rename(part, g.Dir.PendingBundle()); err != nil {
		return err
	}
	if err := writeAtomic(g.Dir.PendingSig(), sig, 0o600); err != nil {
		os.Remove(g.Dir.PendingBundle())
		return err
	}
	g.Logger.Info("release fetched, handing it to the apply unit", "version", m.Version, "from", peer.Name)
	return nil
}

func (g *Gossip) fetchSmall(ctx context.Context, addr netip.Addr, port uint16, path string) ([]byte, error) {
	resp, err := g.get(ctx, addr, port, path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCertFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCertFile {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return data, nil
}

func (g *Gossip) syncCerts(ctx context.Context, peer Peer, port uint16, offered []CertInfo) {
	if g.Certs == nil || len(offered) == 0 {
		return
	}
	mine, err := g.Certs.List()
	if err != nil {
		return
	}
	have := make(map[string]int64, len(mine))
	for _, c := range mine {
		have[c.Host] = c.NotAfter
	}
	for _, c := range offered {
		current, served := have[c.Host]
		if !served || c.NotAfter <= current {
			continue
		}
		chain, err := g.fetchSmall(ctx, peer.Addr, port, certsPath+c.Host+"/"+chainName)
		if err != nil {
			continue
		}
		key, err := g.fetchSmall(ctx, peer.Addr, port, certsPath+c.Host+"/"+keyName)
		if err != nil {
			continue
		}
		if err := g.Certs.Stage(c.Host, chain, key); err != nil {
			g.Logger.Warn("refused a certificate offered by a peer", "peer", peer.Name, "host", c.Host, "error", err)
			continue
		}
		g.Logger.Info("newer certificate fetched, handing it to the apply unit", "host", c.Host, "from", peer.Name)
	}
}

func (g *Gossip) syncSites(ctx context.Context, peer Peer, port uint16, offered []SiteInfo) {
	if g.Sites == nil || len(offered) == 0 {
		return
	}
	mine, err := g.Sites.ListSites()
	if err != nil {
		return
	}
	have := make(map[string]int64, len(mine))
	for _, s := range mine {
		have[s.Host] = s.Version
	}
	for _, s := range offered {
		current, configured := have[s.Host]
		if !configured || s.Version <= current {
			continue
		}
		sig, err := g.fetchSmall(ctx, peer.Addr, port, sitesPath+s.Host+"/signature")
		if err != nil {
			continue
		}
		resp, err := g.get(ctx, peer.Addr, port, sitesPath+s.Host+"/bundle")
		if err != nil {
			continue
		}
		err = g.Sites.StageSite(s.Host, sig, resp.Body)
		resp.Body.Close()
		if err != nil {
			g.Logger.Warn("refused a site bundle offered by a peer", "peer", peer.Name, "host", s.Host, "version", s.Version, "error", err)
			continue
		}
		g.Logger.Info("newer site bundle fetched, handing it to the apply unit", "host", s.Host, "version", s.Version, "from", peer.Name)
	}
}

func (g *Gossip) RoundOnce(ctx context.Context) error {
	c, err := g.Cluster()
	if err != nil {
		return err
	}
	state, err := g.Dir.Load()
	if err != nil {
		return err
	}
	busy := fileExists(g.Dir.PendingSig())
	peers := append([]Peer(nil), c.Peers...)
	rand.Shuffle(len(peers), func(i, j int) { peers[i], peers[j] = peers[j], peers[i] })
	if len(peers) > g.Fanout {
		peers = peers[:g.Fanout]
	}
	for _, p := range peers {
		info, err := Ask(ctx, g.Client, p.Addr, p.port(c.Listen.Port()))
		if err != nil {
			continue
		}
		g.syncCerts(ctx, p, p.port(c.Listen.Port()), info.Certs)
		g.syncSites(ctx, p, p.port(c.Listen.Port()), info.Sites)
		if busy || info.Version <= state.Version || info.Held || !info.Healthy || info.Version == state.FailedVersion {
			continue
		}
		if err := g.fetch(ctx, c, p, state); err != nil {
			g.Logger.Warn("could not fetch a newer release", "peer", p.Name, "version", info.Version, "error", err)
			continue
		}
		busy = true
	}
	return nil
}

func (g *Gossip) serve(ctx context.Context) {
	var bound netip.AddrPort
	var srv *http.Server
	stop := func() {
		if srv != nil {
			srv.Close()
			srv = nil
		}
	}
	defer stop()
	waiting := false
	for ctx.Err() == nil {
		c, err := g.Cluster()
		if err == nil && (srv == nil || c.Listen != bound) {
			stop()
			ln, listenErr := net.Listen("tcp", c.Listen.String())
			if listenErr == nil {
				waiting = false
				bound = c.Listen
				srv = &http.Server{Handler: g.Handler(c.Name), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
				g.Logger.Info("listening", "addr", bound)
				go func(s *http.Server) {
					if err := s.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
						g.Logger.Warn("release listener stopped", "error", err)
					}
				}(srv)
			} else if !waiting {
				waiting = true
				g.Logger.Warn("cannot bind yet, retrying", "addr", c.Listen, "error", listenErr)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(bindRetry):
		}
	}
}

func (g *Gossip) Run(ctx context.Context) error {
	if err := g.Dir.Prepare(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		g.serve(ctx)
	}()
	failing := false
	for ctx.Err() == nil {
		err := g.RoundOnce(ctx)
		if err != nil && !failing && ctx.Err() == nil {
			g.Logger.Warn("gossip round failed", "error", err)
		}
		failing = err != nil
		jitter := time.Duration(rand.Int64N(int64(g.Round)/2 + 1))
		select {
		case <-ctx.Done():
		case <-time.After(g.Round/2 + jitter):
		}
	}
	wg.Wait()
	return nil
}

type NodeStatus struct {
	Name string
	Info Info
	Err  error
}

func Collect(ctx context.Context, client *http.Client, peers []Peer, port uint16) []NodeStatus {
	out := make([]NodeStatus, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := Ask(ctx, client, p.Addr, p.port(port))
			out[i] = NodeStatus{Name: p.Name, Info: info, Err: err}
		}()
	}
	wg.Wait()
	return out
}
