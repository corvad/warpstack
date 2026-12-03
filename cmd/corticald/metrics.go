package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corvad/warpstack/internal/cortical/certs"
	"github.com/corvad/warpstack/internal/cortical/config"
	"github.com/corvad/warpstack/internal/cortical/conntrack"
	"github.com/corvad/warpstack/internal/cortical/drone"
	"github.com/corvad/warpstack/internal/cortical/install"
	"github.com/corvad/warpstack/internal/cortical/mesh"
	"github.com/corvad/warpstack/internal/cortical/metrics"
	"github.com/corvad/warpstack/internal/cortical/netd"
	"github.com/corvad/warpstack/internal/cortical/release"
	"github.com/corvad/warpstack/internal/cortical/sysupdate"
	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

const (
	metricsMaxAge  = 10 * time.Second
	metricsTimeout = 8 * time.Second
	metricsRetry   = 5 * time.Second
)

type sessionLister interface {
	Sessions(ctx context.Context) ([]netd.Session, error)
}

type exporter struct {
	logger  *slog.Logger
	bgp     sessionLister
	healthy func() bool
	reg     *metrics.Registry

	mu        sync.Mutex
	collected time.Time
	gauges    map[string][]metrics.Sample
}

type gaugeSpec struct {
	kind   metrics.Kind
	name   string
	help   string
	labels []string
}

var agentGauges = []gaugeSpec{
	{metrics.KindGauge, "warpstack_node_info", "Constant 1, labelled with the node name.", []string{"node"}},
	{metrics.KindGauge, "warpstack_daemon_up", "1 when the daemon's local metrics endpoint answered.", []string{"daemon"}},
	{metrics.KindGauge, "warpstack_bgp_announcing", "1 while the node passes its own health check and announces its prefixes.", nil},
	{metrics.KindGauge, "warpstack_bgp_session_up", "1 while the BGP session with the peer is established.", []string{"peer", "asn"}},
	{metrics.KindGauge, "warpstack_bgp_session_established_timestamp_seconds", "Unix time the BGP session was established.", []string{"peer"}},
	{metrics.KindGauge, "warpstack_bgp_received_routes", "Routes received from the peer.", []string{"peer"}},
	{metrics.KindGauge, "warpstack_mesh_peer_last_handshake_timestamp_seconds", "Unix time of the last WireGuard handshake with the peer, 0 if never.", []string{"peer"}},
	{metrics.KindCounter, "warpstack_mesh_peer_received_bytes_total", "Bytes received from the mesh peer.", []string{"peer"}},
	{metrics.KindCounter, "warpstack_mesh_peer_sent_bytes_total", "Bytes sent to the mesh peer.", []string{"peer"}},
	{metrics.KindGauge, "warpstack_release_version", "Version of the release this node runs.", nil},
	{metrics.KindGauge, "warpstack_release_healthy", "1 when the running release passed its self-check.", nil},
	{metrics.KindGauge, "warpstack_release_applied_timestamp_seconds", "Unix time the running release was applied.", nil},
	{metrics.KindGauge, "warpstack_cert_not_after_timestamp_seconds", "Unix time the site certificate expires, 0 if the site has none.", []string{"host"}},
	{metrics.KindGauge, "warpstack_job_container_running", "1 while the container placed on this node is running.", []string{"job", "name"}},
	{metrics.KindGauge, "warpstack_firewall_active", "1 while firewalld is running on the node.", nil},
	{metrics.KindGauge, "warpstack_conntrack_entries", "Connections the kernel is tracking.", nil},
	{metrics.KindGauge, "warpstack_conntrack_max", "Connections the kernel can track before it drops new ones.", nil},
	{metrics.KindCounter, "warpstack_udp_receive_buffer_errors_total", "UDP datagrams dropped because a socket's receive buffer was full.", nil},
	{metrics.KindCounter, "warpstack_udp_send_buffer_errors_total", "UDP datagrams dropped because a socket's send buffer was full.", nil},
	{metrics.KindCounter, "warpstack_node_cpu_seconds_total", "Total CPU seconds spent in each mode.", []string{"mode"}},
	{metrics.KindCounter, "warpstack_node_net_receive_bytes_total", "Total bytes received per network interface.", []string{"iface"}},
	{metrics.KindCounter, "warpstack_node_net_transmit_bytes_total", "Total bytes transmitted per network interface.", []string{"iface"}},
	{metrics.KindGauge, "warpstack_node_uptime_seconds", "System uptime in seconds.", nil},
	{metrics.KindGauge, "warpstack_sysupdate_last_upgrade_timestamp_seconds", "Unix time of the last automated OS package upgrade, 0 if never.", nil},
	{metrics.KindGauge, "warpstack_sysupdate_last_reboot_timestamp_seconds", "Unix time of the last automated weekly reboot, 0 if never.", nil},
	{metrics.KindGauge, "warpstack_sysupdate_next_window_timestamp_seconds", "Unix time of the next scheduled weekly maintenance window.", nil},
}

func newExporter(logger *slog.Logger, bgp sessionLister, healthy func() bool) *exporter {
	e := &exporter{logger: logger, bgp: bgp, healthy: healthy, reg: metrics.Default(), gauges: make(map[string][]metrics.Sample)}
	for _, g := range agentGauges {
		e.reg.Collect(g.kind, g.name, g.help, g.labels, func() []metrics.Sample {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.gauges[g.name]
		})
	}
	return e
}

func (e *exporter) Name() string {
	return "metrics"
}

func (e *exporter) Init(ctx context.Context) error {
	return nil
}

func bit(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func one(v float64) []metrics.Sample {
	return []metrics.Sample{{Value: v}}
}

func (e *exporter) collect(ctx context.Context) map[string][]metrics.Sample {
	out := make(map[string][]metrics.Sample)
	add := func(name string, value float64, labels ...string) {
		out[name] = append(out[name], metrics.Sample{Labels: labels, Value: value})
	}
	out["warpstack_bgp_announcing"] = one(bit(e.healthy()))
	if sessions, err := e.bgp.Sessions(ctx); err == nil {
		for _, s := range sessions {
			peer := s.Address.String()
			add("warpstack_bgp_session_up", bit(s.Established), peer, strconv.FormatUint(uint64(s.ASN), 10))
			add("warpstack_bgp_session_established_timestamp_seconds", float64(s.Since), peer)
			add("warpstack_bgp_received_routes", float64(s.Received), peer)
		}
	}
	out["warpstack_firewall_active"] = one(bit(install.FirewallActive()))
	if st, ok := conntrack.Read("/"); ok {
		out["warpstack_conntrack_entries"] = one(float64(st.Entries))
		out["warpstack_conntrack_max"] = one(float64(st.Max))
	}
	if dropped, ok := conntrack.UDPReceiveErrors("/"); ok {
		out["warpstack_udp_receive_buffer_errors_total"] = one(float64(dropped))
	}
	if dropped, ok := conntrack.UDPSendErrors("/"); ok {
		out["warpstack_udp_send_buffer_errors_total"] = one(float64(dropped))
	}
	if cpu, ok := readCPUStat("/proc/stat"); ok {
		for _, mode := range []string{"user", "system", "idle", "iowait", "irq", "softirq", "steal"} {
			add("warpstack_node_cpu_seconds_total", cpu[mode], mode)
		}
	}
	if devs, ok := readNetDev("/proc/net/dev"); ok {
		for _, d := range devs {
			add("warpstack_node_net_receive_bytes_total", d.RxBytes, d.Iface)
			add("warpstack_node_net_transmit_bytes_total", d.TxBytes, d.Iface)
		}
	}
	if up, err := sysupdate.ProcUptime(); err == nil {
		out["warpstack_node_uptime_seconds"] = one(up.Seconds())
	}
	suState := readSysupdateState(install.SysupdateStatePath)
	var lastUpg, lastReb float64
	if !suState.LastUpgrade.IsZero() {
		lastUpg = float64(suState.LastUpgrade.Unix())
	}
	if !suState.LastReboot.IsZero() {
		lastReb = float64(suState.LastReboot.Unix())
	}
	out["warpstack_sysupdate_last_upgrade_timestamp_seconds"] = one(lastUpg)
	out["warpstack_sysupdate_last_reboot_timestamp_seconds"] = one(lastReb)
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return out
	}
	add("warpstack_node_info", 1, node.GetName())
	var peerNames []string
	for _, p := range node.GetMesh().GetPeers() {
		peerNames = append(peerNames, p.GetName())
	}
	now := time.Now().UTC()
	slot, total := sysupdate.Slot(node.GetName(), peerNames)
	winStart, winEnd, weekKey := sysupdate.Window(now, slot, total)
	if suState.Week == weekKey || !now.Before(winEnd) {
		winStart = winStart.Add(7 * 24 * time.Hour)
	}
	out["warpstack_sysupdate_next_window_timestamp_seconds"] = one(float64(winStart.Unix()))
	if node.HasMesh() {
		if peers, err := mesh.Status(ctx, mesh.Exec, mesh.Device, node.GetMesh()); err == nil {
			for _, p := range peers {
				if p.Address == "" {
					continue
				}
				var handshake float64
				if !p.Handshake.IsZero() {
					handshake = float64(p.Handshake.Unix())
				}
				add("warpstack_mesh_peer_last_handshake_timestamp_seconds", handshake, p.Name)
				add("warpstack_mesh_peer_received_bytes_total", float64(p.Received), p.Name)
				add("warpstack_mesh_peer_sent_bytes_total", float64(p.Sent), p.Name)
			}
		}
	}
	if st, err := release.Dir(install.ReleaseDir).Load(); err == nil && st.Version != 0 {
		out["warpstack_release_version"] = one(float64(st.Version))
		out["warpstack_release_healthy"] = one(bit(st.Healthy))
		out["warpstack_release_applied_timestamp_seconds"] = one(float64(st.AppliedAt.Unix()))
	}
	if hosts, err := certs.Names(install.WebDir, node.GetCluster().GetWildcardDomains()); err == nil {
		for _, host := range hosts {
			var expires float64
			if c, err := certs.Load(install.TLSDir, host); err == nil && c != nil {
				expires = float64(c.NotAfter.Unix())
			}
			add("warpstack_cert_not_after_timestamp_seconds", expires, host)
		}
	}
	if want, err := desiredWorkloads(); err == nil && len(want) > 0 {
		running := make(map[string]bool)
		if _, err := os.Stat(drone.Nerdctl); err == nil {
			if have, err := drone.List(ctx, drone.Exec); err == nil {
				for _, c := range have {
					running[c.Name] = c.State == "running"
				}
			}
		}
		for _, w := range want {
			add("warpstack_job_container_running", bit(running[w.Name]), w.Job, w.Name)
		}
	}
	return out
}

func (e *exporter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/sd" {
		e.targets(w)
		return
	}
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), metricsTimeout)
	defer cancel()

	var daemons bytes.Buffer
	up := make([]metrics.Sample, 0, len(metrics.Daemons))
	for _, d := range metrics.Daemons {
		body, err := metrics.FetchLocal(ctx, d.Port)
		up = append(up, metrics.Sample{Labels: []string{d.Name}, Value: bit(err == nil)})
		if err == nil {
			daemons.Write(body)
		}
	}

	e.mu.Lock()
	stale := time.Since(e.collected) > metricsMaxAge
	e.mu.Unlock()
	if stale {
		fresh := e.collect(ctx)
		e.mu.Lock()
		e.gauges, e.collected = fresh, time.Now()
		e.mu.Unlock()
	}
	e.mu.Lock()
	e.gauges["warpstack_daemon_up"] = up
	e.mu.Unlock()

	w.Header().Set("Content-Type", metrics.ContentType)
	e.reg.Write(w)
	w.Write(daemons.Bytes())
}

type target struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

func scrapeTargets(node *warpstackv1.NodeConfig) []target {
	port := strconv.Itoa(config.DefaultMetricsPort)
	out := []target{{Targets: []string{net.JoinHostPort(node.GetMesh().GetAddress(), port)}, Labels: map[string]string{"node": node.GetName()}}}
	for _, p := range node.GetMesh().GetPeers() {
		out = append(out, target{Targets: []string{net.JoinHostPort(p.GetAddress(), port)}, Labels: map[string]string{"node": p.GetName()}})
	}
	slices.SortFunc(out, func(a, b target) int { return strings.Compare(a.Labels["node"], b.Labels["node"]) })
	return out
}

func (e *exporter) targets(w http.ResponseWriter) {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil || !node.HasMesh() {
		http.Error(w, "this node has no mesh membership to list", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scrapeTargets(node))
}

func (e *exporter) Run(ctx context.Context) error {
	waiting := ""
	for ctx.Err() == nil {
		err := e.serve(ctx)
		if err != nil && ctx.Err() == nil && err.Error() != waiting {
			waiting = err.Error()
			e.logger.Warn("metrics endpoint is not up yet, retrying", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(metricsRetry):
		}
	}
	return ctx.Err()
}

func (e *exporter) serve(ctx context.Context) error {
	node, err := config.Load(install.NodeConfigPath)
	if err != nil {
		return err
	}
	if !node.HasMesh() {
		return errors.New("this node has no mesh address to serve metrics on")
	}
	addr := net.JoinHostPort(node.GetMesh().GetAddress(), strconv.Itoa(config.DefaultMetricsPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	e.logger.Info("metrics endpoint listening", "addr", addr)
	srv := &http.Server{Handler: e, ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
