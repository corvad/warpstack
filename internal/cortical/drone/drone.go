package drone

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	warpstackv1 "github.com/corvad/warpstack/proto/warpstack/v1"
)

const (
	runTimeout      = 10 * time.Minute
	commandTimeout  = time.Minute
	maxBackoff      = 5 * time.Minute
	defaultInterval = 30 * time.Second
	defaultTimeout  = 3 * time.Second
	defaultFailures = 3
)

type Runner func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

func Exec(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args[:min(len(args), 3)], " "), err, strings.TrimSpace(stderr.String()))
	}
	if reported := hiddenFailure(stderr.String()); reported != "" {
		return out, fmt.Errorf("%s %s: reported success but logged: %s", name, strings.Join(args[:min(len(args), 3)], " "), reported)
	}
	return out, nil
}

func hiddenFailure(stderr string) string {
	var lines []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.Contains(line, "level=error") || strings.Contains(line, "level=fatal") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return strings.Join(lines, "; ")
}

type DesiredFunc func() ([]Workload, error)

type attempt struct {
	failures int
	next     time.Time
}

type probe struct {
	failures int
	next     time.Time
}

type Manager struct {
	desired  DesiredFunc
	interval time.Duration
	logger   *slog.Logger
	run      Runner
	exists   func(string) bool
	check    func(ctx context.Context, w Workload) error
	now      func() time.Time
	write    func(path, content string) error
	netconf  string

	starts   map[string]*attempt
	probes   map[string]*probe
	reported string
}

func New(desired DesiredFunc, interval time.Duration, logger *slog.Logger) *Manager {
	return &Manager{
		desired:  desired,
		interval: interval,
		logger:   logger,
		run:      Exec,
		exists:   func(path string) bool { _, err := os.Stat(path); return err == nil },
		check:    Probe,
		now:      time.Now,
		write:    writeFile,
		netconf:  NetConf,
		starts:   make(map[string]*attempt),
		probes:   make(map[string]*probe),
	}
}

func (m *Manager) Name() string {
	return "drone"
}

func (m *Manager) Init(ctx context.Context) error {
	return nil
}

func (m *Manager) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		err := m.Sync(ctx)
		if err != nil && ctx.Err() == nil && err.Error() != m.reported {
			m.logger.Warn("drone sync failed", "error", err)
		}
		m.reported = ""
		if err != nil {
			m.reported = err.Error()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m *Manager) engine(ctx context.Context, timeout time.Duration, env []string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := m.run(ctx, env, Nerdctl, args...)
	return err
}

func (m *Manager) backoff(name string) bool {
	a := m.starts[name]
	return a != nil && m.now().Before(a.next)
}

func (m *Manager) delay(name string) {
	a := m.starts[name]
	if a == nil {
		a = &attempt{}
		m.starts[name] = a
	}
	a.failures++
	a.next = m.now().Add(min(m.interval<<min(a.failures, 6), maxBackoff))
}

func (m *Manager) Sync(ctx context.Context) error {
	want, err := m.desired()
	if err != nil {
		return fmt.Errorf("desired jobs: %w", err)
	}
	if !m.exists(Nerdctl) {
		if len(want) == 0 {
			return nil
		}
		return fmt.Errorf("%d containers are placed here but containerd is not installed; the next join installs it", len(want))
	}
	have, err := List(ctx, m.run)
	if err != nil {
		return err
	}
	if len(want) == 0 && len(have) == 0 {
		return nil
	}
	if len(want) > 0 {
		for _, path := range []string{Runtime, Shim} {
			if !m.exists(path) {
				return fmt.Errorf("%s is not installed; the next join installs it", path)
			}
		}
		if err := m.ensureNetwork(); err != nil {
			return err
		}
	}
	found := make(map[string][]Container, len(have))
	for _, c := range have {
		found[c.Name] = append(found[c.Name], c)
	}
	names := make([]string, 0, len(want))
	var failures []string
	for _, w := range want {
		names = append(names, w.Name)
		var current *Container
		var stale []Container
		candidates := found[w.Name]
		for i := range candidates {
			c := &candidates[i]
			usable := c.Hash == w.Hash && c.State != "created" && c.State != "unknown"
			switch {
			case usable && current == nil:
				current = c
			case usable && c.State == "running" && current.State != "running":
				stale = append(stale, *current)
				current = c
			default:
				stale = append(stale, *c)
			}
		}
		if current == nil {
			if m.backoff(w.Name) {
				continue
			}
			reason := "starting"
			if len(stale) > 0 {
				reason = "replacing"
			}
			m.logger.Info("container "+reason, "name", w.Name, "removing", len(stale))
			delete(m.probes, w.Name)
			err := m.remove(ctx, stale)
			for _, f := range w.Files {
				if err == nil {
					err = m.write(f.Path, f.Content)
				}
			}
			if err == nil {
				err = m.engine(ctx, runTimeout, w.Env, w.Args...)
			}
			if err != nil {
				m.delay(w.Name)
				failures = append(failures, err.Error())
			}
			continue
		}
		if err := m.remove(ctx, stale); err != nil {
			failures = append(failures, err.Error())
		}
		if current.State == "running" {
			delete(m.starts, w.Name)
			if err := m.probeHealth(ctx, w, current.ID); err != nil {
				failures = append(failures, err.Error())
			}
			continue
		}
		restart := w.Policy == warpstackv1.RestartPolicy_RESTART_POLICY_ALWAYS ||
			w.Policy == warpstackv1.RestartPolicy_RESTART_POLICY_ON_FAILURE && current.ExitCode != 0
		if !restart || m.backoff(w.Name) {
			continue
		}
		m.logger.Warn("container is not running, starting it again", "name", w.Name, "state", current.State, "exit_code", current.ExitCode)
		m.delay(w.Name)
		if err := m.engine(ctx, commandTimeout, nil, "start", current.ID); err != nil {
			failures = append(failures, err.Error())
		}
	}
	for _, c := range have {
		if slices.Contains(names, c.Name) {
			continue
		}
		m.logger.Info("container is no longer placed here, removing it", "name", c.Name, "id", c.ID)
		if err := m.remove(ctx, []Container{c}); err != nil {
			failures = append(failures, err.Error())
		}
		delete(m.starts, c.Name)
		delete(m.probes, c.Name)
	}
	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

func (m *Manager) remove(ctx context.Context, containers []Container) error {
	for _, c := range containers {
		if err := m.engine(ctx, commandTimeout, nil, "rm", "--force", c.ID); err != nil {
			return fmt.Errorf("remove %s (%s): %w", c.Name, c.ID, err)
		}
	}
	return nil
}

func (m *Manager) probeHealth(ctx context.Context, w Workload, id string) error {
	if w.Health == nil {
		return nil
	}
	p := m.probes[w.Name]
	if p == nil {
		p = &probe{}
		m.probes[w.Name] = p
	}
	now := m.now()
	if now.Before(p.next) {
		return nil
	}
	interval := time.Duration(w.Health.GetIntervalS()) * time.Second
	if interval <= 0 {
		interval = defaultInterval
	}
	p.next = now.Add(interval)
	if err := m.check(ctx, w); err == nil {
		p.failures = 0
		return nil
	}
	p.failures++
	threshold := int(w.Health.GetFailureThreshold())
	if threshold <= 0 {
		threshold = defaultFailures
	}
	if p.failures < threshold {
		return nil
	}
	p.failures = 0
	m.logger.Warn("container failed its health check, restarting it", "name", w.Name, "checks", threshold)
	return m.engine(ctx, commandTimeout, nil, "restart", "--time", "10", id)
}

func Probe(ctx context.Context, w Workload) error {
	timeout := time.Duration(w.Health.GetTimeoutS()) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if w.Health.HasTcp() {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(w.Address.String(), strconv.Itoa(int(w.Health.GetTcp().GetPort()))))
		if err != nil {
			return err
		}
		return conn.Close()
	}
	target := "http://" + net.JoinHostPort(w.Address.String(), strconv.Itoa(int(w.Health.GetHttp().GetPort()))) + w.Health.GetHttp().GetPath()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("health check answered %s", resp.Status)
	}
	return nil
}

func writeFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
