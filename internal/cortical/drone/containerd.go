package drone

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	Nerdctl = "/usr/local/bin/nerdctl"
	Shim    = "/usr/local/bin/containerd-shim-runc-v2"
	Runtime = "/usr/local/bin/runsc"
	Network = "warpstack"
	Bridge  = "wsbr0"
	NetConf = "/etc/cni/net.d/warpstack.conflist"
)

const networkConf = `{
  "cniVersion": "1.0.0",
  "name": "` + Network + `",
  "plugins": [
    {
      "type": "bridge",
      "bridge": "` + Bridge + `",
      "mtu": 1420,
      "isGateway": true,
      "ipMasq": true,
      "hairpinMode": true,
      "ipam": {
        "type": "host-local",
        "ranges": [
          [{"subnet": "10.89.0.0/24", "gateway": "10.89.0.1"}],
          [{"subnet": "fd7a:7761:7270:1::/64", "gateway": "fd7a:7761:7270:1::1"}]
        ],
        "routes": [{"dst": "0.0.0.0/0"}, {"dst": "::/0"}]
      }
    },
    {"type": "portmap", "capabilities": {"portMappings": true}},
    {"type": "firewall", "backend": "iptables", "ingressPolicy": "same-bridge"},
    {"type": "tuning"},
    {"type": "loopback"}
  ]
}
`

type Container struct {
	ID       string
	Name     string
	State    string
	ExitCode int
	Image    string
	Hash     string
	Job      string
}

func parseInspect(data []byte) ([]Container, error) {
	var raw []struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Status   string `json:"Status"`
			ExitCode int    `json:"ExitCode"`
		} `json:"State"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse nerdctl inspect output: %w", err)
	}
	out := make([]Container, 0, len(raw))
	for _, r := range raw {
		labels := r.Config.Labels
		name := strings.TrimPrefix(r.Name, "/")
		if name == "" || labels[labelManaged] != "true" {
			continue
		}
		out = append(out, Container{ID: r.ID, Name: name, State: r.State.Status, ExitCode: r.State.ExitCode, Image: labels[labelImage], Hash: labels[labelSpec], Job: labels[labelJob]})
	}
	return out, nil
}

func List(ctx context.Context, run Runner) ([]Container, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	ids, err := run(ctx, nil, Nerdctl, "ps", "--all", "--quiet", "--no-trunc", "--filter", "label="+labelManaged+"=true")
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(bytes.TrimSpace(ids)))
	if len(fields) == 0 {
		return nil, nil
	}
	out, err := run(ctx, nil, Nerdctl, append([]string{"inspect", "--mode", "dockercompat"}, fields...)...)
	if err != nil {
		return nil, err
	}
	return parseInspect(out)
}

func (m *Manager) ensureNetwork() error {
	have, err := os.ReadFile(m.netconf)
	if err == nil && string(have) == networkConf {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.netconf), 0o755); err != nil {
		return err
	}
	tmp := m.netconf + ".tmp"
	if err := os.WriteFile(tmp, []byte(networkConf), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, m.netconf); err != nil {
		return err
	}
	m.logger.Info("container network written", "path", m.netconf)
	return nil
}
