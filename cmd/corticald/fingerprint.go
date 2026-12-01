package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/corvad/warpstack/internal/cortical/install"
)

var daemonPrints string

var daemonRoots = []struct {
	name string
	unit string
	root string
}{
	{"bgpd", "warpstack-bgpd.service", "./internal/cortical/bgpd"},
	{"dnsd", "warpstack-dnsd.service", "./cmd/corticald/daemon_dns.go"},
	{"httpd", "warpstack-httpd.service", "./cmd/corticald/daemon_http.go"},
	{"ntpd", "warpstack-ntpd.service", "./cmd/corticald/daemon_ntp.go"},
	{"stund", "warpstack-stund.service", "./cmd/corticald/daemon_stun.go"},
}

func unitPrints() map[string]string {
	byName := map[string]string{}
	for _, field := range strings.Split(daemonPrints, ",") {
		if name, print, ok := strings.Cut(field, "="); ok && print != "" {
			byName[name] = print
		}
	}
	out := map[string]string{}
	for _, d := range daemonRoots {
		if p := byName[d.name]; p != "" {
			out[d.unit] = p
		}
	}
	return out
}

const listFormat = `{{if not .Standard}}{{.ImportPath}}	{{if .Module}}{{.Module.Path}}@{{.Module.Version}}{{end}}	{{.Dir}}	{{join .GoFiles ","}}	{{join .EmbedFiles ","}}{{end}}`

func fingerprint(ctx context.Context, goVersion, root string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-f", listFormat, root)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go list %s: %w: %s", root, err, strings.TrimSpace(stderr.String()))
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	slices.Sort(lines)
	h := sha256.New()
	fmt.Fprintln(h, goVersion)
	for _, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) != 5 {
			return "", fmt.Errorf("go list %s: unexpected line %q", root, line)
		}
		importPath, module, dir := f[0], f[1], f[2]
		if !strings.HasSuffix(module, "@") && module != "" {
			fmt.Fprintln(h, importPath, module)
			continue
		}
		fmt.Fprintln(h, importPath)
		for _, list := range f[3:] {
			if list == "" {
				continue
			}
			for _, name := range strings.Split(list, ",") {
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					return "", err
				}
				sum := sha256.Sum256(data)
				fmt.Fprintln(h, name, hex.EncodeToString(sum[:]))
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16], nil
}

func printFingerprints(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "go", "env", "GOVERSION").Output()
	if err != nil {
		return fmt.Errorf("go env GOVERSION: %w", err)
	}
	goVersion := strings.TrimSpace(string(out))
	var fields []string
	for _, d := range daemonRoots {
		p, err := fingerprint(ctx, goVersion, d.root)
		if err != nil {
			return err
		}
		fields = append(fields, d.name+"="+p)
	}
	fmt.Println(strings.Join(fields, ","))
	return nil
}

func showFingerprints() {
	running := install.RunningPrints()
	for _, d := range daemonRoots {
		fmt.Printf("%-6s built %-16s running %s\n", d.name, orDash(unitPrints()[d.unit]), orDash(running[d.unit]))
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
