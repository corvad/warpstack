package install

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	gvisorBase     = "https://storage.googleapis.com/gvisor/releases/release/"
	gvisorArchive  = "gvisor.tar.zstd"
	gvisorMarker   = StateDir + "/gvisor-release"
	gvisorDir      = "/usr/local/bin"
	nerdctlVersion = "2.4.2"
	nerdctlBase    = "https://github.com/containerd/nerdctl/releases/download/v"
	nerdctlMarker  = StateDir + "/nerdctl-version"
	nerdctlPrefix  = "/usr/local"
	sysctlPath     = "/etc/sysctl.d/90-warpstack-containers.conf"
	maxDownload    = 1 << 30
)

var nerdctlMembers = []string{
	"bin/containerd",
	"bin/containerd-shim-runc-v2",
	"bin/ctr",
	"bin/nerdctl",
	"bin/runc",
	"libexec/cni",
	"lib/systemd/system/containerd.service",
}

var nerdctlSHA256 = map[string]string{
	"amd64": "1f12c1a5840744fdf7029483c55a69813d44aa2ec1ef879d52d81ff6a3049ecd",
	"arm64": "fe0ef0e9840ee8932640e6058f84b7fa98050f9726e44af44883a5b804ae830e",
}

func gvisorArch() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64", nil
	}
	return "", fmt.Errorf("gVisor has no build for %s", runtime.GOARCH)
}

func httpGet(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp, nil
}

func download(ctx context.Context, client *http.Client, url, dst string, h hash.Hash, want string) error {
	resp, err := httpGet(ctx, client, url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxDownload+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil && n > maxDownload {
		err = fmt.Errorf("%s is larger than %d bytes", url, maxDownload)
	}
	if err == nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want) {
		err = fmt.Errorf("%s does not match its expected checksum", url)
	}
	if err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

func downloadVerified(ctx context.Context, client *http.Client, url, pinned, dst string) error {
	resp, err := httpGet(ctx, client, url+".sha512")
	if err != nil {
		return err
	}
	listed, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if err != nil {
		return err
	}
	fields := strings.Fields(string(listed))
	if len(fields) == 0 || len(fields[0]) != sha512.Size*2 {
		return fmt.Errorf("%s.sha512 does not hold a SHA-512 checksum", url)
	}
	if pinned != "" && !strings.EqualFold(pinned, fields[0]) {
		return fmt.Errorf("the published checksum of %s is not the one pinned in the cluster config", url)
	}
	return download(ctx, client, url, dst, sha512.New(), fields[0])
}

func keepRouterAdvertisements(root, conf string) error {
	paths, err := filepath.Glob(filepath.Join(root, "*", "accept_ra"))
	if err != nil {
		return err
	}
	var lines []string
	for _, path := range paths {
		iface := filepath.Base(filepath.Dir(path))
		if iface == "all" || iface == "default" || iface == "lo" {
			continue
		}
		value, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(value)) {
		case "1":
			if err := os.WriteFile(path, []byte("2\n"), 0o644); err != nil {
				return fmt.Errorf("keep router advertisements on %s: %w", iface, err)
			}
			fallthrough
		case "2":
			lines = append(lines, "net.ipv6.conf."+iface+".accept_ra = 2\n")
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return os.WriteFile(conf, []byte(strings.Join(lines, "")), 0o644)
}

func installed(marker, version, binary string) bool {
	have, err := os.ReadFile(marker)
	if err != nil || strings.TrimSpace(string(have)) != version {
		return false
	}
	_, err = os.Stat(binary)
	return err == nil
}

func Containers(release, pinned string) error {
	if err := keepRouterAdvertisements("/proc/sys/net/ipv6/conf", sysctlPath); err != nil {
		return err
	}
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			if err := run("dnf", "-y", "install", "iptables-nft"); err != nil {
				return err
			}
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	client := &http.Client{}

	runsc := filepath.Join(gvisorDir, "runsc")
	if !installed(gvisorMarker, release, runsc) {
		if _, err := os.Stat("/usr/bin/zstd"); err != nil {
			if err := run("dnf", "-y", "install", "zstd"); err != nil {
				return err
			}
		}
		arch, err := gvisorArch()
		if err != nil {
			return err
		}
		archive := filepath.Join(StateDir, gvisorArchive)
		defer os.Remove(archive)
		url := gvisorBase + release + "/" + arch + "/" + gvisorArchive
		if err := downloadVerified(ctx, client, url, pinned, archive); err != nil {
			return fmt.Errorf("install gVisor %s: %w", release, err)
		}
		if err := run("tar", "--zstd", "-xf", archive, "-C", gvisorDir, "--no-same-owner"); err != nil {
			return err
		}
		info, err := os.Stat(runsc)
		if err != nil || info.Mode()&0o111 == 0 {
			return errors.New("the gVisor archive did not contain an executable runsc")
		}
		if err := os.WriteFile(gvisorMarker, []byte(release+"\n"), 0o644); err != nil {
			return err
		}
	}

	nerdctl := filepath.Join(nerdctlPrefix, "bin", "nerdctl")
	if !installed(nerdctlMarker, nerdctlVersion, nerdctl) {
		want, ok := nerdctlSHA256[runtime.GOARCH]
		if !ok {
			return fmt.Errorf("no pinned nerdctl build for %s", runtime.GOARCH)
		}
		name := "nerdctl-full-" + nerdctlVersion + "-linux-" + runtime.GOARCH + ".tar.gz"
		archive := filepath.Join(StateDir, name)
		defer os.Remove(archive)
		if err := download(ctx, client, nerdctlBase+nerdctlVersion+"/"+name, archive, sha256.New(), want); err != nil {
			return fmt.Errorf("install containerd and nerdctl %s: %w", nerdctlVersion, err)
		}
		extract := append([]string{"-xzf", archive, "-C", nerdctlPrefix, "--no-same-owner"}, nerdctlMembers...)
		if err := run("tar", extract...); err != nil {
			return err
		}
		if _, err := os.Stat(nerdctl); err != nil {
			return errors.New("the nerdctl archive did not contain bin/nerdctl")
		}
		if err := os.WriteFile(nerdctlMarker, []byte(nerdctlVersion+"\n"), 0o644); err != nil {
			return err
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	return run("systemctl", "enable", "--now", "containerd.service")
}
