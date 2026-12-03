package httpd

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	CertFile     = "fullchain.pem"
	KeyFile      = "privkey.pem"
	RedirectFile = "_redirect"
	ProxyFile    = "_proxy"
	DeployFile   = "_deploy"
)

type Upstream struct {
	Job  string
	Port uint16
}

func ValidHost(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func hostDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !e.IsDir() {
			return nil, fmt.Errorf("%s: %q is not a directory; files belong under a hostname directory", dir, name)
		}
		if !ValidHost(name) {
			return nil, fmt.Errorf("%s: %q is not a valid lowercase hostname", dir, name)
		}
		names = append(names, name)
	}
	return names, nil
}

func LoadSites(dir string) (map[string]*os.Root, error) {
	names, err := hostDirs(dir)
	if err != nil {
		return nil, err
	}
	roots := make(map[string]*os.Root, len(names))
	for _, name := range names {
		root, err := os.OpenRoot(filepath.Join(dir, name))
		if err != nil {
			CloseSites(roots)
			return nil, fmt.Errorf("open site %s: %w", name, err)
		}
		roots[name] = root
	}
	return roots, nil
}

func CloseSites(roots map[string]*os.Root) {
	for _, root := range roots {
		root.Close()
	}
}

func LoadDeploys(roots map[string]*os.Root) (map[string]bool, error) {
	deploys := make(map[string]bool)
	for host, root := range roots {
		f, err := root.Open(DeployFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("deploy marker for %s: %w", host, err)
		}
		f.Close()
		deploys[host] = true
	}
	return deploys, nil
}

func LoadRedirects(roots map[string]*os.Root) (map[string]string, error) {
	redirects := make(map[string]string)
	for host, root := range roots {
		f, err := root.Open(RedirectFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("redirect for %s: %w", host, err)
		}
		data, err := io.ReadAll(io.LimitReader(f, 4096))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("redirect for %s: %w", host, err)
		}
		target, err := parseRedirect(host, strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("redirect for %s: %w", host, err)
		}
		redirects[host] = target
	}
	return redirects, nil
}

func LoadProxies(roots map[string]*os.Root) (map[string]Upstream, error) {
	proxies := make(map[string]Upstream)
	for host, root := range roots {
		f, err := root.Open(ProxyFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("proxy for %s: %w", host, err)
		}
		data, err := io.ReadAll(io.LimitReader(f, 4096))
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("proxy for %s: %w", host, err)
		}
		up, err := parseProxy(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("proxy for %s: %w", host, err)
		}
		proxies[host] = up
	}
	return proxies, nil
}

func parseProxy(target string) (Upstream, error) {
	job, port, ok := strings.Cut(target, ":")
	n, err := strconv.ParseUint(port, 10, 16)
	if !ok || err != nil || n == 0 || !ValidHost(job) || strings.Contains(job, ".") {
		return Upstream{}, fmt.Errorf("%q must be a job id and a port, such as grafana:3000", target)
	}
	return Upstream{Job: job, Port: uint16(n)}, nil
}

func parseRedirect(host, target string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%q must start with http:// or https://", target)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%q must be a scheme, a hostname and an optional path", target)
	}
	clean := strings.TrimSuffix(path.Clean("/"+u.Path), "/")
	if strings.TrimSuffix(u.Path, "/") != clean {
		return "", fmt.Errorf("%q has an unclean path", target)
	}
	if hostOf(u.Host) == host {
		return "", fmt.Errorf("%q redirects to itself", target)
	}
	return u.Scheme + "://" + u.Host + clean, nil
}

func LoadCerts(dir string) (map[string]*tls.Certificate, error) {
	names, err := hostDirs(dir)
	if err != nil {
		return nil, err
	}
	certs := make(map[string]*tls.Certificate, len(names))
	for _, name := range names {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, name, CertFile), filepath.Join(dir, name, KeyFile))
		if err != nil {
			return nil, fmt.Errorf("certificate for %s: %w", name, err)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("certificate for %s: %w", name, err)
		}
		if err := leaf.VerifyHostname(name); err != nil {
			return nil, fmt.Errorf("certificate for %s: %w", name, err)
		}
		cert.Leaf = leaf
		certs[name] = &cert
	}
	return certs, nil
}

type indexOnly struct {
	fs.FS
}

func (i indexOnly) Open(name string) (fs.File, error) {
	f, err := i.FS.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if info.IsDir() {
		index, err := i.FS.Open(path.Join(name, "index.html"))
		if err != nil {
			f.Close()
			return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
		}
		index.Close()
	}
	return f, nil
}
