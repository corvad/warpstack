package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	ChainFile      = "fullchain.pem"
	KeyFile        = "privkey.pem"
	renewStagger   = 4 * time.Hour
	missingStagger = time.Hour
	MaxPEM         = 64 << 10
)

type Cert struct {
	Host      string
	NotBefore time.Time
	NotAfter  time.Time
	Sum       string
	Wildcard  bool
}

func covers(leaf *x509.Certificate, host string) bool {
	return leaf.VerifyHostname("wildcard-probe."+host) == nil
}

func Better(candidate Cert, current *Cert, wildcard bool) bool {
	if wildcard && !candidate.Wildcard {
		return false
	}
	if wildcard && current != nil && !current.Wildcard {
		return true
	}
	return Newer(candidate, current)
}

func Name(host string, wildcards []string) string {
	if slices.Contains(wildcards, host) {
		return host
	}
	if _, parent, ok := strings.Cut(host, "."); ok && slices.Contains(wildcards, parent) {
		return parent
	}
	return host
}

func Names(webDir string, wildcards []string) ([]string, error) {
	hosts, err := Hosts(webDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, host := range hosts {
		if name := Name(host, wildcards); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func sum(chain []byte) string {
	h := sha256.Sum256(chain)
	return hex.EncodeToString(h[:])
}

func Verify(host string, chain, key []byte, roots *x509.CertPool, now time.Time) (Cert, error) {
	if len(chain) > MaxPEM || len(key) > MaxPEM {
		return Cert{}, errors.New("certificate or key is too large")
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return Cert{}, fmt.Errorf("certificate for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Cert{}, fmt.Errorf("certificate for %s: %w", host, err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return Cert{}, fmt.Errorf("certificate chain for %s: %w", host, err)
		}
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return Cert{}, fmt.Errorf("certificate for %s is not trusted: %w", host, err)
	}
	return Cert{Host: host, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Sum: sum(chain), Wildcard: covers(leaf, host)}, nil
}

func Read(tlsDir, host string) (chain, key []byte, err error) {
	if chain, err = os.ReadFile(filepath.Join(tlsDir, host, ChainFile)); err != nil {
		return nil, nil, err
	}
	if key, err = os.ReadFile(filepath.Join(tlsDir, host, KeyFile)); err != nil {
		return nil, nil, err
	}
	return chain, key, nil
}

func Load(tlsDir, host string) (*Cert, error) {
	chain, key, err := Read(tlsDir, host)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, fmt.Errorf("certificate for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("certificate for %s: %w", host, err)
	}
	return &Cert{Host: host, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, Sum: sum(chain), Wildcard: covers(leaf, host)}, nil
}

func Newer(candidate Cert, current *Cert) bool {
	return current == nil || candidate.NotAfter.After(current.NotAfter)
}

func Install(tlsDir, host string, chain, key []byte) error {
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return err
	}
	staged, err := os.MkdirTemp(tlsDir, ".new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staged)
	if err := os.WriteFile(filepath.Join(staged, ChainFile), chain, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staged, KeyFile), key, 0o600); err != nil {
		return err
	}
	target := filepath.Join(tlsDir, host)
	old := filepath.Join(tlsDir, ".old-"+host)
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if err := os.Rename(target, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		os.Rename(old, target)
		return err
	}
	return os.RemoveAll(old)
}

func Offer(tlsDir, host string, chain, key []byte, roots *x509.CertPool, now time.Time, wildcard bool) (bool, error) {
	candidate, err := Verify(host, chain, key, roots, now)
	if err != nil {
		return false, err
	}
	current, err := Load(tlsDir, host)
	if err != nil {
		current = nil
	}
	if !Better(candidate, current, wildcard) {
		return false, nil
	}
	return true, Install(tlsDir, host, chain, key)
}

func Hosts(webDir string) ([]string, error) {
	entries, err := os.ReadDir(webDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			hosts = append(hosts, e.Name())
		}
	}
	return hosts, nil
}

func Prune(tlsDir string, hosts []string) error {
	entries, err := os.ReadDir(tlsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || slices.Contains(hosts, e.Name()) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(tlsDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func Rank(self string, peers []string) int {
	all := append([]string{self}, peers...)
	slices.Sort(all)
	return slices.Index(all, self)
}

func RenewAt(c *Cert, siteSince time.Time, rank int) time.Time {
	if c == nil {
		return siteSince.Add(time.Duration(rank) * missingStagger)
	}
	lifetime := c.NotAfter.Sub(c.NotBefore)
	return c.NotBefore.Add(lifetime * 2 / 3).Add(time.Duration(rank) * renewStagger)
}

func ParseAccountKey(secret string) (crypto.Signer, error) {
	data := []byte(strings.TrimSpace(secret))
	if decoded, err := base64.StdEncoding.DecodeString(string(data)); err == nil {
		data = decoded
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("ACME account key is not PEM, or base64 of PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("ACME account key is not an RSA or ECDSA private key")
	}
	switch key := parsed.(type) {
	case *rsa.PrivateKey:
		return key, nil
	case *ecdsa.PrivateKey:
		return key, nil
	}
	return nil, errors.New("ACME account key is not an RSA or ECDSA private key")
}
