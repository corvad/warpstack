package certs

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/corvad/warpstack/internal/cortical/release"
)

const (
	stagedDir   = "certs"
	readyMarker = "certs.ready"
)

func ReadyPath(inbox string) string {
	return filepath.Join(inbox, readyMarker)
}

type Store struct {
	TLSDir    string
	WebDir    string
	ZoneDir   string
	Wildcards func() []string
	Inbox     string
	Roots     *x509.CertPool
	Now       func() time.Time
}

func (s *Store) wildcards() []string {
	if s.Wildcards == nil {
		return nil
	}
	return s.Wildcards()
}

func (s *Store) serves(host string) bool {
	hosts, err := Names(s.WebDir, s.wildcards())
	return err == nil && slices.Contains(hosts, host)
}

func (s *Store) wildcard(host string) bool {
	return slices.Contains(s.wildcards(), host)
}

func (s *Store) List() ([]release.CertInfo, error) {
	hosts, err := Names(s.WebDir, s.wildcards())
	if err != nil {
		return nil, err
	}
	out := make([]release.CertInfo, 0, len(hosts))
	for _, host := range hosts {
		info := release.CertInfo{Host: host}
		if c, err := Load(s.TLSDir, host); err == nil && c != nil {
			info.NotAfter, info.Sum = c.NotAfter.Unix(), c.Sum
		}
		out = append(out, info)
	}
	return out, nil
}

func (s *Store) Read(host string) (chain, key []byte, err error) {
	if !s.serves(host) {
		return nil, nil, fmt.Errorf("%s is not served here", host)
	}
	return Read(s.TLSDir, host)
}

func (s *Store) Stage(host string, chain, key []byte) error {
	if !s.serves(host) {
		return fmt.Errorf("%s is not served here", host)
	}
	candidate, err := Verify(host, chain, key, s.Roots, s.Now())
	if err != nil {
		return err
	}
	current, err := Load(s.TLSDir, host)
	if err != nil {
		current = nil
	}
	if !Better(candidate, current, s.wildcard(host)) {
		return nil
	}
	if err := Install(filepath.Join(s.Inbox, stagedDir), host, chain, key); err != nil {
		return err
	}
	return os.WriteFile(ReadyPath(s.Inbox), nil, 0o600)
}

func (s *Store) ApplyStaged() (installed []string, err error) {
	if err := os.Remove(ReadyPath(s.Inbox)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	root := filepath.Join(s.Inbox, stagedDir)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var failures []error
	for _, e := range entries {
		host := e.Name()
		staged := filepath.Join(root, host)
		if !e.IsDir() || !s.serves(host) {
			os.RemoveAll(staged)
			continue
		}
		chain, key, err := Read(root, host)
		if err == nil {
			var ok bool
			if ok, err = Offer(s.TLSDir, host, chain, key, s.Roots, s.Now(), s.wildcard(host)); ok {
				installed = append(installed, host)
			}
		}
		if err != nil {
			failures = append(failures, err)
		}
		os.RemoveAll(staged)
	}
	return installed, errors.Join(failures...)
}
