package join

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/corvad/warpstack/internal/cortical/certs"
	"github.com/corvad/warpstack/internal/cortical/httpd"
)

func treeDigest(dirs ...string) (string, error) {
	h := sha256.New()
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) && path == dir {
				return filepath.SkipAll
			}
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "%q %d\n", path, len(data))
			h.Write(data)
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("digest %s: %w", dir, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyTree(src, dst string, dirMode, fileMode fs.FileMode) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel != "." && strings.HasPrefix(d.Name(), ".") && d.Name() != ".well-known" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, dirMode)
		case d.Type().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, fileMode)
		default:
			return fmt.Errorf("%s is not a regular file or directory", path)
		}
	})
}

func contentDigest(dir string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %d\n", filepath.ToSlash(rel), len(data))
		h.Write(data)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func replaceTree(src, dst string, dirMode, fileMode fs.FileMode, keepOld bool, check func(staged string) error) (bool, error) {
	info, err := os.Stat(src)
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s is not a directory", src)
	}
	staged := dst + ".new"
	if err := os.RemoveAll(staged); err != nil {
		return false, err
	}
	defer os.RemoveAll(staged)
	if err := copyTree(src, staged, dirMode, fileMode); err != nil {
		return false, err
	}
	if err := check(staged); err != nil {
		return false, err
	}
	_, statErr := os.Stat(dst)
	exists := statErr == nil
	if exists {
		want, err := contentDigest(staged)
		if err != nil {
			return false, err
		}
		have, err := contentDigest(dst)
		if err != nil {
			return false, err
		}
		if want == have {
			return false, nil
		}
	}
	old := dst + oldSuffix
	if err := os.RemoveAll(old); err != nil {
		return false, err
	}
	if exists {
		if keepOld {
			err = os.Rename(dst, old)
		} else {
			err = os.RemoveAll(dst)
		}
		if err != nil {
			return false, err
		}
	}
	if err := os.Rename(staged, dst); err != nil {
		return false, err
	}
	return true, nil
}

const oldSuffix = ".old"

func installWeb(src, dst string, preserve ...string) (bool, error) {
	swapped, err := replaceTree(src, dst, 0o755, 0o644, true, func(staged string) error {
		for _, host := range preserve {
			if host == "" {
				continue
			}
			stagedHost := filepath.Join(staged, host)
			if _, err := os.Stat(stagedHost); err == nil {
				continue
			}
			existingHost := filepath.Join(dst, host)
			if info, err := os.Stat(existingHost); err == nil && info.IsDir() {
				if err := copyTree(existingHost, stagedHost, 0o755, 0o644); err != nil {
					return fmt.Errorf("preserve external site %s: %w", host, err)
				}
			}
		}
		roots, err := httpd.LoadSites(staged)
		if err != nil {
			return err
		}
		defer httpd.CloseSites(roots)
		_, err = httpd.LoadRedirects(roots)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("install sites from %s: %w", src, err)
	}
	return swapped, nil
}

func installTLS(src, dst string, now time.Time) error {
	loaded, err := httpd.LoadCerts(src)
	if err != nil {
		return fmt.Errorf("install certificates from %s: %w", src, err)
	}
	hosts := slices.Sorted(maps.Keys(loaded))
	for _, host := range hosts {
		if notAfter := loaded[host].Leaf.NotAfter; now.After(notAfter) {
			return fmt.Errorf("install certificates from %s: certificate for %s expired on %s", src, host, notAfter.Format(time.DateOnly))
		}
	}
	for _, host := range hosts {
		current, err := certs.Load(dst, host)
		if err == nil && current != nil && !loaded[host].Leaf.NotAfter.After(current.NotAfter) {
			continue
		}
		chain, key, err := certs.Read(src, host)
		if err != nil {
			return fmt.Errorf("install certificates from %s: %w", src, err)
		}
		if err := certs.Install(dst, host, chain, key); err != nil {
			return fmt.Errorf("install certificates from %s: %w", src, err)
		}
	}
	return nil
}
