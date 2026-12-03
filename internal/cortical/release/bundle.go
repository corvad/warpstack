package release

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	ConfigName    = "cluster.txtpb"
	ZonesName     = "zones"
	WebName       = "www"
	TLSName       = "tls"
	MeshName      = "mesh.local"
	SecretsName   = "secrets"
	BinaryName    = "corticald"
	MaxBundle     = 256 << 20
	maxBundleFile = 10000
)

type Input struct {
	ClusterDir string
	Secrets    string
	Binary     string
}

type entry struct {
	name string
	path string
	mode int64
}

func collect(in Input) ([]entry, error) {
	entries := []entry{
		{ConfigName, filepath.Join(in.ClusterDir, ConfigName), 0o644},
	}
	if in.Secrets != "" {
		entries = append(entries, entry{SecretsName, in.Secrets, 0o600})
	}
	if in.Binary != "" {
		entries = append(entries, entry{BinaryName, in.Binary, 0o755})
	}
	if _, err := os.Stat(filepath.Join(in.ClusterDir, MeshName)); err == nil {
		entries = append(entries, entry{MeshName, filepath.Join(in.ClusterDir, MeshName), 0o600})
	}
	zones, err := filepath.Glob(filepath.Join(in.ClusterDir, ZonesName, "*.zone"))
	if err != nil {
		return nil, err
	}
	if len(zones) == 0 {
		return nil, fmt.Errorf("no zone files in %s", filepath.Join(in.ClusterDir, ZonesName))
	}
	for _, z := range zones {
		entries = append(entries, entry{path.Join(ZonesName, filepath.Base(z)), z, 0o644})
	}
	trees := []struct {
		name     string
		mode     int64
		required bool
	}{{WebName, 0o644, true}, {TLSName, 0o600, false}}
	for _, tree := range trees {
		root := filepath.Join(in.ClusterDir, tree.name)
		if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) && !tree.required {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if p != root && strings.HasPrefix(d.Name(), ".") && d.Name() != ".well-known" {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file", p)
			}
			rel, err := filepath.Rel(in.ClusterDir, p)
			if err != nil {
				return err
			}
			entries = append(entries, entry{filepath.ToSlash(rel), p, tree.mode})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	return entries, nil
}

func Build(w io.Writer, in Input) error {
	entries, err := collect(in)
	if err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		data, err := os.ReadFile(e.path)
		if err != nil {
			return err
		}
		header := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0),
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func allowed(name string) (fs.FileMode, bool) {
	switch name {
	case ConfigName:
		return 0o644, true
	case SecretsName, MeshName:
		return 0o600, true
	case BinaryName:
		return 0o755, true
	}
	top, rest, ok := strings.Cut(name, "/")
	if !ok || rest == "" {
		return 0, false
	}
	switch top {
	case ZonesName, WebName:
		return 0o644, true
	case TLSName:
		return 0o600, true
	}
	return 0, false
}

func Extract(r io.Reader, dir string) error {
	gz, err := gzip.NewReader(io.LimitReader(r, MaxBundle))
	if err != nil {
		return fmt.Errorf("release bundle: %w", err)
	}
	tr := tar.NewReader(gz)
	var total int64
	for count := 0; ; count++ {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("release bundle: %w", err)
		}
		if count >= maxBundleFile {
			return errors.New("release bundle has too many files")
		}
		name := header.Name
		if header.Typeflag != tar.TypeReg || name != path.Clean(name) || path.IsAbs(name) || strings.Contains(name, "\\") || strings.HasPrefix(name, "../") || name == ".." {
			return fmt.Errorf("release bundle: entry %q is not allowed", name)
		}
		mode, ok := allowed(name)
		if !ok {
			return fmt.Errorf("release bundle: entry %q is not allowed", name)
		}
		total += header.Size
		if header.Size < 0 || total > MaxBundle {
			return errors.New("release bundle is too large when unpacked")
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		if _, err := io.CopyN(f, tr, header.Size); err != nil {
			f.Close()
			return fmt.Errorf("release bundle: %s: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}
