package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const DefaultPort = 7400

type State struct {
	Version       int64     `json:"version"`
	SHA256        string    `json:"sha256,omitempty"`
	Size          int64     `json:"size,omitempty"`
	Held          bool      `json:"held,omitempty"`
	Healthy       bool      `json:"healthy"`
	FailedVersion int64     `json:"failed_version,omitempty"`
	Note          string    `json:"note,omitempty"`
	AppliedAt     time.Time `json:"applied_at"`
}

func (s State) Shareable() bool {
	return s.Version > 0 && s.Healthy && !s.Held
}

type Dir string

func (d Dir) Bundle() string          { return filepath.Join(string(d), "current.tar.gz") }
func (d Dir) Signature() string       { return filepath.Join(string(d), "current.sig") }
func (d Dir) StatePath() string       { return filepath.Join(string(d), "state.json") }
func (d Dir) Inbox() string           { return filepath.Join(string(d), "inbox") }
func (d Dir) PendingBundle() string   { return filepath.Join(d.Inbox(), "pending.tar.gz") }
func (d Dir) PendingSig() string      { return filepath.Join(d.Inbox(), "pending.sig") }
func (d Dir) Work(v int64) string     { return filepath.Join(string(d), fmt.Sprintf("work-%d", v)) }
func (d Dir) partial(n string) string { return filepath.Join(d.Inbox(), n+".part") }

func (d Dir) Load() (State, error) {
	data, err := os.ReadFile(d.StatePath())
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("release state: %w", err)
	}
	return s, nil
}

func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (d Dir) Save(s State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(d.StatePath(), append(data, '\n'), 0o600)
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
