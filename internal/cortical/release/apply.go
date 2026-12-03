package release

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

type Applier struct {
	Dir        Dir
	PublicKey  ed25519.PublicKey
	PublicKeys []ed25519.PublicKey
	Installed  string
	Run        func(ctx context.Context, name string, args ...string) error
	Logger     *slog.Logger
	Now        func() time.Time
}

func (a *Applier) keys() []ed25519.PublicKey {
	if len(a.PublicKeys) > 0 {
		return a.PublicKeys
	}
	if len(a.PublicKey) > 0 {
		return []ed25519.PublicKey{a.PublicKey}
	}
	return nil
}

var ErrNotNewer = errors.New("release is not newer than the one installed")

func (a *Applier) Apply(ctx context.Context, bundle, signature string, hold bool) (Manifest, error) {
	m, err := VerifyFilesAny(a.keys(), bundle, signature)
	if err != nil {
		return Manifest{}, err
	}
	state, err := a.Dir.Load()
	if err != nil {
		return m, err
	}
	if m.Version <= state.Version {
		return m, fmt.Errorf("%w: have %d, offered %d", ErrNotNewer, state.Version, m.Version)
	}
	work := a.Dir.Work(m.Version)
	if err := os.RemoveAll(work); err != nil {
		return m, err
	}
	defer os.RemoveAll(work)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return m, err
	}
	f, err := os.Open(bundle)
	if err != nil {
		return m, err
	}
	err = Extract(f, work)
	f.Close()
	if err != nil {
		return m, a.fail(state, m, err)
	}

	joiner := a.Installed
	if shipped := filepath.Join(work, BinaryName); fileExists(shipped) {
		joiner = shipped
	}
	a.Logger.Info("applying release", "version", m.Version, "hold", hold)
	if err := a.Run(ctx, joiner, "join", "--bundle", work); err != nil {
		return m, a.fail(state, m, fmt.Errorf("join: %w", err))
	}

	if err := copyFile(bundle, a.Dir.Bundle(), 0o600); err != nil {
		return m, err
	}
	sig, err := os.ReadFile(signature)
	if err != nil {
		return m, err
	}
	if err := writeAtomic(a.Dir.Signature(), sig, 0o600); err != nil {
		return m, err
	}
	next := State{Version: m.Version, SHA256: m.SHA256, Size: m.Size, Held: hold, Healthy: true, AppliedAt: a.Now()}
	checkErr := a.Run(ctx, a.Installed, "selfcheck", "--wait", "120s")
	if checkErr != nil {
		next.Healthy = false
		next.Note = "applied, but the self-check failed: " + checkErr.Error()
	}
	if err := a.Dir.Save(next); err != nil {
		return m, err
	}
	if checkErr != nil {
		return m, fmt.Errorf("release %d is applied but unhealthy: %w", m.Version, checkErr)
	}
	a.Logger.Info("release applied", "version", m.Version, "held", hold)
	return m, nil
}

func (a *Applier) fail(state State, m Manifest, cause error) error {
	state.FailedVersion = m.Version
	state.Note = fmt.Sprintf("release %d was rejected: %v", m.Version, cause)
	if err := a.Dir.Save(state); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func (a *Applier) ApplyPending(ctx context.Context, delay time.Duration) error {
	bundle, signature := a.Dir.PendingBundle(), a.Dir.PendingSig()
	defer os.Remove(bundle)
	defer os.Remove(signature)
	if !fileExists(signature) || !fileExists(bundle) {
		return nil
	}
	m, err := VerifyFilesAny(a.keys(), bundle, signature)
	if err != nil {
		return fmt.Errorf("pending release: %w", err)
	}
	state, err := a.Dir.Load()
	if err != nil {
		return err
	}
	if m.Version <= state.Version {
		return nil
	}
	if delay > 0 {
		a.Logger.Info("release received, waiting before applying", "version", m.Version, "delay", delay.Round(time.Second))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	_, err = a.Apply(ctx, bundle, signature, false)
	if errors.Is(err, ErrNotNewer) {
		return nil
	}
	return err
}

func (d Dir) Promote() (State, error) {
	state, err := d.Load()
	if err != nil {
		return State{}, err
	}
	if state.Version == 0 {
		return state, errors.New("no release is installed on this node")
	}
	if !state.Healthy {
		return state, fmt.Errorf("release %d is not healthy here: %s", state.Version, state.Note)
	}
	state.Held = false
	return state, d.Save(state)
}

func (d Dir) Prepare() error {
	if err := os.MkdirAll(d.Inbox(), 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(string(d))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && len(e.Name()) > 5 && e.Name()[:5] == "work-" {
			os.RemoveAll(filepath.Join(string(d), e.Name()))
		}
	}
	return nil
}
