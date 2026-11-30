package mesh

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

const keySize = 32

func decodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("key is %d bytes, want %d", len(b), keySize)
	}
	return b, nil
}

func ValidKey(s string) bool {
	_, err := decodeKey(s)
	return err == nil
}

func PublicKey(private string) (string, error) {
	b, err := decodeKey(private)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func ReadKey(path string) (private, public string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	private = strings.TrimSpace(string(data))
	public, err = PublicKey(private)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", path, err)
	}
	return private, public, nil
}

func LoadOrCreateKey(path string) (private, public string, err error) {
	private, public, err = ReadKey(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return private, public, err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate mesh key: %w", err)
	}
	private = base64.StdEncoding.EncodeToString(k.Bytes())
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("create mesh key: %w", err)
	}
	if _, err := f.WriteString(private + "\n"); err != nil {
		f.Close()
		os.Remove(path)
		return "", "", fmt.Errorf("write mesh key: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", "", fmt.Errorf("write mesh key: %w", err)
	}
	return private, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
