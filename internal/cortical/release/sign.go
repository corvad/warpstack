package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	magic        = "warpstack-release 1"
	MaxSignature = 4096
)

type Manifest struct {
	Version int64
	SHA256  string
	Size    int64
}

func (m Manifest) body() string {
	return fmt.Sprintf("%s\nversion %d\nsha256 %s\nsize %d\n", magic, m.Version, m.SHA256, m.Size)
}

func GenerateKey() (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub), nil
}

func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("release key is not a base64 Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("release public key is not a base64 Ed25519 key")
	}
	return ed25519.PublicKey(key), nil
}

func PublicOf(private ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
}

func Sign(private ed25519.PrivateKey, m Manifest) []byte {
	body := m.body()
	return []byte(body + "signature " + base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(body))) + "\n")
}

func field(line, name string) (string, error) {
	value, ok := strings.CutPrefix(line, name+" ")
	if !ok || value == "" {
		return "", fmt.Errorf("release signature: missing %s", name)
	}
	return value, nil
}

func Verify(public ed25519.PublicKey, data []byte) (Manifest, error) {
	return VerifyAny([]ed25519.PublicKey{public}, data)
}

func VerifyAny(keys []ed25519.PublicKey, data []byte) (Manifest, error) {
	if len(keys) == 0 {
		return Manifest{}, errors.New("release signature: no trusted public keys configured")
	}
	if len(data) > MaxSignature {
		return Manifest{}, errors.New("release signature is too large")
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 6 || lines[5] != "" || lines[0] != magic {
		return Manifest{}, errors.New("release signature is malformed")
	}
	var m Manifest
	version, err := field(lines[1], "version")
	if err != nil {
		return Manifest{}, err
	}
	if m.Version, err = strconv.ParseInt(version, 10, 64); err != nil || m.Version <= 0 {
		return Manifest{}, errors.New("release signature: bad version")
	}
	if m.SHA256, err = field(lines[2], "sha256"); err != nil {
		return Manifest{}, err
	}
	if sum, err := hex.DecodeString(m.SHA256); err != nil || len(sum) != sha256.Size {
		return Manifest{}, errors.New("release signature: bad sha256")
	}
	size, err := field(lines[3], "size")
	if err != nil {
		return Manifest{}, err
	}
	if m.Size, err = strconv.ParseInt(size, 10, 64); err != nil || m.Size <= 0 {
		return Manifest{}, errors.New("release signature: bad size")
	}
	encoded, err := field(lines[4], "signature")
	if err != nil {
		return Manifest{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Manifest{}, errors.New("release signature: bad signature encoding")
	}
	if string(data) != m.body()+lines[4]+"\n" {
		return Manifest{}, errors.New("release signature is not in canonical form")
	}
	body := []byte(m.body())
	for _, pub := range keys {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, body, sig) {
			return m, nil
		}
	}
	return Manifest{}, errors.New("release signature does not verify against the pinned key")
}

func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func VerifyFiles(public ed25519.PublicKey, bundle, signature string) (Manifest, error) {
	return VerifyFilesAny([]ed25519.PublicKey{public}, bundle, signature)
}

func VerifyFilesAny(keys []ed25519.PublicKey, bundle, signature string) (Manifest, error) {
	data, err := os.ReadFile(signature)
	if err != nil {
		return Manifest{}, err
	}
	m, err := VerifyAny(keys, data)
	if err != nil {
		return Manifest{}, err
	}
	sum, size, err := HashFile(bundle)
	if err != nil {
		return Manifest{}, err
	}
	if size != m.Size || sum != m.SHA256 {
		return Manifest{}, errors.New("release bundle does not match its signed checksum")
	}
	return m, nil
}
