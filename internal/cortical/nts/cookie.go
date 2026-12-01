package nts

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const (
	cookieNonceSize = 16
	keyEpoch        = 24 * time.Hour
	cookieSize      = 4 + cookieNonceSize + sivTagSize + 4 + 2*sivKeySize
)

var errCookie = errors.New("nts: cookie not recognised")

type sessionKeys struct {
	aead uint16
	c2s  []byte
	s2c  []byte
}

type cookieJar struct {
	secret []byte
	mu     sync.Mutex
	keys   map[uint32]*siv
}

func newCookieJar(secret []byte) *cookieJar {
	return &cookieJar{secret: secret, keys: map[uint32]*siv{}}
}

func epochOf(t time.Time) uint32 {
	return uint32(t.Unix() / int64(keyEpoch/time.Second))
}

func (j *cookieJar) key(id uint32) (*siv, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if k := j.keys[id]; k != nil {
		return k, nil
	}
	var info [4]byte
	binary.BigEndian.PutUint32(info[:], id)
	raw, err := hkdf.Key(sha256.New, j.secret, []byte("warpstack nts cookie key v1"), string(info[:]), sivKeySize)
	if err != nil {
		return nil, err
	}
	k, err := newSIV(raw)
	if err != nil {
		return nil, err
	}
	for old := range j.keys {
		if old+2 < id || old > id+2 {
			delete(j.keys, old)
		}
	}
	j.keys[id] = k
	return k, nil
}

func (j *cookieJar) seal(keys sessionKeys, now time.Time) ([]byte, error) {
	id := epochOf(now)
	k, err := j.key(id)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+cookieNonceSize, cookieSize)
	binary.BigEndian.PutUint32(out, id)
	if _, err := rand.Read(out[4:]); err != nil {
		return nil, err
	}
	plain := make([]byte, 0, 4+2*sivKeySize)
	plain = binary.BigEndian.AppendUint16(plain, keys.aead)
	plain = append(plain, 0, 0)
	plain = append(plain, keys.c2s...)
	plain = append(plain, keys.s2c...)
	return append(out, k.seal(out[4:4+cookieNonceSize], plain, out[:4])...), nil
}

func (j *cookieJar) open(cookie []byte, now time.Time) (sessionKeys, error) {
	if len(cookie) != cookieSize {
		return sessionKeys{}, errCookie
	}
	id := binary.BigEndian.Uint32(cookie)
	current := epochOf(now)
	if id+1 < current || id > current+1 {
		return sessionKeys{}, errCookie
	}
	k, err := j.key(id)
	if err != nil {
		return sessionKeys{}, err
	}
	plain, err := k.open(cookie[4:4+cookieNonceSize], cookie[4+cookieNonceSize:], cookie[:4])
	if err != nil || len(plain) != 4+2*sivKeySize {
		return sessionKeys{}, errCookie
	}
	aead := binary.BigEndian.Uint16(plain)
	if aead != AEADAESSIVCMAC256 {
		return sessionKeys{}, errCookie
	}
	return sessionKeys{aead: aead, c2s: plain[4 : 4+sivKeySize], s2c: plain[4+sivKeySize:]}, nil
}
