package nts

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

const (
	AEADAESSIVCMAC256 uint16 = 15
	sivKeySize               = 32
	sivTagSize               = 16
)

var errOpen = errors.New("nts: message authentication failed")

type siv struct {
	mac cipher.Block
	ctr cipher.Block
	k1  [16]byte
	k2  [16]byte
}

func newSIV(key []byte) (*siv, error) {
	if len(key) != sivKeySize {
		return nil, errors.New("nts: AES-SIV-CMAC-256 needs a 32 byte key")
	}
	mac, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	ctr, err := aes.NewCipher(key[16:])
	if err != nil {
		return nil, err
	}
	s := &siv{mac: mac, ctr: ctr}
	var l [16]byte
	mac.Encrypt(l[:], l[:])
	s.k1 = dbl(l)
	s.k2 = dbl(s.k1)
	return s, nil
}

func dbl(b [16]byte) [16]byte {
	var out [16]byte
	carry := b[0] >> 7
	for i := 0; i < 15; i++ {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[15] = b[15] << 1
	out[15] ^= 0x87 * carry
	return out
}

func (s *siv) cmac(msg []byte) [16]byte {
	var x [16]byte
	n := len(msg)
	full := n > 0 && n%16 == 0
	blocks := (n + 15) / 16
	if blocks == 0 {
		blocks = 1
	}
	for i := 0; i < blocks-1; i++ {
		subtle.XORBytes(x[:], x[:], msg[16*i:16*i+16])
		s.mac.Encrypt(x[:], x[:])
	}
	var last [16]byte
	rest := msg[16*(blocks-1):]
	if full {
		copy(last[:], rest)
		subtle.XORBytes(last[:], last[:], s.k1[:])
	} else {
		copy(last[:], rest)
		last[len(rest)] = 0x80
		subtle.XORBytes(last[:], last[:], s.k2[:])
	}
	subtle.XORBytes(x[:], x[:], last[:])
	s.mac.Encrypt(x[:], x[:])
	return x
}

func (s *siv) s2v(ad [][]byte, plaintext []byte) [16]byte {
	var zero [16]byte
	d := s.cmac(zero[:])
	for _, a := range ad {
		d = dbl(d)
		m := s.cmac(a)
		subtle.XORBytes(d[:], d[:], m[:])
	}
	if len(plaintext) >= 16 {
		t := make([]byte, len(plaintext))
		copy(t, plaintext)
		subtle.XORBytes(t[len(t)-16:], t[len(t)-16:], d[:])
		return s.cmac(t)
	}
	d = dbl(d)
	var t [16]byte
	copy(t[:], plaintext)
	t[len(plaintext)] = 0x80
	subtle.XORBytes(t[:], t[:], d[:])
	return s.cmac(t[:])
}

func (s *siv) stream(iv [16]byte, dst, src []byte) {
	q := iv
	q[8] &= 0x7f
	q[12] &= 0x7f
	cipher.NewCTR(s.ctr, q[:]).XORKeyStream(dst, src)
}

func (s *siv) seal(nonce, plaintext, ad []byte) []byte {
	parts := [][]byte{ad}
	if len(nonce) > 0 {
		parts = append(parts, nonce)
	}
	v := s.s2v(parts, plaintext)
	out := make([]byte, sivTagSize+len(plaintext))
	copy(out, v[:])
	s.stream(v, out[sivTagSize:], plaintext)
	return out
}

func (s *siv) open(nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(ciphertext) < sivTagSize {
		return nil, errOpen
	}
	var v [16]byte
	copy(v[:], ciphertext)
	plaintext := make([]byte, len(ciphertext)-sivTagSize)
	s.stream(v, plaintext, ciphertext[sivTagSize:])
	parts := [][]byte{ad}
	if len(nonce) > 0 {
		parts = append(parts, nonce)
	}
	want := s.s2v(parts, plaintext)
	if subtle.ConstantTimeCompare(want[:], v[:]) != 1 {
		return nil, errOpen
	}
	return plaintext, nil
}
