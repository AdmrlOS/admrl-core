package hcrypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// EncryptedMessage holds the output of Encrypt.
type EncryptedMessage struct {
	Nonce      []byte
	Ciphertext []byte
	Tag        []byte
}

// serializeEncryptedMessage writes an EncryptedMessage to a byte slice.
func serializeEncryptedMessage(em *EncryptedMessage) []byte {
	var buf bytes.Buffer
	buf.Write(em.Nonce)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(em.Ciphertext)))
	buf.Write(lenBuf)
	buf.Write(em.Ciphertext)
	buf.Write(em.Tag)
	return buf.Bytes()
}

// deserializeEncryptedMessage parses an EncryptedMessage from bytes.
func deserializeEncryptedMessage(data []byte) (*EncryptedMessage, error) {
	if len(data) < NonceSize+4+TagSize {
		return nil, errors.New("encrypted message too short")
	}
	nonce := data[:NonceSize]
	ctLen := binary.BigEndian.Uint32(data[NonceSize : NonceSize+4])
	expected := NonceSize + 4 + int(ctLen) + TagSize
	if len(data) != expected {
		return nil, errors.New("invalid encrypted message length")
	}
	ciphertext := data[NonceSize+4 : NonceSize+4+int(ctLen)]
	tag := data[NonceSize+4+int(ctLen):]
	return &EncryptedMessage{Nonce: nonce, Ciphertext: ciphertext, Tag: tag}, nil
}

// Encrypt encrypts a message using two layers of ChaCha20Poly1305 AEAD plus HMAC.
func Encrypt(message []byte, encKey1, encKey2, authKey *SecretKey) (*EncryptedMessage, error) {
	if len(message) > MaxMessageSize {
		return nil, errors.New("message exceeds maximum size")
	}
	if err := encKey1.Use(); err != nil {
		return nil, err
	}
	if err := encKey2.Use(); err != nil {
		return nil, err
	}
	if err := authKey.Use(); err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	cipher1, err := chacha20poly1305.New(encKey1.Value)
	if err != nil {
		return nil, err
	}
	intermediate := cipher1.Seal(nil, nonce, message, nil)
	cipher2, err := chacha20poly1305.New(encKey2.Value)
	if err != nil {
		return nil, err
	}
	nonce2 := make([]byte, NonceSize)
	h := hkdf.New(sha3.New256, nonce, nil, []byte("NONCE2"))
	if _, err := io.ReadFull(h, nonce2); err != nil {
		return nil, err
	}
	ciphertext := cipher2.Seal(nil, nonce2, intermediate, nil)
	mac := hmac.New(sha3.New256, authKey.Value)
	mac.Write(nonce)
	mac.Write(ciphertext)
	tag := mac.Sum(nil)[:TagSize]
	return &EncryptedMessage{Nonce: nonce, Ciphertext: ciphertext, Tag: tag}, nil
}

// Decrypt decrypts an EncryptedMessage.
func Decrypt(em *EncryptedMessage, encKey1, encKey2, authKey *SecretKey) ([]byte, error) {
	if err := encKey1.Use(); err != nil {
		return nil, err
	}
	if err := encKey2.Use(); err != nil {
		return nil, err
	}
	if err := authKey.Use(); err != nil {
		return nil, err
	}
	mac := hmac.New(sha3.New256, authKey.Value)
	mac.Write(em.Nonce)
	mac.Write(em.Ciphertext)
	expectedTag := mac.Sum(nil)[:TagSize]
	if subtle.ConstantTimeCompare(em.Tag, expectedTag) != 1 {
		return nil, errors.New("decryption failed: authentication tag mismatch")
	}
	nonce2 := make([]byte, NonceSize)
	hk := hkdf.New(sha3.New256, em.Nonce, nil, []byte("NONCE2"))
	if _, err := io.ReadFull(hk, nonce2); err != nil {
		return nil, err
	}
	cipher2, err := chacha20poly1305.New(encKey2.Value)
	if err != nil {
		return nil, err
	}
	intermediate, err := cipher2.Open(nil, nonce2, em.Ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed: second layer decryption")
	}
	cipher1, err := chacha20poly1305.New(encKey1.Value)
	if err != nil {
		return nil, err
	}
	plaintext, err := cipher1.Open(nil, em.Nonce, intermediate, nil)
	if err != nil {
		return nil, errors.New("decryption failed: first layer decryption")
	}
	return plaintext, nil
}

// SecretKey holds a key value and enforces usage limits.
type SecretKey struct {
	Value   []byte
	created int64
	used    uint32
}

// NewSecretKey returns a new SecretKey.
func NewSecretKey(value []byte) *SecretKey {
	sk := &SecretKey{
		Value:   value,
		created: time.Now().Unix(),
		used:    0,
	}
	runtime.SetFinalizer(sk, func(sk *SecretKey) {
		if sk.Value != nil {
			secureZero(sk.Value)
		}
	})
	return sk
}

// Use increments the usage counter, failing if limits are exceeded.
func (sk *SecretKey) Use() error {
	const MaxKeyAge = 24 * time.Hour
	const MaxKeyUses = 1000
	if time.Since(time.Unix(sk.created, 0)) > MaxKeyAge {
		return errors.New("key expired")
	}
	// (Atomic increment omitted for brevity.)
	sk.used++
	if sk.used > MaxKeyUses {
		return errors.New("key usage limit exceeded")
	}
	return nil
}

// Clear zeroes out the key value.
func (sk *SecretKey) Clear() {
	if sk.Value != nil {
		secureZero(sk.Value)
		sk.Value = nil
	}
}
