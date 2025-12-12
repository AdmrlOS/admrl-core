package hcrypto_101

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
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
	if len(data) < NonceSize+4 { // Minimum for Nonce and length field
		return nil, errors.New("encrypted message too short for nonce and length")
	}

	nonce := data[:NonceSize]
	ctLen32 := binary.BigEndian.Uint32(data[NonceSize : NonceSize+4])

	if ctLen32 > MaxMessageSize {
		return nil, fmt.Errorf("declared ciphertext length (%d) exceeds maximum message size (%d)", ctLen32, MaxMessageSize)
	}
	ctLen := int(ctLen32)

	// Expected total length includes Nonce, 4-byte length, ciphertext, and Tag
	expectedTotalLen := NonceSize + 4 + ctLen + TagSize
	if len(data) != expectedTotalLen {
		return nil, fmt.Errorf("encrypted message length mismatch: received %d bytes, expected %d (Nonce:%d + LenField:4 + Ciphertext:%d + Tag:%d)",
			len(data), expectedTotalLen, NonceSize, ctLen, TagSize)
	}

	ciphertextStart := NonceSize + 4
	ciphertextEnd := ciphertextStart + ctLen
	ciphertext := data[ciphertextStart:ciphertextEnd]
	tag := data[ciphertextEnd:] // This will be data[expectedTotalLen-TagSize : expectedTotalLen]

	// Tag length is implicitly checked by len(data) == expectedTotalLen,
	// but an explicit check can be clearer if TagSize is variable (not here)
	// if len(tag) != TagSize {
	//	 return nil, errors.New("malformed encrypted message: incorrect tag length")
	// }

	return &EncryptedMessage{Nonce: nonce, Ciphertext: ciphertext, Tag: tag}, nil
}

// Encrypt encrypts a message using a single layer of ChaCha20Poly1305 AEAD.
// The nonce must be unique for each call with the same key.
func Encrypt(message []byte, encKey1 *SecretKey, nonce []byte) (*EncryptedMessage, error) {
	// encKey2 and authKey are no longer used by this function, and are ignored.
	if len(message) > MaxMessageSize {
		return nil, errors.New("message exceeds maximum size")
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("invalid nonce size: got %d, want %d", len(nonce), NonceSize)
	}
	if err := encKey1.Use(); err != nil { // Only encKey1 is used for the AEAD
		return nil, err
	}

	cipher, err := chacha20poly1305.New(encKey1.Value)
	if err != nil {
		return nil, err
	}

	// AEAD.Seal appends ciphertext then tag.
	// If dst is nil, it allocates.
	// sealedData = actual_ciphertext || tag
	sealedData := cipher.Seal(nil, nonce, message, nil)

	// Split sealedData into actual ciphertext and tag for the EncryptedMessage struct.
	// chacha20poly1305.TagSize is 16, which should match constants.TagSize
	if len(sealedData) < TagSize {
		// This should not happen if Seal succeeds and message is not excessively large
		// leading to an unexpected output from Seal, or if TagSize is misconfigured.
		return nil, errors.New("sealed data too short to contain tag")
	}
	actualCiphertext := sealedData[:len(sealedData)-TagSize]
	tag := sealedData[len(sealedData)-TagSize:]

	return &EncryptedMessage{Nonce: nonce, Ciphertext: actualCiphertext, Tag: tag}, nil
}

// Decrypt decrypts an EncryptedMessage encrypted with a single ChaCha20Poly1305 layer.
func Decrypt(em *EncryptedMessage, encKey1 *SecretKey) ([]byte, error) {
	// encKey2 and authKey are no longer used by this function, but kept in signature for API compatibility.
	if err := encKey1.Use(); err != nil { // Only encKey1 is used for the AEAD
		return nil, err
	}

	cipher, err := chacha20poly1305.New(encKey1.Value)
	if err != nil {
		return nil, err
	}

	// Reconstruct the combined ciphertext+tag slice for AEAD.Open
	combinedCiphertextAndTag := make([]byte, 0, len(em.Ciphertext)+len(em.Tag))
	combinedCiphertextAndTag = append(combinedCiphertextAndTag, em.Ciphertext...)
	combinedCiphertextAndTag = append(combinedCiphertextAndTag, em.Tag...)

	plaintext, err := cipher.Open(nil, em.Nonce, combinedCiphertextAndTag, nil)
	if err != nil {
		// Error from Open is typically an authentication failure.
		return nil, errors.New("decryption failed: AEAD authentication error")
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
		Value:   make([]byte, len(value)), // Create a copy
		created: time.Now().Unix(),
		used:    0,
	}
	copy(sk.Value, value)

	// SECURITY FIX: Removed runtime.SetFinalizer.
	// Finalizers are unpredictable and may not run before program exit.
	// We now rely on explicit Clear() calls in Transport.Close().

	return sk
}

// Use increments the usage counter, failing if limits are exceeded.
func (sk *SecretKey) Use() error {
	const MaxKeyAge = 24 * time.Hour
	// SECURITY FIX: Re-enabled usage limits.
	// Even with 64-bit nonces, limiting key usage is a defense-in-depth
	// against key compromise analysis.
	const MaxKeyUses = 1 << 30 // ~1 Billion messages per session is a safe, high upper bound.

	if time.Since(time.Unix(sk.created, 0)) > MaxKeyAge {
		return errors.New("key expired")
	}

	// Atomic increment and check
	newCount := atomic.AddUint32(&sk.used, 1)
	if newCount > MaxKeyUses {
		return errors.New("key usage limit exceeded")
	}

	return nil
}

// Clear zeroes out the key value.
// This MUST be called explicitly when the session ends.
func (sk *SecretKey) Clear() {
	if sk.Value != nil {
		secureZero(sk.Value)
		sk.Value = nil
	}
	// Reset stats to prevent reuse if somehow referenced again
	sk.created = 0
	sk.used = 0xFFFFFFFF
}
