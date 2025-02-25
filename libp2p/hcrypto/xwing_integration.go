package hcrypto

import (
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// deriveFromSharedKey derives three symmetric keys from a shared key (from X-Wing).
// It uses HKDF with different context info strings for each key.
func deriveFromSharedKey(sharedKey []byte) (*SecretKey, *SecretKey, *SecretKey, error) {
	authInfo := []byte("XWing-AUTH")
	enc1Info := []byte("XWing-ENC1")
	enc2Info := []byte("XWing-ENC2")

	hkdfAuth := hkdf.New(sha3.New256, sharedKey, nil, authInfo)
	hkdfEnc1 := hkdf.New(sha3.New256, sharedKey, nil, enc1Info)
	hkdfEnc2 := hkdf.New(sha3.New256, sharedKey, nil, enc2Info)

	authKeyBytes := make([]byte, FinalKeySize)
	encKey1Bytes := make([]byte, FinalKeySize)
	encKey2Bytes := make([]byte, FinalKeySize)

	if _, err := io.ReadFull(hkdfAuth, authKeyBytes); err != nil {
		return nil, nil, nil, err
	}
	if _, err := io.ReadFull(hkdfEnc1, encKey1Bytes); err != nil {
		return nil, nil, nil, err
	}
	if _, err := io.ReadFull(hkdfEnc2, encKey2Bytes); err != nil {
		return nil, nil, nil, err
	}

	return NewSecretKey(authKeyBytes), NewSecretKey(encKey1Bytes), NewSecretKey(encKey2Bytes), nil
}
