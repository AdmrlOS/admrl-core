package hcrypto_101

import (
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// deriveSecureKeys derives two symmetric keys from a shared key (from X-Wing).
// It uses HKDF with different context info strings for client-to-server and server-to-client keys,
// and includes a transcript hash as salt for robust binding.
func deriveSecureKeys(sharedKey []byte, transcriptHash []byte, isClient bool) (writeKey *SecretKey, readKey *SecretKey, err error) {
	defer secureZero(sharedKey)

	// Define info strings based on perspective (client or server).
	// SECURITY FIX: Context strings updated to match Protocol ID v1.0.1.
	// This ensures key separation from the v1.0.0 implementation.
	var writeInfo, readInfo []byte
	if isClient {
		writeInfo = []byte("XWing-ClientWrite-v1.0.1")
		readInfo = []byte("XWing-ServerWrite-v1.0.1")
	} else {
		writeInfo = []byte("XWing-ServerWrite-v1.0.1")
		readInfo = []byte("XWing-ClientWrite-v1.0.1")
	}

	// Use the transcript hash as salt for the HKDF
	// Salt is optional in HKDF RFC 5869 but recommended when available. It helps ensure independence
	// of key material derived from the same IKM (sharedKey) but different contexts (transcripts).
	hkdfWrite := hkdf.New(sha3.New256, sharedKey, transcriptHash, writeInfo)
	hkdfRead := hkdf.New(sha3.New256, sharedKey, transcriptHash, readInfo)

	writeKeyBytes := make([]byte, FinalKeySize)
	readKeyBytes := make([]byte, FinalKeySize)

	if _, e := io.ReadFull(hkdfWrite, writeKeyBytes); e != nil {
		return nil, nil, fmt.Errorf("deriving write key: %w", e)
	}
	if _, e := io.ReadFull(hkdfRead, readKeyBytes); e != nil {
		secureZero(writeKeyBytes) // Clean up partially derived keys on error
		return nil, nil, fmt.Errorf("deriving read key: %w", e)
	}

	writeSK := NewSecretKey(writeKeyBytes)
	secureZero(writeKeyBytes) // Zero the intermediate buffer after copy

	readSK := NewSecretKey(readKeyBytes)
	secureZero(readKeyBytes) // Zero the intermediate buffer after copy

	return writeSK, readSK, nil
}
