package dual

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/cloudflare/circl/sign/eddilithium2"
	corecrypto "github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

const DualKey = 101

var defaultLogger *zap.Logger // Changed type to *zap.Logger

// SetLogger allows setting a global logger for this package
func SetLogger(logger *zap.Logger) { // Changed parameter type to *zap.Logger
	if logger != nil {
		defaultLogger = logger
	} else {
		// Fallback to Nop if nil is explicitly passed
		defaultLogger = zap.NewNop()
	}
}

// Initialize defaultLogger to Nop logger initially
func init() {
	if defaultLogger == nil {
		defaultLogger = zap.NewNop()
	}
	// Add debug logging for registration using the initialized defaultLogger
	defaultLogger.Info("Registering dual key unmarshallers", zap.Int("keyType", DualKey))
	corecrypto.PubKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPublicKey
	corecrypto.PrivKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPrivateKey
}

// KeyPairFile represents the structure for storing keys
type KeyPairFile struct {
	ClassicPrivate   []byte
	DilithiumPrivate []byte
}

type DualPublicKey struct {
	ClassicKey   corecrypto.PubKey
	DilithiumKey eddilithium2.PublicKey
	cached       []byte
	logger       *zap.Logger // Changed type to *zap.Logger
}

type DualPrivateKey struct {
	ClassicKey   corecrypto.PrivKey
	DilithiumKey eddilithium2.PrivateKey
	logger       *zap.Logger // Changed type to *zap.Logger
}

// SaveKeyPair saves the key pair to disk
func SaveKeyPair(privKey *DualPrivateKey, filePath string) error {
	// Use the key's logger, falling back to default if nil (though it should ideally be set)
	logger := getLogger(privKey)

	classicPrivRaw, err := corecrypto.MarshalPrivateKey(privKey.ClassicKey)
	if err != nil {
		logger.Error("Failed to marshal classic private key", zap.Error(err))
		return err
	}

	var dilithiumPrivPackedArray [eddilithium2.PrivateKeySize]byte
	privKey.DilithiumKey.Pack(&dilithiumPrivPackedArray)
	// Defer zeroing of the array, its contents will be copied for marshalling.
	defer zeroByteArray(dilithiumPrivPackedArray[:])

	kp := KeyPairFile{
		ClassicPrivate:   classicPrivRaw,
		DilithiumPrivate: dilithiumPrivPackedArray[:], // Store a slice of the packed key
	}

	data, err := json.Marshal(kp)
	if err != nil {
		logger.Error("Failed to marshal key pair file", zap.Error(err))
		return err
	}
	// The array dilithiumPrivPackedArray will be zeroed by the defer statement
	// after this function returns.

	err = os.MkdirAll(filepath.Dir(filePath), 0700)
	if err != nil {
		logger.Error("Failed to create directory for key file", zap.String("path", filepath.Dir(filePath)), zap.Error(err))
		return err
	}

	logger.Info("Saving key pair", zap.String("path", filePath))
	return os.WriteFile(filePath, data, 0600)
}

// LoadKeyPair loads a key pair from disk
func LoadKeyPair(filePath string) (*DualPrivateKey, *DualPublicKey, error) { // filePath was filepath
	// Use the package-level default logger for loading operation
	defaultLogger.Info("Loading key pair", zap.String("path", filePath)) // filePath was filepath

	data, err := os.ReadFile(filePath)
	if err != nil {
		defaultLogger.Error("Failed to read key file", zap.String("path", filePath), zap.Error(err)) // filePath was filepath
		return nil, nil, err
	}

	var kp KeyPairFile
	if err := json.Unmarshal(data, &kp); err != nil {
		defaultLogger.Error("Failed to unmarshal key file", zap.Error(err))
		return nil, nil, err
	}
	// Zero the raw data from file after unmarshalling kp
	zeroByteArray(data)

	classicPriv, err := corecrypto.UnmarshalPrivateKey(kp.ClassicPrivate)
	if err != nil {
		defaultLogger.Error("Failed to unmarshal classic private key", zap.Error(err))
		// Zero potentially sensitive but malformed key data before returning
		zeroByteArray(kp.DilithiumPrivate)
		return nil, nil, err
	}

	if len(kp.DilithiumPrivate) != eddilithium2.PrivateKeySize {
		err = fmt.Errorf("dilithium private key from file has incorrect size: got %d, want %d", len(kp.DilithiumPrivate), eddilithium2.PrivateKeySize)
		defaultLogger.Error("Invalid Dilithium private key size from file", zap.Error(err), zap.Int("got", len(kp.DilithiumPrivate)), zap.Int("want", eddilithium2.PrivateKeySize))
		// Zero potentially sensitive but malformed key data before returning
		zeroByteArray(kp.DilithiumPrivate)
		return nil, nil, err
	}

	var dilithiumPrivArray [eddilithium2.PrivateKeySize]byte
	copy(dilithiumPrivArray[:], kp.DilithiumPrivate)
	// Zero the slice from JSON (kp.DilithiumPrivate) after its contents have been copied.
	zeroByteArray(kp.DilithiumPrivate)

	var dilithiumPriv eddilithium2.PrivateKey
	dilithiumPriv.Unpack(&dilithiumPrivArray) // Pass pointer to array
	// Zero the temporary array after unpacking
	zeroByteArray(dilithiumPrivArray[:])

	privKey := &DualPrivateKey{
		ClassicKey:   classicPriv,
		DilithiumKey: dilithiumPriv,
		logger:       defaultLogger,
	}

	// Derive public key from private key
	pubKey := privKey.GetPublic().(*DualPublicKey) // GetPublic will also assign the logger

	defaultLogger.Info("Key pair loaded successfully", zap.String("path", filePath)) // filePath was filepath
	return privKey, pubKey, nil
}

// WithLogger sets a custom logger on a DualPublicKey.
// Note: Value receiver means this modifies a copy unless used carefully.
// Kept value receiver as per "don't change other code" constraint.
func (dp *DualPublicKey) WithLogger(logger *zap.Logger) *DualPublicKey {
	if logger != nil {
		dp.logger = logger
	} else {
		dp.logger = zap.NewNop() // Use Nop if nil logger provided
	}
	return dp
}

// --- DualPublicKey methods ---

func (dp *DualPublicKey) Type() pb.KeyType {
	return pb.KeyType(DualKey)
}

func (dp *DualPublicKey) Bytes() ([]byte, error) {
	return dp.Raw()
}

func (dp *DualPublicKey) Raw() ([]byte, error) {
	if dp.cached != nil {
		return dp.cached, nil
	}
	classicRaw, err := corecrypto.MarshalPublicKey(dp.ClassicKey)
	if err != nil {
		getLogger(dp).Error("Failed to marshal classic public key for Raw()", zap.Error(err))
		return nil, err
	}
	var dilithiumRawBytes [eddilithium2.PublicKeySize]byte
	dp.DilithiumKey.Pack(&dilithiumRawBytes)

	// New binary format: len(classicRaw) || classicRaw || dilithiumRaw
	buf := new(bytes.Buffer)
	lenBuf := make([]byte, 4) // Use 4 bytes for length prefix of classic key
	binary.BigEndian.PutUint32(lenBuf, uint32(len(classicRaw)))

	if _, err := buf.Write(lenBuf); err != nil {
		getLogger(dp).Error("Failed to write classic key length to buffer", zap.Error(err))
		return nil, err
	}
	if _, err := buf.Write(classicRaw); err != nil {
		getLogger(dp).Error("Failed to write classic key to buffer", zap.Error(err))
		return nil, err
	}
	if _, err := buf.Write(dilithiumRawBytes[:]); err != nil {
		getLogger(dp).Error("Failed to write dilithium key to buffer", zap.Error(err))
		return nil, err
	}

	dp.cached = buf.Bytes()
	return dp.cached, nil
}

func (dp *DualPublicKey) Equals(o corecrypto.Key) bool {
	other, ok := o.(*DualPublicKey)
	if !ok {
		return false
	}
	// Use constant time compare on Raw bytes
	a, errA := dp.Raw()
	b, errB := other.Raw()
	if errA != nil || errB != nil {
		// Log error? Depending on philosophy for Equals. Usually returns false on error.
		getLogger(dp).Error("Error getting raw bytes for comparison", zap.Error(errA), zap.NamedError("other_error", errB))
		return false
	}

	// SECURITY CRITICAL checks to prevent timing side-channels
	// Check length in constant time
	if subtle.ConstantTimeEq(int32(len(a)), int32(len(b))) != 1 {
		return false
	}

	return subtle.ConstantTimeCompare(a, b) == 1
}

func (dp *DualPublicKey) Verify(data, combinedSig []byte) (bool, error) {
	logger := getLogger(dp)
	logger.Debug("DualPublicKey.Verify called", zap.Int("dataLen", len(data)), zap.Int("sigLen", len(combinedSig)))

	sig1, sig2, err := decodeDualSignature(combinedSig)
	if err != nil {
		logger.Error("Failed to decode signature", zap.Error(err))
		return false, err
	}

	logger.Debug("Decoded signatures", zap.Int("sig1Len", len(sig1)), zap.Int("sig2Len", len(sig2)))

	ok1, err := dp.ClassicKey.Verify(data, sig1)
	if err != nil {
		logger.Error("Classic key verification failed", zap.Error(err))
		return false, err // Propagate the error from classic verification
	}
	if !ok1 {
		logger.Warn("Classic key verification returned false")
		return false, nil // Return false, no error according to libp2p interface
	}

	// Verify Dilithium signature
	ok2 := eddilithium2.Verify(&dp.DilithiumKey, data, sig2)

	logger.Debug("Verification complete", zap.Bool("classicResult", ok1), zap.Bool("dilithiumResult", ok2))
	return ok1 && ok2, nil // Both must be true
}

func (dp *DualPublicKey) Marshal() ([]byte, error) {
	// This marshals the *protobuf* representation, not the raw bytes used internally
	raw, err := dp.Raw()
	if err != nil {
		return nil, err
	}
	keyType := dp.Type()
	pbKey := &pb.PublicKey{
		Type: &keyType,
		Data: raw, // The raw bytes here include the base64 encoding + separator
	}
	return proto.Marshal(pbKey)
}

// --- Signature Encoding/Decoding --- (No logging changes needed here)

func encodeDualSignature(sig1, sig2 []byte) []byte {
	buf := new(bytes.Buffer)
	lenBuf := make([]byte, 4) // Use 4 bytes for length prefix
	binary.BigEndian.PutUint32(lenBuf, uint32(len(sig1)))
	buf.Write(lenBuf)
	buf.Write(sig1)
	// Directly append sig2, its length is implied by total length - 4 - len(sig1)
	buf.Write(sig2)
	return buf.Bytes()
}

func decodeDualSignature(sig []byte) (sig1, sig2 []byte, err error) {
	const maxClassicSigLen = 1024 // A reasonable upper bound for classic signatures
	if len(sig) < 4 {
		return nil, nil, errors.New("signature too short to contain length prefix")
	}
	sig1Len := int(binary.BigEndian.Uint32(sig[:4]))
	if sig1Len < 0 || sig1Len > maxClassicSigLen { // Check for invalid length or excessive length
		return nil, nil, fmt.Errorf("invalid signature 1 length: %d", sig1Len)
	}
	expectedTotalLen := 4 + sig1Len
	if len(sig) < expectedTotalLen {
		return nil, nil, fmt.Errorf("signature too short for declared sig1 length %d", sig1Len)
	}

	sig1 = sig[4 : 4+sig1Len]
	sig2 = sig[4+sig1Len:]

	// SECURITY CRITICAL: Validate Dilithium signature length to prevent malleability
	// If sig2 has extra bytes, Verification might succeed on a prefix,
	// but the signature itself would be non-canonical.
	if len(sig2) != eddilithium2.SignatureSize {
		return nil, nil, fmt.Errorf("invalid dilithium signature length: got %d, want %d", len(sig2), eddilithium2.SignatureSize)
	}

	return sig1, sig2, nil
}

// --- DualPrivateKey methods ---

// WithLogger sets a custom logger on a DualPrivateKey.
// Note: Value receiver means this modifies a copy unless used carefully.
// Kept value receiver as per "don't change other code" constraint.
func (dp *DualPrivateKey) WithLogger(logger *zap.Logger) *DualPrivateKey {
	if logger != nil {
		dp.logger = logger
	} else {
		dp.logger = zap.NewNop() // Use Nop if nil logger provided
	}
	return dp
}

func (dp *DualPrivateKey) Type() pb.KeyType {
	return pb.KeyType(DualKey)
}

func (dp *DualPrivateKey) Bytes() ([]byte, error) {
	return dp.Raw()
}

func (dp *DualPrivateKey) Raw() ([]byte, error) {
	classicRaw, err := corecrypto.MarshalPrivateKey(dp.ClassicKey)
	if err != nil {
		getLogger(dp).Error("Failed to marshal classic private key for Raw()", zap.Error(err))
		return nil, err
	}
	var dilithiumPrivRawBytes [eddilithium2.PrivateKeySize]byte
	dp.DilithiumKey.Pack(&dilithiumPrivRawBytes) // Pass pointer to array

	// New binary format: len(classicRaw) || classicRaw || dilithiumRaw
	buf := new(bytes.Buffer)
	lenBuf := make([]byte, 4) // Use 4 bytes for length prefix of classic key
	binary.BigEndian.PutUint32(lenBuf, uint32(len(classicRaw)))

	if _, err := buf.Write(lenBuf); err != nil {
		getLogger(dp).Error("Failed to write classic key length to buffer", zap.Error(err))
		zeroByteArray(dilithiumPrivRawBytes[:])
		return nil, err
	}
	if _, err := buf.Write(classicRaw); err != nil {
		getLogger(dp).Error("Failed to write classic key to buffer", zap.Error(err))
		zeroByteArray(dilithiumPrivRawBytes[:])
		return nil, err
	}
	if _, err := buf.Write(dilithiumPrivRawBytes[:]); err != nil {
		getLogger(dp).Error("Failed to write dilithium key to buffer", zap.Error(err))
		zeroByteArray(dilithiumPrivRawBytes[:])
		return nil, err
	}

	// Zero the sensitive private key bytes from the temporary array after they've been copied to the buffer.
	zeroByteArray(dilithiumPrivRawBytes[:])

	return buf.Bytes(), nil
}

func (dp *DualPrivateKey) Equals(o corecrypto.Key) bool {
	other, ok := o.(*DualPrivateKey)
	if !ok {
		return false
	}
	// Use constant time compare on Raw bytes
	a, errA := dp.Raw()
	b, errB := other.Raw()
	if errA != nil || errB != nil {
		getLogger(dp).Error("Error getting raw bytes for comparison", zap.Error(errA), zap.NamedError("other_error", errB))
		return false
	}

	// SECURITY CRITICAL checks to prevent timing side-channels
	if subtle.ConstantTimeEq(int32(len(a)), int32(len(b))) != 1 {
		return false
	}

	return subtle.ConstantTimeCompare(a, b) == 1
}

func (dp *DualPrivateKey) Sign(data []byte) ([]byte, error) {
	logger := getLogger(dp)
	logger.Debug("DualPrivateKey.Sign called", zap.Int("dataLen", len(data)))

	sig1, err := dp.ClassicKey.Sign(data)
	if err != nil {
		logger.Error("Classic key signing failed", zap.Error(err))
		return nil, err
	}
	logger.Debug("Classic signature generated", zap.Int("sigLen", len(sig1)))

	// Sign with Dilithium
	var dilithiumSig [eddilithium2.SignatureSize]byte
	// Assuming SignTo modifies the slice in place
	eddilithium2.SignTo(&dp.DilithiumKey, data, dilithiumSig[:])

	logger.Debug("Dilithium signature generated", zap.Int("sigLen", len(dilithiumSig)))

	combined := encodeDualSignature(sig1, dilithiumSig[:])
	logger.Debug("Combined signature complete", zap.Int("combinedSigLen", len(combined)))
	return combined, nil
}

func (dp *DualPrivateKey) GetPublic() corecrypto.PubKey {
	// Derive the Dilithium public key
	dilithiumPub := dp.DilithiumKey.Public().(*eddilithium2.PublicKey)

	// Create the DualPublicKey, propagating the logger
	return &DualPublicKey{
		ClassicKey:   dp.ClassicKey.GetPublic(),
		DilithiumKey: *dilithiumPub,
		logger:       dp.logger, // Pass the logger from private to public key
	}
}

func (dp *DualPrivateKey) Marshal() ([]byte, error) {
	raw, err := dp.Raw()
	if err != nil {
		return nil, err
	}
	keyType := dp.Type()
	pbKey := &pb.PrivateKey{
		Type: &keyType,
		Data: raw, // The raw bytes here include the base64 encoding + separator
	}
	return proto.Marshal(pbKey)
}

// --- Helper & Unmarshalling Functions ---

// getLogger returns the appropriate logger, falling back to default if necessary
func getLogger(k interface{}) *zap.Logger { // Changed return type
	switch v := k.(type) {
	case *DualPublicKey:
		if v != nil && v.logger != nil {
			return v.logger
		}
	case *DualPrivateKey:
		if v != nil && v.logger != nil {
			return v.logger
		}
	}
	// Fallback to the package-level default logger
	if defaultLogger != nil {
		return defaultLogger
	}
	// Should not happen if init works, but safety fallback
	return zap.NewNop()
}

// zeroByteArray fills a byte slice with zeros. Useful for clearing sensitive data.
// It includes runtime.KeepAlive to prevent the compiler from optimizing away
// the zeroing operation. This is based on hcrypto.secureZero to avoid
// potential import cycles.
func zeroByteArray(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func UnmarshalDualPublicKey(data []byte) (corecrypto.PubKey, error) {
	logger := defaultLogger
	logger.Debug("Unmarshalling dual public key (binary format)", zap.Int("dataLen", len(data)))

	const lengthPrefixSize = 4
	const fixedKeyPartSize = eddilithium2.PublicKeySize

	minTotalLength := uint64(lengthPrefixSize + 0 /*minClassicKeyLen*/ + fixedKeyPartSize)

	if uint64(len(data)) < minTotalLength {
		err := fmt.Errorf("dual public key data too short: got %d, min expected %d", len(data), minTotalLength)
		logger.Error("Invalid dual public key format (too short)", zap.Error(err), zap.Int("dataLen", len(data)), zap.Uint64("minExpected", minTotalLength))
		return nil, err
	}

	classicKeyLen32 := binary.BigEndian.Uint32(data[:lengthPrefixSize])
	classicKeyLen := uint64(classicKeyLen32)

	if classicKeyLen > uint64(len(data))-lengthPrefixSize-fixedKeyPartSize {
		err := fmt.Errorf("invalid classic key length %d: declared length too large for available data size %d (prefix %d, fixed part %d)",
			classicKeyLen, len(data), lengthPrefixSize, fixedKeyPartSize)
		logger.Error("Invalid classic key length in dual public key data (computed length too large for buffer)", zap.Error(err),
			zap.Uint64("classicKeyLen", classicKeyLen), zap.Int("dataLen", len(data)),
			zap.Int("prefixSize", lengthPrefixSize), zap.Int("fixedSize", fixedKeyPartSize))
		return nil, err
	}

	expectedTotalLen := lengthPrefixSize + classicKeyLen + fixedKeyPartSize
	if uint64(len(data)) != expectedTotalLen {
		err := fmt.Errorf("dual public key data length mismatch: got %d, expected %d (for classic_len %d)",
			len(data), expectedTotalLen, classicKeyLen)
		logger.Error("Invalid dual public key format (overall length mismatch)", zap.Error(err),
			zap.Int("dataLen", len(data)), zap.Uint64("expectedLen", expectedTotalLen),
			zap.Uint64("classicKeyLen", classicKeyLen))
		return nil, err
	}

	classicKeyBytes := data[lengthPrefixSize : lengthPrefixSize+int(classicKeyLen)]
	dilithiumKeyBytesSlice := data[lengthPrefixSize+int(classicKeyLen):]

	// Unmarshal classic key
	classicKey, err := corecrypto.UnmarshalPublicKey(classicKeyBytes)
	if err != nil {
		logger.Error("Failed to unmarshal classic key part", zap.Error(err))
		return nil, fmt.Errorf("unmarshalling classic key part: %w", err)
	}

	var dilithiumKeyArr [fixedKeyPartSize]byte // fixedKeyPartSize is eddilithium2.PublicKeySize
	copy(dilithiumKeyArr[:], dilithiumKeyBytesSlice)

	var dilithiumKey eddilithium2.PublicKey
	dilithiumKey.Unpack(&dilithiumKeyArr) // Pass pointer to array
	// zeroByteArray(dilithiumKeyArr[:]) // Public key material, zeroing not strictly needed.

	logger.Debug("Dual public key unmarshalled successfully (binary format)")
	return &DualPublicKey{
		ClassicKey:   classicKey,
		DilithiumKey: dilithiumKey,
		cached:       append([]byte(nil), data...),
		logger:       logger,
	}, nil
}

func UnmarshalDualPrivateKey(data []byte) (corecrypto.PrivKey, error) {
	logger := defaultLogger
	logger.Debug("Unmarshalling dual private key (binary format)", zap.Int("dataLen", len(data)))

	const lengthPrefixSize = 4
	const fixedKeyPartSize = eddilithium2.PrivateKeySize

	minTotalLength := uint64(lengthPrefixSize + 0 /*minClassicKeyLen*/ + fixedKeyPartSize)

	if uint64(len(data)) < minTotalLength {
		err := fmt.Errorf("dual private key data too short: got %d, min expected %d", len(data), minTotalLength)
		logger.Error("Invalid dual private key format (too short)", zap.Error(err), zap.Int("dataLen", len(data)), zap.Uint64("minExpected", minTotalLength))
		return nil, err
	}

	classicKeyLen32 := binary.BigEndian.Uint32(data[:lengthPrefixSize])
	classicKeyLen := uint64(classicKeyLen32)

	if classicKeyLen > uint64(len(data))-lengthPrefixSize-fixedKeyPartSize {
		err := fmt.Errorf("invalid classic key length %d: declared length too large for available data size %d (prefix %d, fixed part %d)",
			classicKeyLen, len(data), lengthPrefixSize, fixedKeyPartSize)
		logger.Error("Invalid classic key length in dual private key data (computed length too large for buffer)", zap.Error(err),
			zap.Uint64("classicKeyLen", classicKeyLen), zap.Int("dataLen", len(data)),
			zap.Int("prefixSize", lengthPrefixSize), zap.Int("fixedSize", fixedKeyPartSize))
		return nil, err
	}

	expectedTotalLen := lengthPrefixSize + classicKeyLen + fixedKeyPartSize
	if uint64(len(data)) != expectedTotalLen {
		err := fmt.Errorf("dual private key data length mismatch: got %d, expected %d (for classic_len %d)",
			len(data), expectedTotalLen, classicKeyLen)
		logger.Error("Invalid dual private key format (overall length mismatch)", zap.Error(err),
			zap.Int("dataLen", len(data)), zap.Uint64("expectedLen", expectedTotalLen),
			zap.Uint64("classicKeyLen", classicKeyLen))
		return nil, err
	}

	classicKeyBytes := data[lengthPrefixSize : lengthPrefixSize+int(classicKeyLen)]
	dilithiumKeyBytesSlice := data[lengthPrefixSize+int(classicKeyLen):]

	// Unmarshal classic key
	classicKey, err := corecrypto.UnmarshalPrivateKey(classicKeyBytes)
	if err != nil {
		logger.Error("Failed to unmarshal classic key part", zap.Error(err))
		return nil, fmt.Errorf("unmarshalling classic key part: %w", err)
	}

	var dilithiumKeyArr [fixedKeyPartSize]byte // fixedKeyPartSize is eddilithium2.PrivateKeySize
	copy(dilithiumKeyArr[:], dilithiumKeyBytesSlice)

	var dilithiumKey eddilithium2.PrivateKey
	dilithiumKey.Unpack(&dilithiumKeyArr) // Pass pointer to array
	zeroByteArray(dilithiumKeyArr[:])     // Zero the temporary array holding private key material.

	logger.Debug("Dual private key unmarshalled successfully (binary format)")
	return &DualPrivateKey{
		ClassicKey:   classicKey,
		DilithiumKey: dilithiumKey,
		logger:       logger,
	}, nil
}

// GenerateDualKeyPair generates a combined classic and Dilithium key pair using the default logger
func GenerateDualKeyPair(typ, bits int) (*DualPrivateKey, *DualPublicKey, error) {
	// Use the already defined GenerateDualKeyPairWithLogger, passing the default logger
	return GenerateDualKeyPairWithLogger(typ, bits, defaultLogger)
}

// GenerateDualKeyPairWithLogger is like GenerateDualKeyPair but accepts a custom zap logger
func GenerateDualKeyPairWithLogger(typ, bits int, logger *zap.Logger) (*DualPrivateKey, *DualPublicKey, error) { // Changed param type
	l := logger
	// Ensure we have a valid logger, even if nil was passed
	if l == nil {
		l = defaultLogger // Use package default if nil passed
		if l == nil {     // Safety check if defaultLogger somehow wasn't initialized
			l = zap.NewNop()
		}
	}

	l.Info("Generating dual key pair", zap.Int("classicType", typ), zap.Int("bits", bits))

	// Generate classic key pair
	// Note: GenerateKeyPair returns priv, pub, err
	classicPriv, classicPub, err := corecrypto.GenerateKeyPair(typ, bits)
	if err != nil {
		l.Error("Failed to generate classic key pair", zap.Error(err))
		return nil, nil, err
	}
	l.Debug("Classic key pair generated successfully")

	// Generate Dilithium key pair
	dilithiumPub, dilithiumPriv, err := eddilithium2.GenerateKey(nil)
	if err != nil {
		l.Error("Failed to generate dilithium key pair", zap.Error(err))
		return nil, nil, err
	}
	l.Debug("Dilithium key pair generated successfully")

	// Create the dual private key struct
	dualPriv := &DualPrivateKey{
		ClassicKey:   classicPriv,
		DilithiumKey: *dilithiumPriv, // Dereference the pointer returned by GenerateKey
		logger:       l,              // Assign the provided/default logger
	}

	// Create the dual public key struct
	dualPub := &DualPublicKey{
		ClassicKey:   classicPub, // Use the public key returned by GenerateKeyPair
		DilithiumKey: *dilithiumPub,
		logger:       l, // Assign the provided/default logger
	}

	l.Info("Dual key pair generated successfully")
	return dualPriv, dualPub, nil
}
