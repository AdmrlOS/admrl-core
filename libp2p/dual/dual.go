package dual

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	// Add this import
	"github.com/cloudflare/circl/sign/eddilithium2"
	corecrypto "github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	"google.golang.org/protobuf/proto"
)

const DualKey = 101

// Logger is a minimal logging interface that can be implemented by various logging libraries
type Logger interface {
    Debug(msg string, keysAndValues ...interface{})
    Info(msg string, keysAndValues ...interface{})
    Warn(msg string, keysAndValues ...interface{})
    Error(msg string, keysAndValues ...interface{})
}

// standardLogger implements Logger with the standard log package
type standardLogger struct{}

func (l *standardLogger) Debug(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Info(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Warn(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Error(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

// formatLogArgs formats structured key-value pairs into a simple string for standard logger
func formatLogArgs(msg string, keysAndValues ...interface{}) string {
    if len(keysAndValues) == 0 {
        return msg
    }

    var builder bytes.Buffer
    builder.WriteString(msg)

    for i := 0; i < len(keysAndValues); i += 2 {
        if i+1 < len(keysAndValues) {
            builder.WriteString(fmt.Sprintf(" %v=%v", keysAndValues[i], keysAndValues[i+1]))
        } else {
            builder.WriteString(fmt.Sprintf(" %v=<missing value>", keysAndValues[i]))
        }
    }

    return builder.String()
}

// defaultLogger is the logger used when none is specified
var defaultLogger Logger = &standardLogger{}

// SetLogger allows setting a global logger for this package
func SetLogger(logger Logger) {
    if logger != nil {
        defaultLogger = logger
    }
}

// KeyPairFile represents the structure for storing keys
type KeyPairFile struct {
    ClassicPrivate   []byte
    DilithiumPrivate [eddilithium2.PrivateKeySize]byte
}

type DualPublicKey struct {
    ClassicKey   corecrypto.PubKey
    DilithiumKey eddilithium2.PublicKey
    cached       []byte
    logger       Logger
}

type DualPrivateKey struct {
    ClassicKey   corecrypto.PrivKey
    DilithiumKey eddilithium2.PrivateKey
    logger       Logger
}

// SaveKeyPair saves the key pair to disk
func SaveKeyPair(privKey *DualPrivateKey, filePath string) error {
    classicPrivRaw, err := corecrypto.MarshalPrivateKey(privKey.ClassicKey)
    if err != nil {
        privKey.logger.Error("Failed to marshal classic private key", "error", err)
        return err
    }

    var dilithiumPriv [eddilithium2.PrivateKeySize]byte
    privKey.DilithiumKey.Pack(&dilithiumPriv)

    kp := KeyPairFile{
        ClassicPrivate:   classicPrivRaw,
        DilithiumPrivate: dilithiumPriv,
    }

    data, err := json.Marshal(kp)
    if err != nil {
        privKey.logger.Error("Failed to marshal key pair file", "error", err)
        return err
    }

    err = os.MkdirAll(filepath.Dir(filePath), 0700)
    if err != nil {
        privKey.logger.Error("Failed to create directory for key file", "path", filepath.Dir(filePath), "error", err)
        return err
    }

    privKey.logger.Info("Saving key pair", "path", filePath)
    return os.WriteFile(filePath, data, 0600)
}

// LoadKeyPair loads a key pair from disk
func LoadKeyPair(filepath string) (*DualPrivateKey, *DualPublicKey, error) {
    defaultLogger.Info("Loading key pair", "path", filepath)

    data, err := os.ReadFile(filepath)
    if err != nil {
        defaultLogger.Error("Failed to read key file", "path", filepath, "error", err)
        return nil, nil, err
    }

    var kp KeyPairFile
    if err := json.Unmarshal(data, &kp); err != nil {
        defaultLogger.Error("Failed to unmarshal key file", "error", err)
        return nil, nil, err
    }

    classicPriv, err := corecrypto.UnmarshalPrivateKey(kp.ClassicPrivate)
    if err != nil {
        defaultLogger.Error("Failed to unmarshal classic private key", "error", err)
        return nil, nil, err
    }

    var dilithiumPriv eddilithium2.PrivateKey
    dilithiumPriv.Unpack(&kp.DilithiumPrivate)

    privKey := &DualPrivateKey{
        ClassicKey:   classicPriv,
        DilithiumKey: dilithiumPriv,
        logger:       defaultLogger,
    }

    // Derive public key from private key
    pubKey := privKey.GetPublic().(*DualPublicKey)
    defaultLogger.Info("Key pair loaded successfully", "path", filepath)

    return privKey, pubKey, nil
}

// WithLogger sets a custom logger on a DualPublicKey
func (dp *DualPublicKey) WithLogger(logger Logger) *DualPublicKey {
    if logger != nil {
        dp.logger = logger
    }
    return dp
}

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
        return nil, err
    }

    var dilithiumRaw [eddilithium2.PublicKeySize]byte
    dp.DilithiumKey.Pack(&dilithiumRaw)

    enc1 := base64.StdEncoding.EncodeToString(classicRaw)
    enc2 := base64.StdEncoding.EncodeToString(dilithiumRaw[:])

    dp.cached = []byte(enc1 + ":" + enc2)
    return dp.cached, nil
}

func (dp *DualPublicKey) Equals(o corecrypto.Key) bool {
    other, ok := o.(*DualPublicKey)
    if !ok {
        return false
    }

    a, err := dp.Raw()
    if err != nil {
        return false
    }

    b, err := other.Raw()
    if err != nil {
        return false
    }

    return subtle.ConstantTimeCompare(a, b) == 1
}

func (dp *DualPublicKey) Verify(data, combinedSig []byte) (bool, error) {
    getLogger(dp).Debug("DualPublicKey.Verify called", "dataLen", len(data), "sigLen", len(combinedSig))

    sig1, sig2, err := decodeDualSignature(combinedSig)
    if err != nil {
        getLogger(dp).Error("Failed to decode signature", "error", err)
        return false, err
    }

    getLogger(dp).Debug("Decoded signatures", "sig1Len", len(sig1), "sig2Len", len(sig2))

    ok1, err := dp.ClassicKey.Verify(data, sig1)
    if err != nil {
        getLogger(dp).Error("Classic key verification failed", "error", err)
        return false, err
    }

    if !ok1 {
        getLogger(dp).Warn("Classic key verification returned false")
        return false, nil
    }

    ok2 := eddilithium2.Verify(&dp.DilithiumKey, data, sig2)
    getLogger(dp).Debug("Verification complete", "classicResult", ok1, "dilithiumResult", ok2)

    return ok1 && ok2, nil
}

func (dp *DualPublicKey) Marshal() ([]byte, error) {
    raw, err := dp.Raw()
    if err != nil {
        return nil, err
    }

    keyType := dp.Type()
    return proto.Marshal(&pb.PublicKey{
        Type: &keyType,
        Data: raw,
    })
}

func encodeDualSignature(sig1, sig2 []byte) []byte {
    buf := new(bytes.Buffer)
    lenBuf := make([]byte, 4)
    binary.BigEndian.PutUint32(lenBuf, uint32(len(sig1)))
    buf.Write(lenBuf)
    buf.Write(sig1)
    buf.Write(sig2)
    return buf.Bytes()
}

func decodeDualSignature(sig []byte) (sig1, sig2 []byte, err error) {
    if len(sig) < 4 {
        return nil, nil, errors.New("signature too short")
    }

    sig1Len := int(binary.BigEndian.Uint32(sig[:4]))
    if len(sig) < 4+sig1Len {
        return nil, nil, errors.New("signature does not contain enough bytes for sig1")
    }

    sig1 = sig[4 : 4+sig1Len]
    sig2 = sig[4+sig1Len:]
    return sig1, sig2, nil
}

// WithLogger sets a custom logger on a DualPrivateKey
func (dp *DualPrivateKey) WithLogger(logger Logger) *DualPrivateKey {
    if logger != nil {
        dp.logger = logger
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
        return nil, err
    }

    var dilithiumRaw [eddilithium2.PrivateKeySize]byte
    dp.DilithiumKey.Pack(&dilithiumRaw)

    enc1 := base64.StdEncoding.EncodeToString(classicRaw)
    enc2 := base64.StdEncoding.EncodeToString(dilithiumRaw[:])

    return []byte(enc1 + ":" + enc2), nil
}

func (dp *DualPrivateKey) Equals(o corecrypto.Key) bool {
    other, ok := o.(*DualPrivateKey)
    if !ok {
        return false
    }

    a, err := dp.Raw()
    if err != nil {
        return false
    }

    b, err := other.Raw()
    if err != nil {
        return false
    }

    return subtle.ConstantTimeCompare(a, b) == 1
}

func (dp *DualPrivateKey) Sign(data []byte) ([]byte, error) {
    getLogger(dp).Debug("DualPrivateKey.Sign called", "dataLen", len(data))

    sig1, err := dp.ClassicKey.Sign(data)
    if err != nil {
        getLogger(dp).Error("Classic key signing failed", "error", err)
        return nil, err
    }

    getLogger(dp).Debug("Classic signature generated", "sigLen", len(sig1))

    var dilithiumSig [eddilithium2.SignatureSize]byte
    eddilithium2.SignTo(&dp.DilithiumKey, data, dilithiumSig[:])
    getLogger(dp).Debug("Dilithium signature generated", "sigLen", len(dilithiumSig))

    combined := encodeDualSignature(sig1, dilithiumSig[:])
    getLogger(dp).Debug("Combined signature complete", "combinedSigLen", len(combined))

    return combined, nil
}

func (dp *DualPrivateKey) GetPublic() corecrypto.PubKey {
    dilithiumPub := dp.DilithiumKey.Public().(*eddilithium2.PublicKey)
    return &DualPublicKey{
        ClassicKey:   dp.ClassicKey.GetPublic(),
        DilithiumKey: *dilithiumPub,
        logger:       dp.logger,
    }
}

func (dp *DualPrivateKey) Marshal() ([]byte, error) {
    raw, err := dp.Raw()
    if err != nil {
        return nil, err
    }

    keyType := dp.Type()
    return proto.Marshal(&pb.PrivateKey{
        Type: &keyType,
        Data: raw,
    })
}

// getLogger returns the appropriate logger, falling back to default if necessary
func getLogger(k interface{}) Logger {
    switch v := k.(type) {
    case *DualPublicKey:
        if v.logger != nil {
            return v.logger
        }
    case *DualPrivateKey:
        if v.logger != nil {
            return v.logger
        }
    }
    return defaultLogger
}

func UnmarshalDualPublicKey(data []byte) (corecrypto.PubKey, error) {
    defaultLogger.Debug("Unmarshalling dual public key", "dataLen", len(data))

    parts := bytes.Split(data, []byte(":"))
    if len(parts) != 2 {
        defaultLogger.Error("Invalid dual public key format")
        return nil, errors.New("invalid dual public key format")
    }

    dec1, err := base64.StdEncoding.DecodeString(string(parts[0]))
    if err != nil {
        defaultLogger.Error("Failed to decode classic key part", "error", err)
        return nil, err
    }

    dec2, err := base64.StdEncoding.DecodeString(string(parts[1]))
    if err != nil {
        defaultLogger.Error("Failed to decode dilithium key part", "error", err)
        return nil, err
    }

    classicKey, err := corecrypto.UnmarshalPublicKey(dec1)
    if err != nil {
        defaultLogger.Error("Failed to unmarshal classic key", "error", err)
        return nil, err
    }

    var dilithiumKey eddilithium2.PublicKey
    dilithiumKey.Unpack((*[eddilithium2.PublicKeySize]byte)(dec2))

    defaultLogger.Debug("Dual public key unmarshalled successfully")
    return &DualPublicKey{
        ClassicKey:   classicKey,
        DilithiumKey: dilithiumKey,
        logger:       defaultLogger,
    }, nil
}

func UnmarshalDualPrivateKey(data []byte) (corecrypto.PrivKey, error) {
    defaultLogger.Debug("Unmarshalling dual private key", "dataLen", len(data))

    parts := bytes.Split(data, []byte(":"))
    if len(parts) != 2 {
        defaultLogger.Error("Invalid dual private key format")
        return nil, errors.New("invalid dual private key format")
    }

    dec1, err := base64.StdEncoding.DecodeString(string(parts[0]))
    if err != nil {
        defaultLogger.Error("Failed to decode classic key part", "error", err)
        return nil, err
    }

    dec2, err := base64.StdEncoding.DecodeString(string(parts[1]))
    if err != nil {
        defaultLogger.Error("Failed to decode dilithium key part", "error", err)
        return nil, err
    }

    classicKey, err := corecrypto.UnmarshalPrivateKey(dec1)
    if err != nil {
        defaultLogger.Error("Failed to unmarshal classic key", "error", err)
        return nil, err
    }

    var dilithiumKey eddilithium2.PrivateKey
    dilithiumKey.Unpack((*[eddilithium2.PrivateKeySize]byte)(dec2))

    defaultLogger.Debug("Dual private key unmarshalled successfully")
    return &DualPrivateKey{
        ClassicKey:   classicKey,
        DilithiumKey: dilithiumKey,
        logger:       defaultLogger,
    }, nil
}

func GenerateDualKeyPair(typ, bits int) (*DualPrivateKey, *DualPublicKey, error) {
    defaultLogger.Info("Generating dual key pair", "classicType", typ, "bits", bits)

    classicPriv, _, err := corecrypto.GenerateKeyPair(typ, bits)
    if err != nil {
        defaultLogger.Error("Failed to generate classic key pair", "error", err)
        return nil, nil, err
    }

    defaultLogger.Debug("Classic key pair generated successfully")
    dilithiumPub, dilithiumPriv, err := eddilithium2.GenerateKey(nil)
    if err != nil {
        defaultLogger.Error("Failed to generate dilithium key pair", "error", err)
        return nil, nil, err
    }

    defaultLogger.Debug("Dilithium key pair generated successfully")

    dualPriv := &DualPrivateKey{
        ClassicKey:   classicPriv,
        DilithiumKey: *dilithiumPriv, // Note the dereferencing here
        logger:       defaultLogger,
    }

    dualPub := &DualPublicKey{
        ClassicKey:   classicPriv.GetPublic(),
        DilithiumKey: *dilithiumPub,
        logger:       defaultLogger,
    }

    defaultLogger.Info("Dual key pair generated successfully")
    return dualPriv, dualPub, nil
}

// GenerateDualKeyPairWithLogger is like GenerateDualKeyPair but accepts a custom logger
func GenerateDualKeyPairWithLogger(typ, bits int, logger Logger) (*DualPrivateKey, *DualPublicKey, error) {
    l := logger
    if l == nil {
        l = defaultLogger
    }

    l.Info("Generating dual key pair", "classicType", typ, "bits", bits)

    classicPriv, _, err := corecrypto.GenerateKeyPair(typ, bits)
    if err != nil {
        l.Error("Failed to generate classic key pair", "error", err)
        return nil, nil, err
    }

    l.Debug("Classic key pair generated successfully")
    dilithiumPub, dilithiumPriv, err := eddilithium2.GenerateKey(nil)
    if err != nil {
        l.Error("Failed to generate dilithium key pair", "error", err)
        return nil, nil, err
    }

    l.Debug("Dilithium key pair generated successfully")

    dualPriv := &DualPrivateKey{
        ClassicKey:   classicPriv,
        DilithiumKey: *dilithiumPriv, // Note the dereferencing here
        logger:       l,
    }

    dualPub := &DualPublicKey{
        ClassicKey:   classicPriv.GetPublic(),
        DilithiumKey: *dilithiumPub,
        logger:       l,
    }

    l.Info("Dual key pair generated successfully")
    return dualPriv, dualPub, nil
}

func init() {
    // Add debug logging
    defaultLogger.Info("Registering dual key unmarshallers", "keyType", DualKey)
    corecrypto.PubKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPublicKey
    corecrypto.PrivKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPrivateKey
}
