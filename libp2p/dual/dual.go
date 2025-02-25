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

// KeyPairFile represents the structure for storing keys
type KeyPairFile struct {
	ClassicPrivate   []byte
	DilithiumPrivate [eddilithium2.PrivateKeySize]byte
}

type DualPublicKey struct {
	ClassicKey   corecrypto.PubKey
	DilithiumKey eddilithium2.PublicKey
	cached       []byte
}

type DualPrivateKey struct {
	ClassicKey   corecrypto.PrivKey
	DilithiumKey eddilithium2.PrivateKey
}

// SaveKeyPair saves the key pair to disk
func SaveKeyPair(privKey *DualPrivateKey, filePath string) error {
	classicPrivRaw, err := corecrypto.MarshalPrivateKey(privKey.ClassicKey)
	if err != nil {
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
		return err
	}

	err = os.MkdirAll(filepath.Dir(filePath), 0700)
	if err != nil {
		return err
	}

	return os.WriteFile(filePath, data, 0600)
}

// LoadKeyPair loads a key pair from disk
func LoadKeyPair(filepath string) (*DualPrivateKey, *DualPublicKey, error) {
	data, err := os.ReadFile(filepath)
	if err != nil {
		return nil, nil, err
	}

	var kp KeyPairFile
	if err := json.Unmarshal(data, &kp); err != nil {
		return nil, nil, err
	}

	classicPriv, err := corecrypto.UnmarshalPrivateKey(kp.ClassicPrivate)
	if err != nil {
		return nil, nil, err
	}

	var dilithiumPriv eddilithium2.PrivateKey
	dilithiumPriv.Unpack(&kp.DilithiumPrivate)

	privKey := &DualPrivateKey{
		ClassicKey:   classicPriv,
		DilithiumKey: dilithiumPriv,
	}

	// Derive public key from private key
	pubKey := privKey.GetPublic().(*DualPublicKey)

	return privKey, pubKey, nil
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
	log.Printf("DualPublicKey.Verify called with data len=%d, sig len=%d", len(data), len(combinedSig))

	sig1, sig2, err := decodeDualSignature(combinedSig)
	if err != nil {
		log.Printf("Failed to decode signature: %v", err)
		return false, err
	}
	log.Printf("Decoded signatures - sig1 len=%d, sig2 len=%d", len(sig1), len(sig2))

	ok1, err := dp.ClassicKey.Verify(data, sig1)
	if err != nil {
		log.Printf("Classic key verification failed: %v", err)
		return false, err
	}
	if !ok1 {
		log.Printf("Classic key verification returned false")
		return false, nil
	}

	ok2 := eddilithium2.Verify(&dp.DilithiumKey, data, sig2)
	log.Printf("Dilithium verification result: %v", ok2)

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
	log.Printf("DualPrivateKey.Sign called with data len=%d", len(data))

	sig1, err := dp.ClassicKey.Sign(data)
	if err != nil {
		log.Printf("Classic key signing failed: %v", err)
		return nil, err
	}
	log.Printf("Classic signature length: %d", len(sig1))

	var dilithiumSig [eddilithium2.SignatureSize]byte
	eddilithium2.SignTo(&dp.DilithiumKey, data, dilithiumSig[:])
	log.Printf("Dilithium signature length: %d", len(dilithiumSig))

	combined := encodeDualSignature(sig1, dilithiumSig[:])
	log.Printf("Combined signature length: %d", len(combined))

	return combined, nil
}

func (dp *DualPrivateKey) GetPublic() corecrypto.PubKey {
	dilithiumPub := dp.DilithiumKey.Public().(*eddilithium2.PublicKey)

	return &DualPublicKey{
		ClassicKey:   dp.ClassicKey.GetPublic(),
		DilithiumKey: *dilithiumPub,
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

func UnmarshalDualPublicKey(data []byte) (corecrypto.PubKey, error) {
	parts := bytes.Split(data, []byte(":"))
	if len(parts) != 2 {
		return nil, errors.New("invalid dual public key format")
	}

	dec1, err := base64.StdEncoding.DecodeString(string(parts[0]))
	if err != nil {
		return nil, err
	}

	dec2, err := base64.StdEncoding.DecodeString(string(parts[1]))
	if err != nil {
		return nil, err
	}

	classicKey, err := corecrypto.UnmarshalPublicKey(dec1)
	if err != nil {
		return nil, err
	}

	var dilithiumKey eddilithium2.PublicKey
	dilithiumKey.Unpack((*[eddilithium2.PublicKeySize]byte)(dec2))

	return &DualPublicKey{
		ClassicKey:   classicKey,
		DilithiumKey: dilithiumKey,
	}, nil
}

func UnmarshalDualPrivateKey(data []byte) (corecrypto.PrivKey, error) {
	parts := bytes.Split(data, []byte(":"))
	if len(parts) != 2 {
		return nil, errors.New("invalid dual private key format")
	}

	dec1, err := base64.StdEncoding.DecodeString(string(parts[0]))
	if err != nil {
		return nil, err
	}

	dec2, err := base64.StdEncoding.DecodeString(string(parts[1]))
	if err != nil {
		return nil, err
	}

	classicKey, err := corecrypto.UnmarshalPrivateKey(dec1)
	if err != nil {
		return nil, err
	}

	var dilithiumKey eddilithium2.PrivateKey
	dilithiumKey.Unpack((*[eddilithium2.PrivateKeySize]byte)(dec2))

	return &DualPrivateKey{
		ClassicKey:   classicKey,
		DilithiumKey: dilithiumKey,
	}, nil
}

func GenerateDualKeyPair(typ, bits int) (*DualPrivateKey, *DualPublicKey, error) {
	classicPriv, _, err := corecrypto.GenerateKeyPair(typ, bits)
	if err != nil {
		return nil, nil, err
	}

	dilithiumPub, dilithiumPriv, err := eddilithium2.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}

	dualPriv := &DualPrivateKey{
		ClassicKey:   classicPriv,
		DilithiumKey: *dilithiumPriv, // Note the dereferencing here
	}

	dualPub := &DualPublicKey{
		ClassicKey:   classicPriv.GetPublic(),
		DilithiumKey: *dilithiumPub,
	}

	return dualPriv, dualPub, nil
}

func init() {
	// Add debug logging
	fmt.Printf("Registering dual key unmarshallers for type: %d\n", DualKey)
	corecrypto.PubKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPublicKey
	corecrypto.PrivKeyUnmarshallers[pb.KeyType(DualKey)] = UnmarshalDualPrivateKey
}
