// Package devsecret is the per-device secret shared by a device and the
// backend, and every key derived from it. Consumers call one function per
// use; none builds a derivation label or info string itself.
//
// Contract: specs/device-secret-sessions.md (Order step 5, S1, S3, S4, S7).
// Vectors: testdata/vectors.json (shared with the ESP32 and dashboard tests).
package devsecret

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
)

// Sizes, in bytes.
const (
	// Size is the length of the secret and of every derived key and MAC.
	Size = 32
	// HandleSize is the length of the gateway session handle.
	HandleSize = 16
)

// Capability is the onboard request capability (caps) asking for a secret.
const Capability = "device.secret.v1"

// Label separates the keys derived from one secret. The strings are frozen.
type Label string

// Labels in use.
const (
	// LabelGatewayPSK keys the microcontroller gateway session (S3).
	LabelGatewayPSK Label = "mcu-gw-psk"
	// LabelIdentityHMAC keys the onboard identity proof secret_mac (S4).
	LabelIdentityHMAC Label = "identity-hmac"
	// LabelBLESession keys the Bluetooth service session key (S7).
	LabelBLESession Label = "ble-session"
)

// Reserved labels: frozen, not used yet.
const (
	// LabelAttest is reserved for the attestation key (plan S4).
	LabelAttest Label = "attest"
	// LabelEnvelopeHMAC is reserved for control envelope MACs (plan S5).
	LabelEnvelopeHMAC Label = "envelope-hmac"
)

// gatewayPrologue is the ASCII start of the gateway v2 Noise prologue.
const gatewayPrologue = "admrl-mcu-gw/2"

// bleV3Info is the HKDF info of the Bluetooth v3 session key.
const bleV3Info = "admrl-ble-session/v3"

// Secret converts stored or received bytes to a secret; any length other
// than Size is an error.
func Secret(b []byte) ([Size]byte, error) {
	if len(b) != Size {
		return [Size]byte{}, fmt.Errorf("devsecret: secret is %d bytes, want %d", len(b), Size)
	}
	return [Size]byte(b), nil
}

// Derive returns HKDF-SHA256(ikm = secret, salt = empty,
// info = "admrl/" + label + "/v1" + 0x00 + deviceID), 32 bytes.
//
// The secret is a fixed-size value (Secret converts stored or received
// bytes and refuses any other length), so a lost or truncated secret never
// yields a usable key and no caller can crash on bad stored data.
func Derive(secret [Size]byte, label Label, deviceID string) [Size]byte {
	return hkdf32(secret[:], "admrl/"+string(label)+"/v1\x00"+deviceID)
}

// MAC returns HMAC-SHA256(key, msg).
func MAC(key [Size]byte, msg []byte) [Size]byte {
	h := hmac.New(sha256.New, key[:])
	h.Write(msg)
	return [Size]byte(h.Sum(nil))
}

// Verify reports whether mac is MAC(key, msg), in constant time.
func Verify(key [Size]byte, msg, mac []byte) bool {
	want := MAC(key, msg)
	return hmac.Equal(want[:], mac)
}

// GatewayPSK is the Noise psk0 key of a gateway v2 session (S3).
func GatewayPSK(secret [Size]byte, deviceID string) [Size]byte {
	return Derive(secret, LabelGatewayPSK, deviceID)
}

// GatewayPrologue is the gateway v2 Noise prologue: ASCII "admrl-mcu-gw/2"
// followed by the session handle.
func GatewayPrologue(handle [HandleSize]byte) []byte {
	return append([]byte(gatewayPrologue), handle[:]...)
}

// BLESessionKey is the access-token session_key of a Bluetooth service
// session (S7): MAC(Derive(secret, "ble-session", deviceID), cpk || nonce),
// with the client X25519 public key cpk (32 bytes) and the device nonce the
// token binds.
func BLESessionKey(secret [Size]byte, deviceID string, cpk, nonce []byte) [Size]byte {
	msg := make([]byte, 0, len(cpk)+len(nonce))
	return MAC(Derive(secret, LabelBLESession, deviceID), append(append(msg, cpk...), nonce...))
}

// BLEv3Key is the Bluetooth v3 session key: HKDF-SHA256(ikm = x25519Shared
// || sessionKey, salt = empty, info = "admrl-ble-session/v3"), 32 bytes.
// x25519Shared is the 32-byte X25519 output; v2 keeps using it raw.
func BLEv3Key(x25519Shared []byte, sessionKey [Size]byte) [Size]byte {
	ikm := make([]byte, 0, len(x25519Shared)+Size)
	return hkdf32(append(append(ikm, x25519Shared...), sessionKey[:]...), bleV3Info)
}

// hkdf32 is HKDF-SHA256 with an empty salt and 32 bytes out.
func hkdf32(ikm []byte, info string) [Size]byte {
	k, err := hkdf.Key(sha256.New, ikm, nil, info, Size)
	if err != nil {
		// Unreachable: 32 bytes of SHA-256 output and at least 32 bytes of
		// key material satisfy every HKDF limit, FIPS 140-only mode included.
		panic("devsecret: " + err.Error())
	}
	return [Size]byte(k)
}

// Issued is the onboard reply value under text key "device_secret": the
// secret, its epoch and the gateway session handle (S2). Present only when
// issued in that reply. Never log it.
type Issued struct {
	Secret []byte `cbor:"1,keyasint"`
	Epoch  uint64 `cbor:"2,keyasint"`
	Handle []byte `cbor:"3,keyasint"`
}

// Validate checks the sizes and that the epoch is at least 1.
func (i *Issued) Validate() error {
	switch {
	case len(i.Secret) != Size:
		return fmt.Errorf("devsecret: secret is %d bytes, want %d", len(i.Secret), Size)
	case len(i.Handle) != HandleSize:
		return fmt.Errorf("devsecret: handle is %d bytes, want %d", len(i.Handle), HandleSize)
	case i.Epoch == 0:
		return errors.New("devsecret: epoch 0")
	}
	return nil
}

// String and GoString keep the secret out of logs and error messages.
func (i Issued) String() string {
	return fmt.Sprintf("devsecret.Issued{epoch %d, handle %x, secret %d bytes}", i.Epoch, i.Handle, len(i.Secret))
}

// GoString: see String.
func (i Issued) GoString() string { return i.String() }
