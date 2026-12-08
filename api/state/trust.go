package state

import (
	"time"
)

// The types in this file report the connectivity lists and trust material the
// device is actually using. Public identifiers only: never key material.
// Values change only when the underlying data changes (FetchedAt moves on
// refetch only), so an unchanged device republishes byte-identical CBOR.

// Trust is the device's trust anchors in use.
type Trust struct {
	// HubURLs are the hub endpoints in use.
	HubURLs []string `json:"hubUrls,omitempty" cbor:"1,keyasint,omitempty"`
	// TrustStoreVersion / TrustStoreETag identify the CA trust store held.
	TrustStoreVersion int64  `json:"trustStoreVersion,omitempty" cbor:"2,keyasint,omitempty"`
	TrustStoreETag    string `json:"trustStoreEtag,omitempty" cbor:"3,keyasint,omitempty"`
	// EdgeWireTrust lists the EdgeWire trust keys held, by identifier.
	EdgeWireTrust []TrustKey `json:"edgewireTrust,omitempty" cbor:"4,keyasint,omitempty"`
	// CryptoPolicy is the stored signed crypto policy in force; nil when the
	// device runs on the compiled default.
	CryptoPolicy *CryptoPolicy `json:"cryptoPolicy,omitempty" cbor:"5,keyasint,omitempty"`
	// Envelope is the envelope issuer certificate held; nil when none.
	Envelope *EnvelopeTrust `json:"envelope,omitempty" cbor:"6,keyasint,omitempty"`
	// Secret summarises the per-device secret held; nil when none.
	Secret *SecretTrust `json:"secret,omitempty" cbor:"7,keyasint,omitempty"`
	// Identity is the hybrid identity key in use; nil when none.
	Identity *IdentityTrust `json:"identity,omitempty" cbor:"8,keyasint,omitempty"`
	// Hub is how the hub connection is authenticated; nil when the pinned
	// hub certificate is off.
	Hub *HubTrust `json:"hub,omitempty" cbor:"9,keyasint,omitempty"`
	// Control is the customer-held control key set pinned; nil when none.
	Control *ControlTrust `json:"control,omitempty" cbor:"10,keyasint,omitempty"`
	// Seal is the device seal key for sealed secret files; nil when none.
	Seal *SealTrust `json:"seal,omitempty" cbor:"11,keyasint,omitempty"`
	// TPMSeal is the hash-only TPM protector's posture; nil on a device
	// without a TPM and on agents before it. A reader treats nil as mode
	// legacy, anchor none.
	TPMSeal *TPMSeal `json:"tpmSeal,omitempty" cbor:"12,keyasint,omitempty"`
}

// TPMSeal is the posture of the hash-only TPM protector and the boot anchor
// (specs/tpm-sealing.md section 1). Never key material.
type TPMSeal struct {
	// Capable: the TPM passed the hardware gate and has every command the
	// protector needs. Reason says why not, or what limits it.
	Capable bool   `json:"capable" cbor:"1,keyasint"`
	Reason  string `json:"reason,omitempty" cbor:"2,keyasint,omitempty"`
	// Mode is TPMSealMode*.
	Mode string `json:"mode,omitempty" cbor:"3,keyasint,omitempty"`
	// Owner: the owner hierarchy has a value set.
	Owner bool `json:"owner,omitempty" cbor:"4,keyasint,omitempty"`
	// Branches is the number of policy branches in the index (0 to 8).
	Branches uint `json:"branches,omitempty" cbor:"5,keyasint,omitempty"`
	// CapPCR is the PCR extended after the last boot secret is unsealed.
	CapPCR uint `json:"capPcr,omitempty" cbor:"6,keyasint,omitempty"`
	// LogReplay: a replay of the firmware event log reproduces the live
	// PCR 4 and PCR 7 values.
	LogReplay bool `json:"logReplay,omitempty" cbor:"7,keyasint,omitempty"`
	// Anchor is TPMSealAnchor*.
	Anchor string `json:"anchor,omitempty" cbor:"8,keyasint,omitempty"`
}

// TPMSeal.Mode values: today's protector alone, both protectors, or the
// index protector alone (old one retired).
const (
	TPMSealModeLegacy = "legacy"
	TPMSealModeDual   = "dual"
	TPMSealModeIndex  = "index"
)

// TPMSeal.Anchor values.
const (
	TPMSealAnchorHardware = "hardware"
	TPMSealAnchorSoftware = "software"
	TPMSealAnchorNone     = "none"
)

// SealTrust identifies the device seal key (api/orgcontrol seal.go). Never
// the key itself.
type SealTrust struct {
	// Fingerprint is orgcontrol.SealKey.Fingerprint, sha256 of the public
	// key (32 bytes).
	Fingerprint []byte `json:"fingerprint" cbor:"1,keyasint"`
}

// ControlTrust summarises the pinned organisation key set (api/orgcontrol)
// and the approvals refused since the agent started.
type ControlTrust struct {
	Org        string `json:"org" cbor:"1,keyasint"`
	SetVersion uint64 `json:"setVersion" cbor:"2,keyasint"`
	// Fingerprint is orgcontrol.KeySet.Fingerprint (32 bytes).
	Fingerprint []byte `json:"fingerprint" cbor:"3,keyasint"`
	// Mode is the set's mode: "observe" or "enforce".
	Mode string `json:"mode" cbor:"4,keyasint"`
	// Refused counts acting messages without a valid approval, by class.
	// Encode with sorted map keys, or the report churns.
	Refused map[string]uint64 `json:"refused,omitempty" cbor:"5,keyasint,omitempty"`
}

// HubTrust is how the live hub connection is encrypted and authenticated, and
// the state of the pinned hub certificate (desired.NetworkPolicy.HubPQ).
// Keys 5 to 10 describe the live connection and are empty while the device
// is not connected; agents before them report only keys 1 to 4, and only
// while the pinned certificate is on.
type HubTrust struct {
	// Mode is the pinned-certificate mode in force: "prefer", "require" or
	// "off" (agents before key 5 never report "off").
	Mode string `json:"mode" cbor:"1,keyasint"`
	// Pinned: the live hub connection verified the pinned certificate.
	Pinned bool `json:"pinned,omitempty" cbor:"2,keyasint,omitempty"`
	// Group is the key-exchange group the live connection negotiated.
	Group string `json:"group,omitempty" cbor:"3,keyasint,omitempty"`
	// EverPinned: some earlier connection of this device was pinned.
	EverPinned bool `json:"everPinned,omitempty" cbor:"4,keyasint,omitempty"`
	// Transport is the path the live connection takes: HubTransport*.
	Transport string `json:"transport,omitempty" cbor:"5,keyasint,omitempty"`
	// TLSVersion is the negotiated TLS version, "1.3" or "1.2".
	TLSVersion string `json:"tlsVersion,omitempty" cbor:"6,keyasint,omitempty"`
	// Cipher is the negotiated cipher suite by its IANA name.
	Cipher string `json:"cipher,omitempty" cbor:"7,keyasint,omitempty"`
	// CertKey is the public-key algorithm of the hub certificate the
	// connection verified, CertSig the algorithm its issuer signed it with
	// (for example "ML-DSA-87", "ECDSA-P256", "ECDSA-SHA384").
	CertKey string `json:"certKey,omitempty" cbor:"8,keyasint,omitempty"`
	CertSig string `json:"certSig,omitempty" cbor:"9,keyasint,omitempty"`
	// Login is the kind of credential the connection logged in with:
	// HubLogin*. Never the credential.
	Login string `json:"login,omitempty" cbor:"10,keyasint,omitempty"`
}

// HubTrust.Transport values.
const (
	HubTransportTLS       = "tls"       // NATS over TLS
	HubTransportWebSocket = "websocket" // NATS over TLS WebSocket
	HubTransportKCP       = "kcp"       // NATS TLS inside the KCP tunnel
)

// HubTrust.Login values: an Ed25519 user token scoped to this device
// ("device"), or the older wide-scope token ("device-legacy").
const (
	HubLoginDevice       = "device"
	HubLoginDeviceLegacy = "device-legacy"
)

// IdentityTrust summarises the identity key in use (api/identity). Never the
// key itself.
type IdentityTrust struct {
	// Alg is the post-quantum algorithm of the key in use (ML-DSA-65 or
	// ML-DSA-87).
	Alg string `json:"alg" cbor:"1,keyasint"`
	// Fingerprint is identity.FingerprintV2 of the key in use (32 bytes).
	Fingerprint []byte `json:"fingerprint,omitempty" cbor:"2,keyasint,omitempty"`
	// RekeyPending: a new key is stored and not yet bound.
	RekeyPending bool `json:"rekeyPending,omitempty" cbor:"3,keyasint,omitempty"`
}

// SecretTrust summarises the per-device secret held (api/devsecret). Never
// the secret itself.
type SecretTrust struct {
	Epoch uint64 `json:"epoch" cbor:"1,keyasint"`
	// Proven: the backend has accepted a proof of this epoch.
	Proven bool `json:"proven,omitempty" cbor:"2,keyasint,omitempty"`
	// GatewaySession is the gateway session version last used (1 or 2); 0
	// when the device has not used the gateway.
	GatewaySession uint8 `json:"gatewaySession,omitempty" cbor:"3,keyasint,omitempty"`
	// Fallback: the device fell back to gateway v1 this boot.
	Fallback bool `json:"fallback,omitempty" cbor:"4,keyasint,omitempty"`
}

// EnvelopeTrust summarises the envelope issuer certificate held and the
// envelope checks since the agent started.
type EnvelopeTrust struct {
	KID      string    `json:"kid" cbor:"1,keyasint"`
	Serial   uint64    `json:"serial" cbor:"2,keyasint"`
	NotAfter time.Time `json:"notAfter" cbor:"3,keyasint"`
	Enforce  bool      `json:"enforce,omitempty" cbor:"4,keyasint,omitempty"`
	// Missing counts covered messages that arrived without an envelope,
	// Invalid those whose envelope did not verify.
	Missing uint64 `json:"missing,omitempty" cbor:"5,keyasint,omitempty"`
	Invalid uint64 `json:"invalid,omitempty" cbor:"6,keyasint,omitempty"`
	// Sig names the signature algorithms every accepted envelope must
	// carry, joined with "+" in checking order (for example
	// "Ed25519+ML-DSA-87"). A string so the struct stays comparable.
	Sig string `json:"sig,omitempty" cbor:"7,keyasint,omitempty"`
}

// CryptoPolicy summarises the crypto policy in force (sigverify.Policy).
type CryptoPolicy struct {
	Sequence    uint64   `json:"sequence" cbor:"1,keyasint"`
	RevokedAlgs []string `json:"revokedAlgs,omitempty" cbor:"2,keyasint,omitempty"`
	RevokedKids []string `json:"revokedKids,omitempty" cbor:"3,keyasint,omitempty"`
}

// TrustKey identifies one trusted key without carrying it.
type TrustKey struct {
	KID       string    `json:"kid" cbor:"1,keyasint"`
	Scope     string    `json:"scope,omitempty" cbor:"2,keyasint,omitempty"`
	FetchedAt time.Time `json:"fetchedAt,omitempty" cbor:"3,keyasint,omitempty"`
	// NotAfter is when the device stops trusting the key: the latest
	// certificate exp of a certified key, or the legacy bound. Zero: none.
	NotAfter time.Time `json:"notAfter,omitempty" cbor:"4,keyasint,omitempty"`
	// Certified: trusted through a root-signed issuer certificate.
	Certified bool `json:"certified,omitempty" cbor:"5,keyasint,omitempty"`
}
