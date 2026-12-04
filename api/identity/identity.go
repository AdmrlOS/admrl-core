// Package identity is the wire contract of a device's hybrid identity key
// (Ed25519 plus a post-quantum key) and of its re-key from ML-DSA-65 to
// ML-DSA-87: the key shape, the bind payload v2, the signing domains, the
// derived fingerprints and key ids, and the checks the backend runs on a v2
// bind. The device signs exactly the bytes built here and the backend
// verifies them with the same code. Nothing here holds a private key.
//
// Contract: specs/identity-rekey.md (Order step 6), sections W1 and W4.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Signing domains of identity v2. Each signature covers domain || payload.
// Frozen once devices ship.
const (
	// DomainBindNKeyV2 prefixes the bind payload v2 for the NATS nkey
	// signature (sig).
	DomainBindNKeyV2 = "admiral-identity-bind-nkey-v2"
	// DomainBindV2 prefixes the bind payload v2 for the new key pair
	// (ed25519_sig, sig_pq) and the previous key pair (prev_ed25519_sig,
	// prev_mldsa_sig or prev_sig_pq).
	DomainBindV2 = "admiral-identity-bind-v2"
	// DomainChallengeV2 prefixes the nkey challenge payload for sig_pq on
	// onboard and renew, for a host bound to a key that is not ML-DSA-65.
	DomainChallengeV2 = "admiral-identity-challenge-v2"
)

// fingerprintV2Prefix starts the input of FingerprintV2.
const fingerprintV2Prefix = "admrl-identity/v2"

// Version is identity_version for a host with a hybrid key, ML-DSA-65 or
// ML-DSA-87 alike (it does not change with a re-key).
const Version = 2

// Text keys of the onboard, renew and bind replies.
const (
	KeyIdentityVersion = "identity_version"
	KeyIdentityFP      = "identity_fp"
	KeyIdentityAlgs    = "identity_algs"
)

// Bounds on untrusted input.
const (
	// MaxBindPayload bounds ParseBindPayloadV2 (an ML-DSA-87 payload is
	// about 3.6 KB).
	MaxBindPayload = 8 << 10
	// MaxPublicKeyEncoded bounds the JSON or CBOR of one PublicKey.
	MaxPublicKeyEncoded = 8 << 10
)

// Typed errors. The backend maps them to its own error codes; wrapped errors
// carry detail for logs only.
var (
	// ErrShape: a v2 bind field is missing, malformed, or a v1-only field is
	// present.
	ErrShape = errors.New("identity: malformed v2 bind")
	// ErrKey: the new key has a bad size or algorithm, or the crypto policy
	// in force does not accept it for PurposeIdentity.
	ErrKey = errors.New("identity: identity key not accepted")
	// ErrEd25519Sig: the new Ed25519 key did not sign the bind.
	ErrEd25519Sig = errors.New("identity: Ed25519 signature does not verify")
	// ErrPQSig: the new post-quantum key did not sign the bind, or sig_pq of
	// a challenge does not verify.
	ErrPQSig = errors.New("identity: post-quantum signature does not verify")
	// ErrContinuity: the stored key pair did not sign the bind (either half
	// missing or wrong).
	ErrContinuity = errors.New("identity: bind not signed by the stored key")
	// ErrPayload: bytes that are not a bind payload v2.
	ErrPayload = errors.New("identity: not a bind payload v2")
)

// decode64 decodes the encoding of keys and signatures in the bind request
// and the payload: URL-safe base64 with padding, as identity v1, canonical
// only (the decoder alone skips CR and LF).
func decode64(s string) ([]byte, error) {
	b, err := base64.URLEncoding.Strict().DecodeString(s)
	if err == nil && base64.URLEncoding.EncodeToString(b) != s {
		err = errors.New("identity: non-canonical base64")
	}
	return b, err
}

// ---- key ----

// PublicKey is the hybrid identity public key in the W1 shape:
// {"ed25519": <32 bytes>, "pq": {"alg": <name>, "key": <bytes>}}. In JSON the
// bytes are unpadded base64url (sigverify.Base64URL); in CBOR they are byte
// strings under text keys. Legacy objects keep {ed25519, mldsa65}.
type PublicKey struct {
	Ed25519 sigverify.Base64URL `json:"ed25519" cbor:"ed25519"`
	PQ      sigverify.Key       `json:"pq" cbor:"pq"`
}

// FromV1 is the PublicKey of a legacy {ed25519, mldsa65} key.
func FromV1(ed25519, mldsa65 []byte) PublicKey {
	return PublicKey{Ed25519: ed25519, PQ: sigverify.Key{Alg: sigverify.AlgMLDSA65, Key: mldsa65}}
}

// Validate checks sizes and the algorithm through the sigverify registry: a
// 32-byte Ed25519 key and a registered algorithm outside the ec family whose
// key size matches. ML-DSA-65 passes (stored keys); ValidateNew is the check
// for a key being bound.
func (k PublicKey) Validate() error {
	if len(k.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 is %d bytes", ErrKey, len(k.Ed25519))
	}
	a, ok := sigverify.Lookup(k.PQ.Alg)
	switch {
	case !ok:
		return fmt.Errorf("%w: unknown alg %q", ErrKey, k.PQ.Alg)
	case a.Family == sigverify.FamilyEC:
		return fmt.Errorf("%w: alg %q is not post-quantum", ErrKey, k.PQ.Alg)
	case len(k.PQ.Key) != a.PubSize:
		return fmt.Errorf("%w: %s key is %d bytes, want %d", ErrKey, k.PQ.Alg, len(k.PQ.Key), a.PubSize)
	}
	return nil
}

// ValidateNew checks a key a device asks to bind: Validate, an algorithm that
// is neither verify only nor revoked by pol, whose family the policy requires
// for sigverify.PurposeIdentity, and a key pair that satisfies that purpose
// under pol (sigverify.Satisfiable). Nil pol means sigverify.DefaultPolicy.
func (k PublicKey) ValidateNew(pol *sigverify.Policy) error {
	if err := k.Validate(); err != nil {
		return err
	}
	if pol == nil {
		pol = sigverify.DefaultPolicy()
	}
	a, _ := sigverify.Lookup(k.PQ.Alg)
	fams := append(sigverify.DefaultPolicy().Require[sigverify.PurposeIdentity], pol.Require[sigverify.PurposeIdentity]...)
	switch {
	case a.VerifyOnly:
		return fmt.Errorf("%w: alg %q is verify only", ErrKey, k.PQ.Alg)
	case slices.Contains(pol.Revoked.Algs, k.PQ.Alg):
		// sigverify ignores a revoked key as if absent; a new key must not be one.
		return fmt.Errorf("%w: alg %q is revoked", ErrKey, k.PQ.Alg)
	case !slices.Contains(fams, a.Family):
		return fmt.Errorf("%w: policy does not require family %q for identity", ErrKey, a.Family)
	}
	trust := []sigverify.Entry{{KeyID: "identity", Pub: k.Ed25519, Keys: []sigverify.Key{k.PQ}}}
	if err := sigverify.Satisfiable(trust, pol, sigverify.PurposeIdentity); err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	return nil
}

// Equal reports whether k and o are the same key.
func (k PublicKey) Equal(o PublicKey) bool {
	return bytes.Equal(k.Ed25519, o.Ed25519) && k.PQ.Alg == o.PQ.Alg && bytes.Equal(k.PQ.Key, o.PQ.Key)
}

type publicKeyFields PublicKey // no methods: plain decoding

// UnmarshalJSON decodes strictly (no unknown fields, no trailing data, at
// most MaxPublicKeyEncoded bytes) and validates.
func (k *PublicKey) UnmarshalJSON(data []byte) error {
	if len(data) > MaxPublicKeyEncoded {
		return fmt.Errorf("%w: too large", ErrKey)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f publicKeyFields
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrKey)
	}
	if err := PublicKey(f).Validate(); err != nil {
		return err
	}
	*k = PublicKey(f)
	return nil
}

var strictCBOR = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   4,
		MaxMapPairs:       16,
		MaxArrayElements:  16,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// UnmarshalCBOR decodes strictly (no unknown or duplicate keys, at most
// MaxPublicKeyEncoded bytes) and validates.
func (k *PublicKey) UnmarshalCBOR(data []byte) error {
	if len(data) > MaxPublicKeyEncoded {
		return fmt.Errorf("%w: too large", ErrKey)
	}
	var f publicKeyFields
	if err := strictCBOR.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	if err := PublicKey(f).Validate(); err != nil {
		return err
	}
	*k = PublicKey(f)
	return nil
}

// ---- derived values (W4) ----

// FingerprintV2 is sha256("admrl-identity/v2" 0x00 ed25519 alg 0x00 pq-key).
// It is identity_fp, the revocation tombstone of a key that is not
// ML-DSA-65, the bound marker and EdgeWire identity hash v2. Defined for any
// hybrid key, ML-DSA-65 included (identity_fp of a host not yet re-keyed).
func FingerprintV2(k PublicKey) [32]byte {
	h := sha256.New()
	h.Write([]byte(fingerprintV2Prefix))
	h.Write([]byte{0})
	h.Write(k.Ed25519)
	h.Write([]byte(k.PQ.Alg))
	h.Write([]byte{0})
	h.Write(k.PQ.Key)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// KeyIDV2 is the EdgeWire key id v2: the first 8 bytes of FingerprintV2,
// lowercase hex.
func KeyIDV2(k PublicKey) string {
	fp := FingerprintV2(k)
	return hex.EncodeToString(fp[:8])
}

// FingerprintV1 is the first form, sha256(ed25519 || mldsa65): EdgeWire
// identity hash v1 and, in hex, the bound marker of an ML-DSA-65 key.
func FingerprintV1(ed25519, mldsa65 []byte) [32]byte {
	h := sha256.New()
	h.Write(ed25519)
	h.Write(mldsa65)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// KeyIDV1 is the EdgeWire key id v1: the first 8 bytes of FingerprintV1,
// lowercase hex.
func KeyIDV1(ed25519, mldsa65 []byte) string {
	fp := FingerprintV1(ed25519, mldsa65)
	return hex.EncodeToString(fp[:8])
}

// TombstoneV1 is the revocation fingerprint of an ML-DSA-65 key, first form:
// hex sha256 of the stored strings ed25519_b64 ":" mldsa65_b64 (padded
// URL-safe base64, exactly as stored). Empty when either is empty.
func TombstoneV1(ed25519B64, mldsa65B64 string) string {
	if ed25519B64 == "" || mldsa65B64 == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(ed25519B64 + ":" + mldsa65B64))
	return hex.EncodeToString(sum[:])
}

// Tombstone is the revocation fingerprint of k: TombstoneV1 for an
// ML-DSA-65 key, hex FingerprintV2 otherwise (W4: ML-DSA-65 tombstones keep
// their first form).
func Tombstone(k PublicKey) string {
	if k.PQ.Alg == sigverify.AlgMLDSA65 {
		return TombstoneV1(base64.URLEncoding.EncodeToString(k.Ed25519), base64.URLEncoding.EncodeToString(k.PQ.Key))
	}
	fp := FingerprintV2(k)
	return hex.EncodeToString(fp[:])
}

// ---- payload and signing inputs ----

// BindPayload is the fields of a bind payload v2.
type BindPayload struct {
	HostID    string
	Nonce     string
	Key       PublicKey
	Timestamp string // unix seconds, decimal
}

// Bytes is the payload v2:
// host_id ":" nonce ":" ed25519_b64url ":" alg ":" pq_b64url ":" ts, keys in
// padded URL-safe base64. Six fields where v1 has five, so a v1 payload never
// parses as v2.
func (p BindPayload) Bytes() []byte {
	return []byte(p.HostID + ":" + p.Nonce + ":" + base64.URLEncoding.EncodeToString(p.Key.Ed25519) + ":" +
		p.Key.PQ.Alg + ":" + base64.URLEncoding.EncodeToString(p.Key.PQ.Key) + ":" + p.Timestamp)
}

// ParseBindPayloadV2 parses a payload v2 and validates the key
// (PublicKey.Validate). It refuses anything over MaxBindPayload, a field
// count other than six, empty fields, non-canonical base64, a timestamp that
// is not decimal digits, and every v1 payload.
func ParseBindPayloadV2(b []byte) (BindPayload, error) {
	if len(b) > MaxBindPayload {
		return BindPayload{}, fmt.Errorf("%w: too large", ErrPayload)
	}
	f := strings.Split(string(b), ":")
	if len(f) != 6 {
		return BindPayload{}, fmt.Errorf("%w: %d fields", ErrPayload, len(f))
	}
	for _, s := range f {
		if s == "" {
			return BindPayload{}, fmt.Errorf("%w: empty field", ErrPayload)
		}
	}
	if !decimal(f[5]) {
		return BindPayload{}, fmt.Errorf("%w: bad timestamp", ErrPayload)
	}
	ed, err1 := decode64(f[2])
	pq, err2 := decode64(f[4])
	if err1 != nil || err2 != nil {
		return BindPayload{}, fmt.Errorf("%w: bad base64", ErrPayload)
	}
	k := PublicKey{Ed25519: ed, PQ: sigverify.Key{Alg: f[3], Key: pq}}
	if err := k.Validate(); err != nil {
		return BindPayload{}, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	return BindPayload{HostID: f[0], Nonce: f[1], Key: k, Timestamp: f[5]}, nil
}

func decimal(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func prefixed(domain string, payload []byte) []byte {
	return append([]byte(domain), payload...)
}

// BindNKeyMessageV2 is what the nkey signs for sig: DomainBindNKeyV2 ||
// payload.
func BindNKeyMessageV2(payload []byte) []byte { return prefixed(DomainBindNKeyV2, payload) }

// BindMessageV2 is what the new and the previous key pairs sign:
// DomainBindV2 || payload.
func BindMessageV2(payload []byte) []byte { return prefixed(DomainBindV2, payload) }

// ChallengeMessageV2 is what sig_pq of a challenge covers:
// DomainChallengeV2 || payload, where payload is the exact byte string the
// nkey signs on onboard or renew.
func ChallengeMessageV2(payload []byte) []byte { return prefixed(DomainChallengeV2, payload) }

// ---- bind request and reply ----

// BindRequest is the CBOR body of POST /device-auth/v2/identity/bind, v1 and
// v2 fields together (text keys). Keys and signatures are padded URL-safe
// base64 strings, except PQ. The v1 fields keep today's order, so a v1 bind
// encodes byte for byte as before.
//
// v1: mldsa65_pub, mldsa_sig and prev_mldsa_sig, no pq.
// v2: pq, sig_pq, prev_ed25519_sig and, for a host already bound, one of
// prev_mldsa_sig (stored key ML-DSA-65) or prev_sig_pq (stored key otherwise);
// no mldsa65_pub or mldsa_sig.
type BindRequest struct {
	HostID    string `cbor:"host_id"`
	Nonce     string `cbor:"nonce"`
	Timestamp string `cbor:"ts"`
	// Ed25519Pub is the new Ed25519 key.
	Ed25519Pub string `cbor:"ed25519_pub"`
	MLDSA65Pub string `cbor:"mldsa65_pub,omitempty"` // v1 only
	// Sig is the nkey signature (v1 domain or DomainBindNKeyV2).
	Sig string `cbor:"sig"`
	// Ed25519Sig is by the new Ed25519 key.
	Ed25519Sig string `cbor:"ed25519_sig"`
	MLDSASig   string `cbor:"mldsa_sig,omitempty"` // v1 only
	// PrevMLDSASig is by the stored ML-DSA-65 key.
	PrevMLDSASig string `cbor:"prev_mldsa_sig,omitempty"`

	// PQ is the new post-quantum key (v2).
	PQ *sigverify.Key `cbor:"pq,omitempty"`
	// SigPQ is by the new post-quantum key (v2).
	SigPQ string `cbor:"sig_pq,omitempty"`
	// PrevEd25519Sig is by the stored Ed25519 key (v2).
	PrevEd25519Sig string `cbor:"prev_ed25519_sig,omitempty"`
	// PrevSigPQ is by the stored post-quantum key when it is not ML-DSA-65
	// (v2).
	PrevSigPQ string `cbor:"prev_sig_pq,omitempty"`
}

// IsV2 reports whether r is a v2 bind (it carries pq).
func (r *BindRequest) IsV2() bool { return r.PQ != nil }

// CheckShapeV2 is the shape check of a v2 bind: host_id, nonce, ts,
// ed25519_pub, sig, ed25519_sig, pq and sig_pq present, mldsa65_pub and
// mldsa_sig absent, and no ':' in host_id, nonce or ts (payload grammar).
func (r *BindRequest) CheckShapeV2() error {
	switch {
	case r.PQ == nil || r.PQ.Alg == "" || len(r.PQ.Key) == 0:
		return fmt.Errorf("%w: no pq", ErrShape)
	case r.HostID == "" || r.Nonce == "" || r.Timestamp == "" || r.Ed25519Pub == "" ||
		r.Sig == "" || r.Ed25519Sig == "" || r.SigPQ == "":
		return fmt.Errorf("%w: missing field", ErrShape)
	case r.MLDSA65Pub != "" || r.MLDSASig != "":
		return fmt.Errorf("%w: v1 field in a v2 bind", ErrShape)
	case strings.Contains(r.HostID+r.Nonce+r.Timestamp, ":"):
		return fmt.Errorf("%w: ':' in host_id, nonce or ts", ErrShape)
	}
	return nil
}

// KeyV2 decodes the new key of a v2 bind and checks it with ValidateNew
// under pol. Errors wrap ErrKey (ErrShape when pq is absent).
func (r *BindRequest) KeyV2(pol *sigverify.Policy) (PublicKey, error) {
	if r.PQ == nil {
		return PublicKey{}, fmt.Errorf("%w: no pq", ErrShape)
	}
	ed, err := decode64(r.Ed25519Pub)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: ed25519_pub: %v", ErrKey, err)
	}
	k := PublicKey{Ed25519: ed, PQ: *r.PQ}
	if err := k.ValidateNew(pol); err != nil {
		return PublicKey{}, err
	}
	return k, nil
}

// VerifyV2 checks the key signatures of a v2 bind, in the contract's order:
// the new Ed25519 key (ErrEd25519Sig), the new post-quantum key (ErrPQSig),
// then, when prev is not nil (the host already has a key), both halves of
// prev (ErrContinuity): prev_ed25519_sig and prev_mldsa_sig for an ML-DSA-65
// prev, prev_sig_pq otherwise. key comes from KeyV2; hostID is the host the
// nkey belongs to. The nkey signature (sig over
// BindNKeyMessageV2(payload)) is the caller's, checked before this.
// Re-binding the stored key passes with prev equal to key.
func (r *BindRequest) VerifyV2(hostID string, key PublicKey, prev *PublicKey) error {
	msg := BindMessageV2(BindPayload{HostID: hostID, Nonce: r.Nonce, Key: key, Timestamp: r.Timestamp}.Bytes())
	if !verify(sigverify.AlgEd25519, key.Ed25519, msg, r.Ed25519Sig) {
		return ErrEd25519Sig
	}
	if !verify(key.PQ.Alg, key.PQ.Key, msg, r.SigPQ) {
		return ErrPQSig
	}
	if prev == nil {
		return nil
	}
	prevPQ := r.PrevSigPQ
	if prev.PQ.Alg == sigverify.AlgMLDSA65 {
		prevPQ = r.PrevMLDSASig
	}
	if !verify(sigverify.AlgEd25519, prev.Ed25519, msg, r.PrevEd25519Sig) || !verify(prev.PQ.Alg, prev.PQ.Key, msg, prevPQ) {
		return ErrContinuity
	}
	return nil
}

// VerifyChallengeV2 checks sig_pq of an onboard or renew challenge by the
// stored key k over ChallengeMessageV2(payload). Errors are ErrPQSig.
func VerifyChallengeV2(k PublicKey, payload []byte, sigPQ string) error {
	if !verify(k.PQ.Alg, k.PQ.Key, ChallengeMessageV2(payload), sigPQ) {
		return ErrPQSig
	}
	return nil
}

// verify checks a padded URL-safe base64 signature through the sigverify
// registry (sizes included). Revocation in the crypto policy is not applied
// here: a stored key is checked by the algorithm it was bound with.
func verify(alg string, pub, msg []byte, sigB64 string) bool {
	a, ok := sigverify.Lookup(alg)
	if !ok || sigB64 == "" {
		return false
	}
	sig, err := decode64(sigB64)
	return err == nil && a.Verify(pub, msg, sig)
}

// Algs is identity_algs: the post-quantum algorithms a v2 bind may name
// under pol (nil means sigverify.DefaultPolicy), sorted. Today that is
// ML-DSA-87 alone. Nil when none.
func Algs(pol *sigverify.Policy) []string {
	var out []string
	for _, name := range sigverify.Algs() {
		a, _ := sigverify.Lookup(name)
		k := PublicKey{Ed25519: make([]byte, ed25519.PublicKeySize), PQ: sigverify.Key{Alg: name, Key: make([]byte, a.PubSize)}}
		if k.ValidateNew(pol) == nil {
			out = append(out, name)
		}
	}
	return out
}

// ReplyFields are the identity keys added to the onboard, renew and bind
// replies, for embedding beside identity_version.
type ReplyFields struct {
	// IdentityFP is FingerprintV2 of the bound key; absent when none.
	IdentityFP []byte `json:"identity_fp,omitempty" cbor:"identity_fp,omitempty"`
	// IdentityAlgs is Algs under the backend's policy (onboard reply).
	IdentityAlgs []string `json:"identity_algs,omitempty" cbor:"identity_algs,omitempty"`
}

// BindReply is the reply of POST /device-auth/v2/identity/bind. With
// ReplyFields empty it encodes as today's {identity_version}.
type BindReply struct {
	IdentityVersion int `json:"identity_version" cbor:"identity_version"`
	ReplyFields
}
