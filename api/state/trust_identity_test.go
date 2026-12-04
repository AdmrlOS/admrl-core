package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Identity is CBOR key 8 of Trust, absent when nil, ignored by a decoder that
// predates it, and round-trips in CBOR and JSON.
func TestTrustIdentity(t *testing.T) {
	type oldTrust struct {
		HubURLs           []string       `cbor:"1,keyasint,omitempty"`
		TrustStoreVersion int64          `cbor:"2,keyasint,omitempty"`
		TrustStoreETag    string         `cbor:"3,keyasint,omitempty"`
		EdgeWireTrust     []TrustKey     `cbor:"4,keyasint,omitempty"`
		CryptoPolicy      *CryptoPolicy  `cbor:"5,keyasint,omitempty"`
		Envelope          *EnvelopeTrust `cbor:"6,keyasint,omitempty"`
		Secret            *SecretTrust   `cbor:"7,keyasint,omitempty"`
	}
	base := *trustFixture().Trust
	base.Secret = &SecretTrust{Epoch: 2}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.TrustStoreVersion, base.TrustStoreETag, base.EdgeWireTrust, base.CryptoPolicy, base.Envelope, base.Secret})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without an identity changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`"identity"`)) {
		t.Fatalf("json without identity: %s", b)
	}
	with := base
	fp := bytes.Repeat([]byte{0xab}, 32)
	with.Identity = &IdentityTrust{Alg: "ML-DSA-87", Fingerprint: fp, RekeyPending: true}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || keys[8] == nil {
		t.Fatalf("key 8 missing: %v", err)
	}
	// map(3) 1:"ML-DSA-87" 2:bytes(32) 3:true
	if got, want := hex.EncodeToString(keys[8]), "a301694d4c2d4453412d383702582"+"0"+hex.EncodeToString(fp)+"03f5"; got != want {
		t.Fatalf("key 8 encoding %s", got)
	}
	if b, _ := cbor.Marshal(&IdentityTrust{Alg: "ML-DSA-65"}); hex.EncodeToString(b) != "a101694d4c2d4453412d3635" {
		t.Fatalf("minimal identity encoding %x", b)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.Secret == nil {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var got Trust
	if err := cbor.Unmarshal(b, &got); err != nil || got.Identity == nil || got.Identity.Alg != "ML-DSA-87" ||
		!bytes.Equal(got.Identity.Fingerprint, fp) || !got.Identity.RekeyPending {
		t.Fatalf("cbor round trip: %v %+v", err, got.Identity)
	}
	j, _ := json.Marshal(&IdentityTrust{Alg: "ML-DSA-87", RekeyPending: true})
	if string(j) != `{"alg":"ML-DSA-87","rekeyPending":true}` {
		t.Fatalf("json %s", j)
	}
}
