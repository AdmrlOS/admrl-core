package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Secret is CBOR key 7 of Trust, absent when nil, ignored by a decoder that
// predates it, and round-trips in CBOR and JSON.
func TestTrustSecret(t *testing.T) {
	type oldTrust struct {
		HubURLs           []string       `cbor:"1,keyasint,omitempty"`
		TrustStoreVersion int64          `cbor:"2,keyasint,omitempty"`
		TrustStoreETag    string         `cbor:"3,keyasint,omitempty"`
		EdgeWireTrust     []TrustKey     `cbor:"4,keyasint,omitempty"`
		CryptoPolicy      *CryptoPolicy  `cbor:"5,keyasint,omitempty"`
		Envelope          *EnvelopeTrust `cbor:"6,keyasint,omitempty"`
	}
	base := *trustFixture().Trust
	base.CryptoPolicy = &CryptoPolicy{Sequence: 3}
	base.Envelope = &EnvelopeTrust{KID: "env-staging-1", Serial: 2}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.TrustStoreVersion, base.TrustStoreETag, base.EdgeWireTrust, base.CryptoPolicy, base.Envelope})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without a secret changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`"secret"`)) {
		t.Fatalf("json without secret: %s", b)
	}
	with := base
	with.Secret = &SecretTrust{Epoch: 2, Proven: true, GatewaySession: 2, Fallback: true}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || keys[7] == nil {
		t.Fatalf("key 7 missing: %v", err)
	}
	if got := hex.EncodeToString(keys[7]); got != "a4010202f5030204f5" {
		t.Fatalf("key 7 encoding %s", got)
	}
	if b, _ := cbor.Marshal(&SecretTrust{Epoch: 1}); hex.EncodeToString(b) != "a10101" {
		t.Fatalf("minimal secret encoding %x", b)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.TrustStoreVersion != 7 || old.Envelope == nil {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var got Trust
	if err := cbor.Unmarshal(b, &got); err != nil || got.Secret == nil || *got.Secret != *with.Secret {
		t.Fatalf("cbor round trip: %v %+v", err, got.Secret)
	}
	j, _ := json.Marshal(with.Secret)
	if string(j) != `{"epoch":2,"proven":true,"gatewaySession":2,"fallback":true}` {
		t.Fatalf("json %s", j)
	}
	got = Trust{}
	if j, _ = json.Marshal(&with); json.Unmarshal(j, &got) != nil || got.Secret == nil || *got.Secret != *with.Secret {
		t.Fatalf("json round trip: %s", j)
	}
}
