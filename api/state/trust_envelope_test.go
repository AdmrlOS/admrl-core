package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Envelope is CBOR key 6 of Trust, absent when nil, ignored by a decoder
// that predates it, and round-trips in CBOR and JSON.
func TestTrustEnvelope(t *testing.T) {
	type oldTrust struct {
		HubURLs           []string      `cbor:"1,keyasint,omitempty"`
		TrustStoreVersion int64         `cbor:"2,keyasint,omitempty"`
		TrustStoreETag    string        `cbor:"3,keyasint,omitempty"`
		EdgeWireTrust     []TrustKey    `cbor:"4,keyasint,omitempty"`
		CryptoPolicy      *CryptoPolicy `cbor:"5,keyasint,omitempty"`
	}
	base := *trustFixture().Trust
	base.CryptoPolicy = &CryptoPolicy{Sequence: 3}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.TrustStoreVersion, base.TrustStoreETag, base.EdgeWireTrust, base.CryptoPolicy})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without an envelope issuer changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`"envelope"`)) {
		t.Fatalf("json without envelope: %s", b)
	}
	with := base
	with.Envelope = &EnvelopeTrust{KID: "env-staging-1", Serial: 2, NotAfter: time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC), Enforce: true, Missing: 3, Invalid: 1}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || keys[6] == nil {
		t.Fatalf("key 6 missing: %v", err)
	}
	if got := hex.EncodeToString(keys[6]); got != "a6016d656e762d73746167696e672d310202031a6b3ae10004f505030601" { // NotAfter as unix seconds, like TrustKey
		t.Fatalf("key 6 encoding %s", got)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.TrustStoreVersion != 7 || old.CryptoPolicy == nil {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var got Trust
	if err := cbor.Unmarshal(b, &got); err != nil || !sameEnvelope(got.Envelope, with.Envelope) {
		t.Fatalf("cbor round trip: %v %+v", err, got.Envelope)
	}
	j, _ := json.Marshal(with.Envelope)
	if string(j) != `{"kid":"env-staging-1","serial":2,"notAfter":"2027-01-04T00:00:00Z","enforce":true,"missing":3,"invalid":1}` {
		t.Fatalf("json %s", j)
	}
	got = Trust{}
	if j, _ = json.Marshal(&with); json.Unmarshal(j, &got) != nil || !sameEnvelope(got.Envelope, with.Envelope) {
		t.Fatalf("json round trip: %s", j)
	}
}

// sameEnvelope compares with the time by instant (CBOR decodes to local time).
func sameEnvelope(a, b *EnvelopeTrust) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	x.NotAfter, y.NotAfter = time.Time{}, time.Time{}
	return x == y && a.NotAfter.Equal(b.NotAfter)
}
