package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Loader is CBOR key 13 of Trust, absent when nil, ignored by a decoder that
// predates it, comparable, and round-trips in CBOR and JSON.
func TestTrustLoader(t *testing.T) {
	type oldTrust struct {
		HubURLs []string `cbor:"1,keyasint,omitempty"`
		TPMSeal *TPMSeal `cbor:"12,keyasint,omitempty"`
	}
	base := Trust{HubURLs: []string{"nats://hub"}, TPMSeal: &TPMSeal{Capable: true}}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.TPMSeal})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without loader changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`loader`)) {
		t.Fatalf("json without loader: %s", b)
	}

	lt := &LoaderTrust{HopReady: true, HopReason: "r", SlotA: LoaderVerdictVerified, SlotB: LoaderVerdictReadError, Digest: "ab", Sealed: true, SealBranch: true, Finalized: true, Current: true}
	with := base
	with.Loader = lt
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	// {1: true, 2: "r", 3: 1, 4: 8, 5: "ab", 6: true, 7: true, 8: true, 9: true}
	if got, want := hex.EncodeToString(keys[13]), "a901f5026172030104080562616206f507f508f509f5"; got != want {
		t.Fatalf("key 13: %s, want %s", got, want)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.TPMSeal == nil {
		t.Fatalf("old decoder: %v", err)
	}
	var back Trust
	if err := cbor.Unmarshal(b, &back); err != nil || back.Loader == nil || *back.Loader != *lt {
		t.Fatalf("cbor round trip: %v %+v", err, back.Loader)
	}
	j, err := json.Marshal(&Trust{Loader: lt})
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != `{"loader":{"hopReady":true,"hopReason":"r","slotA":1,"slotB":8,"digest":"ab","sealed":true,"sealBranch":true,"finalized":true,"current":true}}` {
		t.Fatalf("json %s", j)
	}
	var jb Trust
	if err := json.Unmarshal(j, &jb); err != nil || *jb.Loader != *lt {
		t.Fatalf("json round trip: %v %+v", err, jb.Loader)
	}
	// hopReady is always present: a device that is not ready says so.
	if j, _ := json.Marshal(&LoaderTrust{HopReason: "loader seal branch missing"}); string(j) != `{"hopReady":false,"hopReason":"loader seal branch missing"}` {
		t.Fatalf("json not ready %s", j)
	}
}

// A document from an agent before key 13 decodes with Loader nil.
func TestTrustLoaderAbsent(t *testing.T) {
	b, err := cbor.Marshal(trustFixture())
	if err != nil {
		t.Fatal(err)
	}
	var ds DeviceState
	if err := cbor.Unmarshal(b, &ds); err != nil {
		t.Fatal(err)
	}
	if ds.Trust == nil || ds.Trust.Loader != nil {
		t.Fatalf("old document: %+v", ds.Trust)
	}
}
