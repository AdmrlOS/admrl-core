package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// TPMSeal is CBOR key 12 of Trust, absent when nil, ignored by a decoder
// that predates it, and round-trips in CBOR and JSON.
func TestTrustTPMSeal(t *testing.T) {
	type oldTrust struct {
		HubURLs []string   `cbor:"1,keyasint,omitempty"`
		Seal    *SealTrust `cbor:"11,keyasint,omitempty"`
	}
	base := Trust{HubURLs: []string{"nats://hub"}, Seal: &SealTrust{Fingerprint: []byte{1}}}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.Seal})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without tpm seal changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`tpmSeal`)) {
		t.Fatalf("json without tpm seal: %s", b)
	}

	ts := &TPMSeal{Capable: true, Reason: "r", Mode: TPMSealModeDual, Owner: true, Branches: 3, CapPCR: 12, LogReplay: true, Anchor: TPMSealAnchorNone}
	with := base
	with.TPMSeal = ts
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	// {1: true, 2: "r", 3: "dual", 4: true, 5: 3, 6: 12, 7: true, 8: "none"}
	if got, want := hex.EncodeToString(keys[12]), "a801f502617203646475616c04f50503060c07f508646e6f6e65"; got != want {
		t.Fatalf("key 12: %s, want %s", got, want)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.Seal == nil {
		t.Fatalf("old decoder: %v", err)
	}
	var back Trust
	if err := cbor.Unmarshal(b, &back); err != nil || back.TPMSeal == nil || *back.TPMSeal != *ts {
		t.Fatalf("cbor round trip: %v %+v", err, back.TPMSeal)
	}
	j, err := json.Marshal(&Trust{TPMSeal: ts})
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != `{"tpmSeal":{"capable":true,"reason":"r","mode":"dual","owner":true,"branches":3,"capPcr":12,"logReplay":true,"anchor":"none"}}` {
		t.Fatalf("json %s", j)
	}
	var jb Trust
	if err := json.Unmarshal(j, &jb); err != nil || *jb.TPMSeal != *ts {
		t.Fatalf("json round trip: %v %+v", err, jb.TPMSeal)
	}
	// capable is always present: a refused device says so.
	if j, _ := json.Marshal(&TPMSeal{Reason: "firmware TPM"}); string(j) != `{"capable":false,"reason":"firmware TPM"}` {
		t.Fatalf("json not capable %s", j)
	}
}

// A document from an agent before key 12 decodes with TPMSeal nil.
func TestTrustTPMSealAbsent(t *testing.T) {
	b, err := cbor.Marshal(trustFixture())
	if err != nil {
		t.Fatal(err)
	}
	var ds DeviceState
	if err := cbor.Unmarshal(b, &ds); err != nil {
		t.Fatal(err)
	}
	if ds.Trust == nil || ds.Trust.TPMSeal != nil {
		t.Fatalf("old document: %+v", ds.Trust)
	}
	var fromJSON Trust
	if err := json.Unmarshal([]byte(`{"hubUrls":["x"]}`), &fromJSON); err != nil || fromJSON.TPMSeal != nil {
		t.Fatalf("old json: %v %+v", err, fromJSON.TPMSeal)
	}
}
