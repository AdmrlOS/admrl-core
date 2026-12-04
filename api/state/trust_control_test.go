package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Control is CBOR key 10 of Trust, absent when nil, ignored by a decoder that
// predates it, and round-trips in CBOR and JSON.
func TestTrustControl(t *testing.T) {
	type oldTrust struct {
		HubURLs           []string       `cbor:"1,keyasint,omitempty"`
		TrustStoreVersion int64          `cbor:"2,keyasint,omitempty"`
		TrustStoreETag    string         `cbor:"3,keyasint,omitempty"`
		EdgeWireTrust     []TrustKey     `cbor:"4,keyasint,omitempty"`
		CryptoPolicy      *CryptoPolicy  `cbor:"5,keyasint,omitempty"`
		Envelope          *EnvelopeTrust `cbor:"6,keyasint,omitempty"`
		Secret            *SecretTrust   `cbor:"7,keyasint,omitempty"`
		Identity          *IdentityTrust `cbor:"8,keyasint,omitempty"`
		Hub               *HubTrust      `cbor:"9,keyasint,omitempty"`
	}
	base := *trustFixture().Trust
	base.Identity = &IdentityTrust{Alg: "ML-DSA-87"}
	base.Hub = &HubTrust{Mode: "prefer"}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.TrustStoreVersion, base.TrustStoreETag, base.EdgeWireTrust, base.CryptoPolicy,
		base.Envelope, base.Secret, base.Identity, base.Hub})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without control changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`"control"`)) {
		t.Fatalf("json without control: %s", b)
	}
	with := base
	fp := bytes.Repeat([]byte{0xcd}, 32)
	with.Control = &ControlTrust{Org: "o", SetVersion: 2, Fingerprint: fp, Mode: "enforce", Refused: map[string]uint64{"command": 3}}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || keys[10] == nil {
		t.Fatalf("key 10 missing: %v", err)
	}
	// map(5) 1:"o" 2:2 3:bytes(32) 4:"enforce" 5:{"command":3}
	want := "a5" + "01616f" + "0202" + "035820" + hex.EncodeToString(fp) + "0467656e666f726365" + "05a167636f6d6d616e6403"
	if got := hex.EncodeToString(keys[10]); got != want {
		t.Fatalf("key 10 encoding %s", got)
	}
	// Without refusals key 5 is omitted.
	if b, _ := cbor.Marshal(&ControlTrust{Org: "o", SetVersion: 1, Fingerprint: fp, Mode: "observe"}); hex.EncodeToString(b) !=
		"a4"+"01616f"+"0201"+"035820"+hex.EncodeToString(fp)+"04676f627365727665" {
		t.Fatalf("minimal control encoding %x", b)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.Hub == nil || old.Identity == nil {
		t.Fatalf("old decoder: %v %+v", err, old)
	}
	var got Trust
	if err := cbor.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got.Control, with.Control) {
		t.Fatalf("cbor round trip: %v %+v", err, got.Control)
	}
	j, _ := json.Marshal(&ControlTrust{Org: "o", SetVersion: 1, Fingerprint: []byte{1}, Mode: "observe", Refused: map[string]uint64{"config": 1}})
	if string(j) != `{"org":"o","setVersion":1,"fingerprint":"AQ==","mode":"observe","refused":{"config":1}}` {
		t.Fatalf("json %s", j)
	}
	j, _ = json.Marshal(&with)
	got = Trust{}
	if err := json.Unmarshal(j, &got); err != nil || !reflect.DeepEqual(got.Control, with.Control) {
		t.Fatalf("json round trip: %v %s", err, j)
	}
}
