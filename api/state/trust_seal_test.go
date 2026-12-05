package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Seal is CBOR key 11 of Trust ({1 fingerprint}), absent when nil and
// ignored by a decoder that predates it.
func TestTrustSeal(t *testing.T) {
	type oldTrust struct {
		HubURLs []string      `cbor:"1,keyasint,omitempty"`
		Control *ControlTrust `cbor:"10,keyasint,omitempty"`
	}
	base := Trust{HubURLs: []string{"nats://hub"}, Control: &ControlTrust{Org: "o", SetVersion: 1, Fingerprint: []byte{1}, Mode: "observe"}}
	was, _ := cbor.Marshal(oldTrust{base.HubURLs, base.Control})
	if now, _ := cbor.Marshal(&base); !bytes.Equal(now, was) {
		t.Fatalf("trust without seal changed: %x vs %x", now, was)
	}
	if b, _ := json.Marshal(&base); bytes.Contains(b, []byte(`"seal"`)) {
		t.Fatalf("json without seal: %s", b)
	}
	fp := bytes.Repeat([]byte{0xab}, 32)
	with := base
	with.Seal = &SealTrust{Fingerprint: fp}
	b, err := cbor.Marshal(&with)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || hex.EncodeToString(keys[11]) != "a1015820"+hex.EncodeToString(fp) {
		t.Fatalf("key 11: %x %v", keys[11], err)
	}
	var old oldTrust
	if err := cbor.Unmarshal(b, &old); err != nil || old.Control == nil {
		t.Fatalf("old decoder: %v", err)
	}
	var back Trust
	if err := cbor.Unmarshal(b, &back); err != nil || !bytes.Equal(back.Seal.Fingerprint, fp) {
		t.Fatalf("round trip: %v", err)
	}
	if j, _ := json.Marshal(&Trust{Seal: &SealTrust{Fingerprint: []byte{1, 2}}}); string(j) != `{"seal":{"fingerprint":"AQI="}}` {
		t.Fatalf("json %s", j)
	}
}
