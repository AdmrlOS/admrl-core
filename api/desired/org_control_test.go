package desired

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Push carries the org key set chain under key 7; without it the bytes are
// what they were, a reader without the field still reads the rest, and a
// push may carry the chain alone.
func TestPushOrgControl(t *testing.T) {
	type oldPush struct {
		Bundle             *Bundle  `cbor:"1,keyasint,omitempty"`
		RevisionHint       string   `cbor:"2,keyasint,omitempty"`
		Generation         int64    `cbor:"3,keyasint,omitempty"`
		StageOnly          bool     `cbor:"4,keyasint,omitempty"`
		ClearLocalOverride []string `cbor:"5,keyasint,omitempty"`
		PullJitterSeconds  int      `cbor:"6,keyasint,omitempty"`
	}
	full := Push{Bundle: &Bundle{Generation: 2}, RevisionHint: "r", Generation: 2, StageOnly: true, ClearLocalOverride: []string{"*"}, PullJitterSeconds: 5}
	was := mustMarshal(t, oldPush{full.Bundle, full.RevisionHint, full.Generation, full.StageOnly, full.ClearLocalOverride, full.PullJitterSeconds})
	if now := mustMarshal(t, &full); !bytes.Equal(now, was) {
		t.Fatalf("push without org control changed: %x vs %x", now, was)
	}
	if j, _ := json.Marshal(&full); bytes.Contains(j, []byte("orgControl")) {
		t.Fatalf("json without org control: %s", j)
	}
	chain := []byte{0xa1, 0x01, 0x80}
	with := full
	with.OrgControl = chain
	b := mustMarshal(t, &with)
	var keys map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &keys); err != nil || hex.EncodeToString(keys[7]) != "43a10180" || len(keys) != 7 {
		t.Fatalf("key 7: %x %v", b, err)
	}
	var old oldPush
	if err := cbor.Unmarshal(b, &old); err != nil || old.RevisionHint != "r" || old.PullJitterSeconds != 5 {
		t.Fatalf("old decoder: %+v %v", old, err)
	}
	// Alone: exactly {7: chain}.
	alone := mustMarshal(t, &Push{OrgControl: chain})
	if hex.EncodeToString(alone) != "a10743a10180" {
		t.Fatalf("alone %x", alone)
	}
	var got Push
	if err := cbor.Unmarshal(alone, &got); err != nil || !bytes.Equal(got.OrgControl, chain) || got.Bundle != nil {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	old = oldPush{}
	if err := cbor.Unmarshal(alone, &old); err != nil || old.Bundle != nil || old.RevisionHint != "" {
		t.Fatalf("old decoder on a chain-only push: %+v %v", old, err)
	}
	j, _ := json.Marshal(&Push{OrgControl: chain})
	if string(j) != `{"orgControl":"oQGA"}` {
		t.Fatalf("json %s", j)
	}
}
