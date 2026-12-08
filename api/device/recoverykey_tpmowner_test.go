package device

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// An agent that does not take ownership sends exactly today's bytes, and an
// old backend type decodes a new message's recovery key unchanged.
func TestRecoveryKeyMessageTPMOwnerIsAdditive(t *testing.T) {
	old, err := cbor.Marshal(RecoveryKeyMessage{RecoveryKey: "ADMRL-TEST"})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(old); got != "a1016a41444d524c2d54455354" {
		t.Fatalf("bytes without owner values changed: %s", got)
	}
	v := bytes.Repeat([]byte{7}, 32)
	b, err := cbor.Marshal(RecoveryKeyMessage{RecoveryKey: "ADMRL-TEST", TPMOwner: &TPMOwnerEscrow{Owner: v, Endorsement: v, Lockout: v}})
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		RecoveryKey string `cbor:"1,keyasint"`
	}
	if err := cbor.Unmarshal(b, &legacy); err != nil || legacy.RecoveryKey != "ADMRL-TEST" {
		t.Fatalf("old reader: %q %v", legacy.RecoveryKey, err)
	}
	var back RecoveryKeyMessage
	if err := cbor.Unmarshal(b, &back); err != nil || back.TPMOwner == nil || !bytes.Equal(back.TPMOwner.Lockout, v) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}
