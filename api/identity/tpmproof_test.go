package identity

import (
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// The bytes below are frozen: devices and control planes of different ages
// read each other's.
func TestTPMProofGolden(t *testing.T) {
	nonce := ChallengeTPMNonce([]byte("dev-golden:UPUB:nonce-golden:1767139200"))
	if got, want := hex.EncodeToString(nonce), "5e347005797d51b54f286714ac7dcedd3d427ad71f18a079e9b76a351d884dd9"; got != want {
		t.Errorf("qualifying data %s, want %s", got, want)
	}
	for name, c := range map[string]struct {
		p    TPMProof
		want string
	}{
		"quote":  {TPMProof{AKPublic: []byte{1, 2}, Quoted: []byte{3}, Signature: []byte{4, 5}}, "a30142010202410303420405"},
		"no tpm": {TPMProof{Reason: TPMProofNoTPM}, "a104666e6f5f74706d"},
		"failed": {TPMProof{Reason: TPMProofFailed}, "a1046a74706d5f6661696c6564"},
	} {
		b, err := cbor.Marshal(c.p)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(b); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// The label keeps a proof apart from every other signature over the payload.
func TestChallengeTPMNonceIsLabelled(t *testing.T) {
	p := []byte("a:b:c:1")
	if string(ChallengeTPMNonce(p)) == string(ChallengeTPMNonce([]byte("a:b:d:1"))) {
		t.Error("two challenges have one nonce")
	}
	if len(ChallengeTPMNonce(p)) != 32 {
		t.Error("the qualifying data is not 32 bytes")
	}
}
