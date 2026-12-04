package mediaindex

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

func TestSignedSignatures(t *testing.T) {
	old, _ := json.Marshal(Signed{KeyID: "k", Manifest: []byte("m"), Signature: []byte("s")})
	if string(old) != `{"key_id":"k","manifest":"bQ==","signature":"cw=="}` {
		t.Fatalf("encoding without signatures changed: %s", old)
	}
	want := Signed{KeyID: "k", Manifest: []byte("m"), Signature: []byte("s"),
		Signatures: []sigverify.Sig{{Alg: sigverify.AlgMLDSA87, KeyID: "k", Sig: []byte{1}}}}
	b, _ := json.Marshal(want)
	if string(b) != `{"key_id":"k","manifest":"bQ==","signature":"cw==","signatures":[{"alg":"ML-DSA-87","kid":"k","sig":"AQ=="}]}` {
		t.Fatalf("%s", b)
	}
	var got Signed
	if err := json.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
}
