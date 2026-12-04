package updates

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/envelope"
)

// The manifest reply carries the org key set chain under key 5; without one
// its bytes are what they were, and a reader without the field still reads
// the rest.
func TestUpdateManifestResponseOrgControl(t *testing.T) {
	type old struct {
		Available      bool                     `cbor:"1,keyasint,omitzero"`
		Manifest       *UpdateManifest          `cbor:"2,keyasint,omitempty"`
		CryptoPolicy   *CryptoPolicyDelivery    `cbor:"3,keyasint,omitempty"`
		EnvelopeIssuer *envelope.IssuerDelivery `cbor:"4,keyasint,omitempty"`
	}
	pol := &CryptoPolicyDelivery{Policy: []byte("p"), Signatures: testSigs}
	iss := &envelope.IssuerDelivery{Cert: []byte("c"), Signatures: testSigs}
	plain := mustCBOR(t, UpdateManifestResponse{Available: true, CryptoPolicy: pol, EnvelopeIssuer: iss})
	if was := mustCBOR(t, old{Available: true, CryptoPolicy: pol, EnvelopeIssuer: iss}); !bytes.Equal(plain, was) {
		t.Fatalf("reply without org control changed: %x vs %x", plain, was)
	}
	if j := mustJSON(t, UpdateManifestResponse{Available: true}); strings.Contains(j, "org_control") {
		t.Fatalf("json without org control: %s", j)
	}
	chain := []byte{0xa1, 0x01, 0x80}
	b := mustCBOR(t, UpdateManifestResponse{Available: true, CryptoPolicy: pol, EnvelopeIssuer: iss, OrgControl: chain})
	m := cborKeys(t, b)
	if len(m) != 4 || hex.EncodeToString(m[5]) != "43a10180" {
		t.Fatalf("key 5: %x", b)
	}
	var o old
	if err := cbor.Unmarshal(b, &o); err != nil || !o.Available || o.EnvelopeIssuer == nil {
		t.Fatalf("reader without the field: %+v %v", o, err)
	}
	var got UpdateManifestResponse
	if err := cbor.Unmarshal(b, &got); err != nil || !bytes.Equal(got.OrgControl, chain) {
		t.Fatalf("round trip: %v", err)
	}
	j := mustJSON(t, UpdateManifestResponse{OrgControl: chain})
	if j != `{"available":false,"manifest":null,"org_control":"oQGA"}` {
		t.Fatalf("json %s", j)
	}
	got = UpdateManifestResponse{}
	if err := json.Unmarshal([]byte(j), &got); err != nil || !bytes.Equal(got.OrgControl, chain) {
		t.Fatalf("json round trip: %v", err)
	}
}
