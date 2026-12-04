package updates

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/envelope"
)

// The manifest reply carries the envelope issuer under key 4; without one
// its bytes are what they were, and a reader without the field still reads
// the rest.
func TestUpdateManifestResponseEnvelopeIssuer(t *testing.T) {
	type old struct {
		Available    bool                  `cbor:"1,keyasint,omitzero"`
		Manifest     *UpdateManifest       `cbor:"2,keyasint,omitempty"`
		CryptoPolicy *CryptoPolicyDelivery `cbor:"3,keyasint,omitempty"`
	}
	pol := &CryptoPolicyDelivery{Policy: []byte("p"), Signatures: testSigs}
	plain := mustCBOR(t, UpdateManifestResponse{Available: true, CryptoPolicy: pol})
	if was := mustCBOR(t, old{Available: true, CryptoPolicy: pol}); !bytes.Equal(plain, was) {
		t.Fatalf("reply without an issuer changed: %x vs %x", plain, was)
	}
	if j := mustJSON(t, UpdateManifestResponse{Available: true}); strings.Contains(j, "envelope_issuer") {
		t.Fatalf("json without an issuer: %s", j)
	}
	d := &envelope.IssuerDelivery{Cert: []byte(`{"schema":"admiral.envelope-issuer/v1"}`), Signatures: testSigs}
	b := mustCBOR(t, UpdateManifestResponse{Available: true, CryptoPolicy: pol, EnvelopeIssuer: d})
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(b, &m); err != nil || m[4] == nil || len(m) != 3 {
		t.Fatalf("no key 4: %x %v", b, err)
	}
	var o old
	if err := cbor.Unmarshal(b, &o); err != nil || !o.Available || o.CryptoPolicy == nil {
		t.Fatalf("reader without the field: %+v %v", o, err)
	}
	var got UpdateManifestResponse
	if err := cbor.Unmarshal(b, &got); err != nil || got.EnvelopeIssuer == nil || !bytes.Equal(got.EnvelopeIssuer.Cert, d.Cert) || len(got.EnvelopeIssuer.Signatures) != 2 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	j := mustJSON(t, UpdateManifestResponse{EnvelopeIssuer: d})
	if !strings.Contains(j, `"envelope_issuer":{"cert":"eyJzY2hlbWEiOiJhZG1pcmFsLmVudmVsb3BlLWlzc3Vlci92MSJ9","signatures":[`) {
		t.Fatalf("json %s", j)
	}
	got = UpdateManifestResponse{}
	if err := json.Unmarshal([]byte(j), &got); err != nil || !bytes.Equal(got.EnvelopeIssuer.Cert, d.Cert) {
		t.Fatalf("json round trip: %v", err)
	}
}
