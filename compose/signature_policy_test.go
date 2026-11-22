package compose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

func testKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestSpecValidateSignaturePolicy(t *testing.T) {
	good := &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{{Name: "ci", PublicKey: testKeyPEM(t)}}}
	spec := &SpecV1{Image: "ghcr.io/acme/app:1", SignaturePolicy: good}
	if err := spec.Validate(); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	if err := (&SpecV1{Image: "x"}).Validate(); err != nil {
		t.Fatalf("nil policy rejected: %v", err)
	}

	for name, bad := range map[string]*container.SignaturePolicy{
		"required without roots": {Required: true},
		"garbage key":            {CosignKeys: []container.CosignKey{{PublicKey: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"}}},
		"empty key":              {CosignKeys: []container.CosignKey{{Name: "x"}}},
		"notation without ids":   {Notation: &container.NotationTrust{CACerts: []string{"junk"}}},
	} {
		err := (&SpecV1{Image: "x", SignaturePolicy: bad}).Validate()
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != "spec.signaturePolicy" || fe.Message == "" {
			t.Errorf("%s: err = %v, want FieldError on spec.signaturePolicy", name, err)
		}
	}
}

// The policy rides the immutable spec version: JSON (API) round-trips it
// (BSON storage: proved in the backend storage codec).
func TestSpecSignaturePolicyRoundTrips(t *testing.T) {
	pol := &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{{Name: "ci", PublicKey: testKeyPEM(t)}},
		Notation: &container.NotationTrust{Name: "n", CACerts: []string{"c"}, TrustedIdentities: []string{"*"}}}
	in := &SpecV1{Image: "x", SignaturePolicy: pol}

	j, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(j, &m)
	sp, ok := m["signaturePolicy"].(map[string]any)
	if !ok || sp["required"] != true || sp["cosignKeys"] == nil || sp["notation"] == nil {
		t.Fatalf("json = %s", j)
	}
	var outJ SpecV1
	if err := json.Unmarshal(j, &outJ); err != nil || outJ.SignaturePolicy == nil || outJ.SignaturePolicy.CosignKeys[0].PublicKey != pol.CosignKeys[0].PublicKey {
		t.Fatalf("json round trip: %+v, %v", outJ.SignaturePolicy, err)
	}

	// Absent stays absent (omitempty) so legacy documents are unchanged.
	jb, _ := json.Marshal(&SpecV1{Image: "x"})
	var m2 map[string]any
	_ = json.Unmarshal(jb, &m2)
	if _, present := m2["signaturePolicy"]; present {
		t.Fatalf("nil policy serialised: %s", jb)
	}
}
