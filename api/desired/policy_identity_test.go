package desired

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// identity.rekey is optional: absent by default, validated, clamped on the
// device, layered like the other fields, and absent from the default policy.
func TestIdentityPolicyRekey(t *testing.T) {
	if IdentityRekeyMLDSA87 != sigverify.AlgMLDSA87 {
		t.Fatal("rekey value must be the registry name")
	}
	if EffectiveOf(nil).IdentityRekey != "" || DefaultDevicePolicy().Identity != nil {
		t.Fatal("default must be unset")
	}
	p := &DevicePolicy{Identity: &IdentityPolicy{Rekey: IdentityRekeyMLDSA87}}
	if p.IsZero() || len(p.Validate()) != 0 || EffectiveOf(p).IdentityRekey != IdentityRekeyMLDSA87 {
		t.Fatal("set value lost")
	}
	if e := EffectiveOf(p); e.Policy().Identity == nil || e.Policy().Identity.Rekey != IdentityRekeyMLDSA87 {
		t.Fatal("effective policy lost the value")
	}
	if !(&DevicePolicy{Identity: &IdentityPolicy{}}).IsZero() {
		t.Fatal("empty section must be zero")
	}
	bad := &DevicePolicy{Identity: &IdentityPolicy{Rekey: "ML-DSA-65"}}
	if is := bad.Validate(); len(is) != 1 || is[0].Path != "identity.rekey" {
		t.Fatalf("validate: %v", is)
	}
	if e := EffectiveOf(bad); e.IdentityRekey != "" || len(e.Clamped) != 1 || e.Clamped[0] != "identity.rekey" {
		t.Fatalf("clamp: %+v", e.Clamped)
	}
	if r := Resolve(p, &DevicePolicy{}); r == nil || r.Identity == nil || r.Identity.Rekey != IdentityRekeyMLDSA87 {
		t.Fatal("unset narrower layer cleared the value")
	}
	if r := Resolve(&DevicePolicy{}, nil); r != nil {
		t.Fatal("unset policy must resolve to nil")
	}

	// Wire: key 8 {1: "ML-DSA-87"}; JSON identity.rekey.
	b, err := cbor.Marshal(p)
	if err != nil || hex.EncodeToString(b) != "a108a101694d4c2d4453412d3837" {
		t.Fatalf("cbor %x %v", b, err)
	}
	if j, _ := json.Marshal(p); string(j) != `{"identity":{"rekey":"ML-DSA-87"}}` {
		t.Fatalf("json %s", j)
	}
	// A policy without it encodes as before.
	type oldPolicy struct {
		Network *NetworkPolicy `cbor:"7,keyasint,omitempty"`
	}
	on := true
	was, _ := cbor.Marshal(oldPolicy{&NetworkPolicy{IgnoreTLSProxyOnly: &on}})
	if now, _ := cbor.Marshal(&DevicePolicy{Network: &NetworkPolicy{IgnoreTLSProxyOnly: &on}}); !bytes.Equal(now, was) {
		t.Fatalf("policy bytes changed %x vs %x", now, was)
	}
}
