package desired

import (
	"bytes"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// HubPQ is optional: absent keeps the bytes of before, values validate, a
// narrower layer wins and merges with the other network field.
func TestNetworkPolicyHubPQ(t *testing.T) {
	on := true
	if EffectiveOf(nil).HubPQ != "" || DefaultDevicePolicy().Network != nil && DefaultDevicePolicy().Network.HubPQ != "" {
		t.Fatal("default must be empty")
	}
	type oldNet struct {
		IgnoreTLSProxyOnly *bool `cbor:"1,keyasint,omitempty"`
	}
	was, _ := cbor.Marshal(oldNet{&on})
	if now, _ := cbor.Marshal(NetworkPolicy{IgnoreTLSProxyOnly: &on}); !bytes.Equal(now, was) {
		t.Fatalf("unset HubPQ changed the encoding: %x vs %x", now, was)
	}
	if a, b := mustCBOR(t, EffectiveOf(nil).Policy()), mustCBOR(t, EffectiveOf(&DevicePolicy{Network: &NetworkPolicy{HubPQ: "bogus"}}).Policy()); !bytes.Equal(a, b) {
		t.Fatal("an invalid value must report as unset")
	}
	for _, v := range []string{"", HubPQOff, HubPQPrefer, HubPQRequire} {
		p := &DevicePolicy{Network: &NetworkPolicy{HubPQ: v}}
		if len(p.Validate()) != 0 || EffectiveOf(p).HubPQ != v || p.IsZero() != (v == "") {
			t.Fatalf("value %q", v)
		}
	}
	bad := &DevicePolicy{Network: &NetworkPolicy{HubPQ: "bogus"}}
	if iss := bad.Validate(); len(iss) != 1 || iss[0].Path != "network.hubPQ" {
		t.Fatalf("issues %v", iss)
	}
	if e := EffectiveOf(bad); e.HubPQ != "" || len(e.Clamped) != 1 || e.Clamped[0] != "network.hubPQ" {
		t.Fatalf("effective %q clamped %v", e.HubPQ, e.Clamped)
	}
	fleet := &DevicePolicy{Network: &NetworkPolicy{IgnoreTLSProxyOnly: &on, HubPQ: HubPQPrefer}}
	r := Resolve(fleet, &DevicePolicy{Network: &NetworkPolicy{HubPQ: HubPQRequire}})
	if e := EffectiveOf(r); e.HubPQ != HubPQRequire || !e.IgnoreTLSProxyOnly {
		t.Fatalf("merge lost a field: %+v", r.Network)
	}
	if e := EffectiveOf(Resolve(fleet, &DevicePolicy{})); e.HubPQ != HubPQPrefer {
		t.Fatal("unset narrower layer cleared the value")
	}
	if EffectiveOf(fleet).Policy().Network.HubPQ != HubPQPrefer {
		t.Fatal("reported policy lost the value")
	}
}

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
