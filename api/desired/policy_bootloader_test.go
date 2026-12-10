package desired

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// bootloader is optional: absent by default, validated, clamped on the
// device, kept by Resolve, and absent from the default policy.
func TestBootloaderPolicy(t *testing.T) {
	if e := EffectiveOf(nil); e.Bootloader != "" || e.BootloaderFinalize || DefaultDevicePolicy().Bootloader != nil {
		t.Fatal("default must be unset")
	}
	if !IsKnownFeature(FeatureBootloaderPolicy) || FeatureBootloaderPolicy != "bootloader.policy" {
		t.Fatal("feature name is wire contract")
	}
	if !(&DevicePolicy{Bootloader: &BootloaderPolicy{}}).IsZero() {
		t.Fatal("empty section must be zero")
	}
	for _, tc := range []struct {
		in       BootloaderPolicy
		ok       bool
		kind     string
		finalize bool
	}{
		{BootloaderPolicy{Kind: BootloaderGRUB}, true, BootloaderGRUB, false},
		{BootloaderPolicy{Kind: BootloaderAdmiralBoot}, true, BootloaderAdmiralBoot, false},
		{BootloaderPolicy{Kind: BootloaderAdmiralBoot, Finalize: true}, true, BootloaderAdmiralBoot, true},
		{BootloaderPolicy{Kind: BootloaderGRUB, Finalize: true}, false, "", false},
		{BootloaderPolicy{Finalize: true}, false, "", false},
		{BootloaderPolicy{Kind: "systemd-boot"}, false, "", false},
		{BootloaderPolicy{Kind: "Admiral-Boot"}, false, "", false},
	} {
		in := tc.in
		p := &DevicePolicy{Bootloader: &in}
		if p.IsZero() {
			t.Fatalf("%+v: zero", tc.in)
		}
		is := p.Validate()
		if tc.ok != (len(is) == 0) || (!tc.ok && is[0].Path != "bootloader") {
			t.Fatalf("%+v: validate %v", tc.in, is)
		}
		e := EffectiveOf(p)
		if e.Bootloader != tc.kind || e.BootloaderFinalize != tc.finalize {
			t.Fatalf("%+v: effective %q %v", tc.in, e.Bootloader, e.BootloaderFinalize)
		}
		if clamped := len(e.Clamped) == 1 && e.Clamped[0] == "bootloader"; clamped == tc.ok {
			t.Fatalf("%+v: clamped %v", tc.in, e.Clamped)
		}
		got := e.Policy().Bootloader
		if tc.ok != (got != nil) || (tc.ok && *got != tc.in) {
			t.Fatalf("%+v: effective policy %+v", tc.in, got)
		}
	}
	p := &DevicePolicy{Bootloader: &BootloaderPolicy{Kind: BootloaderAdmiralBoot, Finalize: true}}
	if r := Resolve(p, &DevicePolicy{}); r == nil || r.Bootloader == nil || *r.Bootloader != *p.Bootloader {
		t.Fatal("unset narrower layer cleared the value")
	}
	if r := Resolve(p, &DevicePolicy{Bootloader: &BootloaderPolicy{Kind: BootloaderGRUB}}); *r.Bootloader != (BootloaderPolicy{Kind: BootloaderGRUB}) {
		t.Fatalf("narrower layer must replace the whole section: %+v", r.Bootloader)
	}
	if r := Resolve(p); r.Bootloader == p.Bootloader {
		t.Fatal("resolve must copy")
	}

	// Wire: key 9 {1: "admiral-boot", 2: true}; JSON bootloader.kind/finalize.
	b, err := cbor.Marshal(p)
	if err != nil || hex.EncodeToString(b) != "a109a2016c61646d6972616c2d626f6f7402f5" {
		t.Fatalf("cbor %x %v", b, err)
	}
	if j, _ := json.Marshal(p); string(j) != `{"bootloader":{"kind":"admiral-boot","finalize":true}}` {
		t.Fatalf("json %s", j)
	}
	var back DevicePolicy
	if err := cbor.Unmarshal(b, &back); err != nil || *back.Bootloader != *p.Bootloader {
		t.Fatalf("round trip %v %+v", err, back.Bootloader)
	}
	// A decoder that predates key 9 ignores it and a policy without it
	// encodes as before.
	type oldPolicy struct {
		Identity *IdentityPolicy `cbor:"8,keyasint,omitempty"`
	}
	both := &DevicePolicy{Identity: &IdentityPolicy{Rekey: IdentityRekeyMLDSA87}, Bootloader: p.Bootloader}
	bb, _ := cbor.Marshal(both)
	var old oldPolicy
	if err := cbor.Unmarshal(bb, &old); err != nil || old.Identity == nil || old.Identity.Rekey != IdentityRekeyMLDSA87 {
		t.Fatalf("old decoder: %v", err)
	}
	was, _ := cbor.Marshal(oldPolicy{both.Identity})
	if now, _ := cbor.Marshal(&DevicePolicy{Identity: both.Identity}); !bytes.Equal(now, was) {
		t.Fatalf("policy bytes changed %x vs %x", now, was)
	}
}
