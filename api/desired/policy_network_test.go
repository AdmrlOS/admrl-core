package desired

import "testing"

// The network section is optional: absent means false, a narrower layer wins,
// and an unset policy still resolves to nil.
func TestNetworkPolicyIgnoreTLSProxyOnly(t *testing.T) {
	on, off := true, false
	if EffectiveOf(nil).IgnoreTLSProxyOnly || EffectiveOf(&DevicePolicy{}).IgnoreTLSProxyOnly {
		t.Fatal("default must be false")
	}
	p := &DevicePolicy{Network: &NetworkPolicy{IgnoreTLSProxyOnly: &on}}
	if p.IsZero() || !EffectiveOf(p).IgnoreTLSProxyOnly {
		t.Fatal("set value lost")
	}
	if (&DevicePolicy{Network: &NetworkPolicy{}}).IsZero() != true {
		t.Fatal("empty section must be zero")
	}
	// Later layers are narrower: a device-level false overrides a fleet-level true.
	if r := Resolve(p, &DevicePolicy{Network: &NetworkPolicy{IgnoreTLSProxyOnly: &off}}); EffectiveOf(r).IgnoreTLSProxyOnly {
		t.Fatal("narrower layer did not win")
	}
	if r := Resolve(p, &DevicePolicy{}); !EffectiveOf(r).IgnoreTLSProxyOnly {
		t.Fatal("unset narrower layer cleared the value")
	}
}
