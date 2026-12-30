package desired

import (
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestSecurityPolicyDefaultsChangeNothing(t *testing.T) {
	for _, p := range []*DevicePolicy{nil, {}, {Security: &SecurityPolicy{}}} {
		e := EffectiveOf(p)
		if e.WorkloadConfinement != "" || !e.ConsoleShell || e.RefuseOlderOS || len(e.Clamped) != 0 {
			t.Fatalf("%+v: confinement %q shell %v refuse %v clamped %v", p, e.WorkloadConfinement, e.ConsoleShell, e.RefuseOlderOS, e.Clamped)
		}
	}
	if !(&DevicePolicy{Security: &SecurityPolicy{}}).IsZero() {
		t.Fatal("an empty section must be zero")
	}
	if Resolve(&DevicePolicy{Security: &SecurityPolicy{}}) != nil {
		t.Fatal("an empty section must not appear in a resolved policy")
	}
}

func TestSecurityPolicyLayersFieldByField(t *testing.T) {
	on, off := true, false
	org := &DevicePolicy{Security: &SecurityPolicy{WorkloadConfinement: ConfinementReport, ConsoleShell: &off, RefuseOlderOS: &on}}
	dev := &DevicePolicy{Security: &SecurityPolicy{WorkloadConfinement: ConfinementEnforce, ConsoleShell: &on}}
	e := EffectiveOf(Resolve(org, nil, dev))
	if e.WorkloadConfinement != ConfinementEnforce || !e.ConsoleShell || !e.RefuseOlderOS {
		t.Fatalf("got %+v", e)
	}
	if org.IsZero() {
		t.Fatal("a set section is not zero")
	}
}

func TestSecurityPolicyBadConfinementNeverApplies(t *testing.T) {
	p := &DevicePolicy{Security: &SecurityPolicy{WorkloadConfinement: "strict"}}
	if e := EffectiveOf(p); e.WorkloadConfinement != "" || !slices.Contains(e.Clamped, "security.workloadConfinement") {
		t.Fatalf("confinement %q clamped %v", e.WorkloadConfinement, e.Clamped)
	}
	if len(p.Validate()) != 1 {
		t.Fatalf("issues %v", p.Validate())
	}
}

func TestSecurityPolicyWire(t *testing.T) {
	off := false
	got, err := cbor.Marshal(&DevicePolicy{Security: &SecurityPolicy{WorkloadConfinement: ConfinementEnforce, ConsoleShell: &off}})
	if err != nil {
		t.Fatal(err)
	}
	// {10: {1: "enforce", 2: false}}
	want := append([]byte{0xa1, 0x0a, 0xa2, 0x01, 0x67}, append([]byte("enforce"), 0x02, 0xf4)...)
	if !slices.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}
