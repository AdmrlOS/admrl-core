package desired

import (
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestSecurityPolicyDefaultsChangeNothing(t *testing.T) {
	for _, p := range []*DevicePolicy{nil, {}, {Security: &SecurityPolicy{}}} {
		e := EffectiveOf(p)
		if e.WorkloadConfinement != "" || !e.ConsoleShell || e.RefuseOlderOS || e.HostFirewall != "" || e.RequireSignedReleases || len(e.Clamped) != 0 {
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

func TestSecurityPolicyFirewallAndSignedReleases(t *testing.T) {
	on, off := true, false
	org := &DevicePolicy{Security: &SecurityPolicy{HostFirewall: HostFirewallReport, RequireSignedReleases: &on}}
	fleet := &DevicePolicy{Security: &SecurityPolicy{HostFirewall: HostFirewallEnforce}}
	if e := EffectiveOf(Resolve(org, fleet, nil)); e.HostFirewall != HostFirewallEnforce || !e.RequireSignedReleases {
		t.Fatalf("got %+v", e)
	}
	dev := &DevicePolicy{Security: &SecurityPolicy{HostFirewall: HostFirewallOff, RequireSignedReleases: &off}}
	if e := EffectiveOf(Resolve(org, fleet, dev)); e.HostFirewall != HostFirewallOff || e.RequireSignedReleases {
		t.Fatalf("got %+v", e)
	}
	bad := &DevicePolicy{Security: &SecurityPolicy{HostFirewall: "on"}}
	if e := EffectiveOf(bad); e.HostFirewall != "" || !slices.Contains(e.Clamped, "security.hostFirewall") || len(bad.Validate()) != 1 {
		t.Fatalf("got %+v, issues %v", e, bad.Validate())
	}
	got, err := cbor.Marshal(&SecurityPolicy{HostFirewall: HostFirewallReport, RequireSignedReleases: &on})
	if err != nil {
		t.Fatal(err)
	}
	// {4: "report", 5: true}
	if want := append([]byte{0xa2, 0x04, 0x66}, append([]byte("report"), 0x05, 0xf5)...); !slices.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestSecurityPolicyAgentVerify(t *testing.T) {
	org := &DevicePolicy{Security: &SecurityPolicy{AgentVerify: AgentVerifyEnforce}}
	if e := EffectiveOf(Resolve(org, nil, nil)); e.AgentVerify != AgentVerifyEnforce || e.Policy().Security.AgentVerify != AgentVerifyEnforce {
		t.Fatalf("got %+v", e)
	}
	if e := EffectiveOf(Resolve(org, &DevicePolicy{Security: &SecurityPolicy{AgentVerify: AgentVerifyReport}})); e.AgentVerify != AgentVerifyReport {
		t.Fatalf("a fleet cannot opt out of the organisation's setting: %+v", e)
	}
	if e := EffectiveOf(nil); e.AgentVerify != "" {
		t.Fatalf("default %q", e.AgentVerify)
	}
	bad := &DevicePolicy{Security: &SecurityPolicy{AgentVerify: "off"}}
	if e := EffectiveOf(bad); e.AgentVerify != "" || !slices.Contains(e.Clamped, "security.agentVerify") || len(bad.Validate()) != 1 {
		t.Fatalf("got %+v, issues %v", e, bad.Validate())
	}
	got, err := cbor.Marshal(&SecurityPolicy{AgentVerify: AgentVerifyReport})
	if err != nil {
		t.Fatal(err)
	}
	// {6: "report"}
	if want := append([]byte{0xa1, 0x06, 0x66}, "report"...); !slices.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}

func TestSecurityPolicyFIPSMode(t *testing.T) {
	on, off := true, false
	fleet := &DevicePolicy{Security: &SecurityPolicy{FIPSMode: &on}}
	if e := EffectiveOf(Resolve(nil, fleet, nil)); !e.FIPSMode || !*e.Policy().Security.FIPSMode {
		t.Fatal("the fleet's setting is lost")
	}
	if e := EffectiveOf(Resolve(nil, fleet, &DevicePolicy{Security: &SecurityPolicy{FIPSMode: &off}})); e.FIPSMode {
		t.Fatal("the device's setting does not win")
	}
	if EffectiveOf(nil).FIPSMode {
		t.Fatal("on by default")
	}
	// {7: true}
	if got, err := cbor.Marshal(&SecurityPolicy{FIPSMode: &on}); err != nil || !slices.Equal(got, []byte{0xa1, 0x07, 0xf5}) {
		t.Fatalf("got %x %v", got, err)
	}
}

func TestSecurityPolicyThreatDetection(t *testing.T) {
	org := &DevicePolicy{Security: &SecurityPolicy{ThreatDetection: ThreatDetectionProcesses}}
	if e := EffectiveOf(Resolve(org, nil, nil)); e.ThreatDetection != ThreatDetectionProcesses || e.Policy().Security.ThreatDetection != ThreatDetectionProcesses {
		t.Fatalf("got %+v", e)
	}
	if e := EffectiveOf(Resolve(org, &DevicePolicy{Security: &SecurityPolicy{ThreatDetection: ThreatDetectionOff}})); e.ThreatDetection != ThreatDetectionOff {
		t.Fatalf("a fleet cannot turn the organisation's setting off: %+v", e)
	}
	if e := EffectiveOf(nil); e.ThreatDetection != "" {
		t.Fatalf("default %q", e.ThreatDetection)
	}
	bad := &DevicePolicy{Security: &SecurityPolicy{ThreatDetection: "on"}}
	if e := EffectiveOf(bad); e.ThreatDetection != "" || !slices.Contains(e.Clamped, "security.threatDetection") || len(bad.Validate()) != 1 {
		t.Fatalf("got %+v, issues %v", e, bad.Validate())
	}
	got, err := cbor.Marshal(&SecurityPolicy{ThreatDetection: ThreatDetectionEvents})
	if err != nil {
		t.Fatal(err)
	}
	// {8: "events"}
	if want := append([]byte{0xa1, 0x08, 0x66}, "events"...); !slices.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
}
