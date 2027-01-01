package desired

import (
	"reflect"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Defaults equal the values admiral-init hardcoded: edgewire/listener.go
// (16/4/8/45s), updates/service.go (5m/15s/5m/30m), unified.go (proxy auto).
func TestDeviceConfigDefaults(t *testing.T) {
	e := EffectiveOf(nil)
	if e.EdgeWireMaxSessions != 16 || e.EdgeWireRescueSlots != 4 || e.EdgeWireMaxStdio != 8 || e.EdgeWireAcceptTimeout != 45*time.Second {
		t.Fatalf("edgewire defaults: %+v", e)
	}
	if e.UpdateInitialWait != 5*time.Minute || e.UpdatePollBackoff != 15*time.Second || e.UpdatePollDebounce != 5*time.Minute || e.UpdateOpenJitter != 30*time.Minute {
		t.Fatalf("update defaults: %+v", e)
	}
	if e.RegistryProxyMode != RegistryProxyAuto || len(e.Clamped) != 0 {
		t.Fatalf("proxy/clamped: %v %v", e.RegistryProxyMode, e.Clamped)
	}
}

func TestDeviceConfigClamp(t *testing.T) {
	e := EffectiveOf(&DevicePolicy{
		EdgeWire:      &EdgeWirePolicy{MaxSessions: ip(100), RescueSlots: ip(0), MaxStdio: ip(99), AcceptTimeout: "1s"},
		Maintenance:   &MaintenancePolicy{UpdateInitialWait: "2h", UpdatePollBackoff: "1s", UpdatePollDebounce: "1s", UpdateOpenJitter: "7h"},
		RegistryProxy: &RegistryProxyPolicy{Mode: "bogus"},
	})
	if e.EdgeWireMaxSessions != 64 || e.EdgeWireRescueSlots != 1 || e.EdgeWireMaxStdio != 32 || e.EdgeWireAcceptTimeout != 10*time.Second {
		t.Fatalf("edgewire clamp: %+v", e)
	}
	if e.UpdateInitialWait != 30*time.Minute || e.UpdatePollBackoff != 5*time.Second || e.UpdatePollDebounce != 30*time.Second || e.UpdateOpenJitter != 6*time.Hour {
		t.Fatalf("update clamp: %+v", e)
	}
	if e.RegistryProxyMode != RegistryProxyAuto || len(e.Clamped) != 9 {
		t.Fatalf("proxy/clamped: %v %v", e.RegistryProxyMode, e.Clamped)
	}
	// rescueSlots must stay below maxSessions.
	e = EffectiveOf(&DevicePolicy{EdgeWire: &EdgeWirePolicy{MaxSessions: ip(3), RescueSlots: ip(8)}})
	if e.EdgeWireMaxSessions != 3 || e.EdgeWireRescueSlots != 2 {
		t.Fatalf("rescue clamp: %+v", e)
	}
	e = EffectiveOf(&DevicePolicy{EdgeWire: &EdgeWirePolicy{MaxSessions: ip(2)}}) // default rescue 4 >= 2
	if e.EdgeWireRescueSlots != 1 {
		t.Fatalf("default rescue vs small maxSessions: %+v", e)
	}
}

func TestDeviceConfigValidate(t *testing.T) {
	bad := &DevicePolicy{
		EdgeWire:    &EdgeWirePolicy{MaxSessions: ip(0), RescueSlots: ip(17), MaxStdio: ip(33), AcceptTimeout: "9s"},
		Maintenance: &MaintenancePolicy{UpdateInitialWait: "31m", UpdatePollBackoff: "4s", UpdatePollDebounce: "2h", UpdateOpenJitter: "7h"},
	}
	if n := len(bad.Validate()); n != 9 {
		t.Fatalf("issues = %d: %v", n, bad.Validate())
	}
	if is := (&DevicePolicy{EdgeWire: &EdgeWirePolicy{MaxSessions: ip(4), RescueSlots: ip(4)}}).Validate(); len(is) != 1 || is[0].Path != "edgewire.rescueSlots" {
		t.Fatalf("rescue >= max: %v", is)
	}
	// 0 is valid where the minimum is 0.
	ok := &DevicePolicy{Maintenance: &MaintenancePolicy{UpdateInitialWait: "0s", UpdateOpenJitter: "0s"}}
	if is := ok.Validate(); len(is) != 0 {
		t.Fatalf("zero rejected: %v", is)
	}
	e := EffectiveOf(ok)
	if e.UpdateInitialWait != 0 || e.UpdateOpenJitter != 0 || len(e.Clamped) != 0 {
		t.Fatalf("zero not honoured: %+v", e)
	}
	p := e.Policy().Maintenance
	if p.UpdateInitialWait != "0s" || p.UpdateOpenJitter != "0s" {
		t.Fatalf("zero not representable: %+v", p)
	}
	if back := EffectiveOf(e.Policy()); back.UpdateInitialWait != 0 || back.UpdateOpenJitter != 0 {
		t.Fatal("zero lost on round trip")
	}
}

func TestPolicyEveryFieldPopulated(t *testing.T) {
	var walk func(v reflect.Value, path string)
	walk = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.Ptr:
			// The telemetry tier switches apply only before a claim
			// (Effective.TelemetryTiers); the effective view leaves them
			// unset so every claimed device's rendered policy is unchanged.
			// SendMetricsAndLogs is only written when it is off.
			if v.IsNil() && (path == "Policy.Telemetry.MetricsAndLogs" || path == "Policy.Telemetry.Usage" || path == "Policy.Telemetry.SendMetricsAndLogs") {
				return
			}
			// identity.rekey has no default value: absent means keep the key.
			if v.IsNil() && path == "Policy.Identity" {
				return
			}
			// bootloader has no default value: absent means change nothing.
			if v.IsNil() && path == "Policy.Bootloader" {
				return
			}
			if v.IsNil() {
				t.Errorf("%s is nil", path)
				return
			}
			walk(v.Elem(), path)
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i), path+"."+v.Type().Field(i).Name)
			}
		case reflect.String:
			// network.hubPQ has no default value: absent means the agent's
			// compiled default.
			if path == "Policy.Network.HubPQ" {
				return
			}
			// security.workloadConfinement, hostFirewall and agentVerify: likewise.
			if path == "Policy.Security.WorkloadConfinement" || path == "Policy.Security.HostFirewall" || path == "Policy.Security.AgentVerify" || path == "Policy.Security.ThreatDetection" {
				return
			}
			if v.String() == "" {
				t.Errorf("%s is empty", path)
			}
		}
	}
	walk(reflect.ValueOf(EffectiveOf(nil).Policy()), "Policy")
}

func TestDeviceConfigResolve(t *testing.T) {
	org := &DevicePolicy{EdgeWire: &EdgeWirePolicy{MaxSessions: ip(32), MaxStdio: ip(4)}, Maintenance: &MaintenancePolicy{UpdateOpenJitter: "0s"}}
	dev := &DevicePolicy{EdgeWire: &EdgeWirePolicy{MaxStdio: ip(2), AcceptTimeout: "1m"}}
	r := Resolve(org, dev)
	if *r.EdgeWire.MaxSessions != 32 || *r.EdgeWire.MaxStdio != 2 || r.EdgeWire.AcceptTimeout != "1m" || r.EdgeWire.RescueSlots != nil {
		t.Fatalf("edgewire layering: %+v", r.EdgeWire)
	}
	if r.Maintenance == nil || r.Maintenance.UpdateOpenJitter != "0s" {
		t.Fatalf("explicit zero lost: %+v", r.Maintenance)
	}
	if Resolve(&DevicePolicy{EdgeWire: &EdgeWirePolicy{}}) != nil {
		t.Fatal("empty edgewire must resolve to nil")
	}
}

// Old agents decode the new keys without error and keep the old ones.
func TestDeviceConfigPolicyOldDecode(t *testing.T) {
	type oldMaint struct {
		UpdateCheckInterval Duration `cbor:"1,keyasint,omitempty"`
	}
	type oldPolicy struct {
		Maintenance   *oldMaint            `cbor:"4,keyasint,omitempty"`
		RegistryProxy *RegistryProxyPolicy `cbor:"5,keyasint,omitempty"`
	}
	b, err := cbor.Marshal(EffectiveOf(nil).Policy())
	if err != nil {
		t.Fatal(err)
	}
	var old oldPolicy
	if err := cbor.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	if old.Maintenance.UpdateCheckInterval != "1d" || old.RegistryProxy.Mode != RegistryProxyAuto {
		t.Fatalf("old fields lost: %+v", old)
	}
	var cur DevicePolicy
	if err := cbor.Unmarshal(b, &cur); err != nil || *cur.EdgeWire.MaxSessions != 16 || cur.Maintenance.UpdatePollDebounce != "5m" {
		t.Fatalf("round trip: %v %+v", err, cur)
	}
	// A new-shape payload from an old sender (no new keys) decodes to defaults.
	ob, _ := cbor.Marshal(oldPolicy{Maintenance: &oldMaint{UpdateCheckInterval: "2d"}})
	var fromOld DevicePolicy
	if err := cbor.Unmarshal(ob, &fromOld); err != nil || fromOld.EdgeWire != nil {
		t.Fatalf("old payload: %v %+v", err, fromOld)
	}
	if e := EffectiveOf(&fromOld); e.EdgeWireMaxSessions != 16 || e.UpdateInitialWait != 5*time.Minute {
		t.Fatalf("defaults for old payload: %+v", e)
	}
}
