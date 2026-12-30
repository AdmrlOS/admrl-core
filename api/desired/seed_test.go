package desired

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/container"
)

func bp(b bool) *bool { return &b }

func TestTelemetryTiers(t *testing.T) {
	cases := []struct {
		pol         *DevicePolicy
		org         bool
		wantM, want bool
	}{
		{nil, false, true, true},
		{nil, true, true, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{MetricsAndLogs: bp(false)}}, false, false, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{Usage: bp(false)}}, false, true, false},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{MetricsAndLogs: bp(false), Usage: bp(false)}}, true, true, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{MetricsAndLogs: bp(true)}}, false, true, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{SendMetricsAndLogs: bp(false)}}, true, false, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{SendMetricsAndLogs: bp(false)}}, false, true, true},
		{&DevicePolicy{Telemetry: &TelemetryPolicy{SendMetricsAndLogs: bp(true)}}, true, true, true},
	}
	for i, c := range cases {
		m, u := EffectiveOf(c.pol).TelemetryTiers(c.org)
		if m != c.wantM || u != c.want {
			t.Errorf("case %d: got %v/%v want %v/%v", i, m, u, c.wantM, c.want)
		}
	}
}

func TestTelemetrySwitchesLayerAndRoundTrip(t *testing.T) {
	r := Resolve(&DevicePolicy{Telemetry: &TelemetryPolicy{Usage: bp(false)}}, &DevicePolicy{Telemetry: &TelemetryPolicy{Usage: bp(true), MetricsAndLogs: bp(false)}})
	if r == nil || r.Telemetry == nil || *r.Telemetry.Usage != true || *r.Telemetry.MetricsAndLogs != false {
		t.Fatalf("resolve: %+v", r)
	}
	b, err := cbor.Marshal(r.Telemetry)
	if err != nil {
		t.Fatal(err)
	}
	var back TelemetryPolicy
	if err := cbor.Unmarshal(b, &back); err != nil || back.Usage == nil || *back.Usage != true || *back.MetricsAndLogs != false {
		t.Fatalf("cbor round trip: %+v %v", back, err)
	}
	// An old decoder (no fields 6/7) ignores them.
	type oldTelemetry struct {
		MetricsInterval Duration `cbor:"1,keyasint,omitempty"`
	}
	var old oldTelemetry
	if err := cbor.Unmarshal(b, &old); err != nil {
		t.Fatal(err)
	}
	// Unset switches leave the wire form byte-identical to before.
	empty, _ := cbor.Marshal(&TelemetryPolicy{MetricsInterval: "30s"})
	type prev struct {
		MetricsInterval Duration `cbor:"1,keyasint,omitempty"`
	}
	prevB, _ := cbor.Marshal(&prev{MetricsInterval: "30s"})
	if string(empty) != string(prevB) {
		t.Fatal("unset switches changed the wire form")
	}
	if Resolve(&DevicePolicy{Telemetry: &TelemetryPolicy{}}) != nil {
		t.Fatal("empty telemetry block must resolve to nil")
	}
}

func seedOK() *Seed {
	return &Seed{
		Version: SeedVersion,
		Compose: "services:\n  web:\n    image: nginx:1\n",
		Bundle: Bundle{Source: SourceSeed, Services: &container.ServiceSet{
			Services: []container.Service{{Name: "web", Image: "nginx:1"}, {Name: "w2", Image: "nginx:1"}},
		}},
		Archives: []SeedArchive{{File: "nginx-amd64-sha256-" + strings.Repeat("a", 64) + ".tar", Digest: "sha256:" + strings.Repeat("a", 64), Refs: []string{"nginx:1"}}},
	}
}

func TestSeedValidate(t *testing.T) {
	if err := seedOK().Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Seed){
		"version":    func(s *Seed) { s.Version = 2 },
		"source":     func(s *Seed) { s.Bundle.Source = "backend" },
		"no set":     func(s *Seed) { s.Bundle.Services = nil },
		"compose":    func(s *Seed) { s.Compose = " " },
		"workload":   func(s *Seed) { s.Bundle.Workload = &container.Configuration{} },
		"secrets":    func(s *Seed) { s.Bundle.Services.SecretFiles = []container.SecretFile{{}} },
		"bundle net": func(s *Seed) { s.Bundle.Network = nil; s.Bundle.System = &SystemSpec{Hostname: "x"} },
		"generation": func(s *Seed) { s.Bundle.Generation = 3 },
		"file path":  func(s *Seed) { s.Archives[0].File = "../x.tar" },
		"digest":     func(s *Seed) { s.Archives[0].Digest = "sha256:abc" },
		"dup":        func(s *Seed) { s.Archives = append(s.Archives, s.Archives[0]) },
	}
	for name, mut := range bad {
		s := seedOK()
		mut(s)
		if err := s.Validate(); !errors.Is(err, ErrSeed) {
			t.Errorf("%s: want ErrSeed, got %v", name, err)
		}
	}
	s := seedOK()
	s.Bundle.System = &SystemSpec{Policy: &DevicePolicy{Telemetry: &TelemetryPolicy{Usage: bp(false)}}}
	if err := s.Validate(); err != nil {
		t.Fatalf("policy-only system refused: %v", err)
	}
}

func TestParseSeed(t *testing.T) {
	b, _ := json.Marshal(seedOK())
	if _, err := ParseSeed(b); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSeed([]byte(`{"version":1,"bogus":1}`)); !errors.Is(err, ErrSeed) {
		t.Fatalf("unknown field: %v", err)
	}
	if _, err := ParseSeed(make([]byte, MaxSeedBytes+1)); !errors.Is(err, ErrSeed) {
		t.Fatal("size cap")
	}
	if got := ImagesOf(seedOK().Bundle.Services); len(got) != 1 || got[0] != "nginx:1" {
		t.Fatalf("ImagesOf: %v", got)
	}
}

func TestSendMetricsAndLogsOnTheWire(t *testing.T) {
	// Agents in the field know key 8 or skip it: the bytes cannot change.
	b, err := cbor.Marshal(TelemetryPolicy{SendMetricsAndLogs: bp(false)})
	if err != nil || string(b) != "\xa1\x08\xf4" {
		t.Fatalf("%x %v", b, err)
	}
	fleet := &DevicePolicy{Telemetry: &TelemetryPolicy{SendMetricsAndLogs: bp(false)}}
	device := &DevicePolicy{Telemetry: &TelemetryPolicy{SendMetricsAndLogs: bp(true)}}
	if m, _ := EffectiveOf(Resolve(fleet, device)).TelemetryTiers(true); !m {
		t.Error("the device's own setting does not win over its fleet's")
	}
	if off := EffectiveOf(fleet).Policy().Telemetry.SendMetricsAndLogs; off == nil || *off {
		t.Error("the rendered policy hides that metrics and logs are off")
	}
	if DefaultDevicePolicy().Telemetry.SendMetricsAndLogs != nil {
		t.Error("the rendered policy of every other device changed")
	}
}
