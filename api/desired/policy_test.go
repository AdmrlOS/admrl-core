package desired

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func ip(v int) *int { return &v }

func TestDurationStd(t *testing.T) {
	cases := map[Duration]time.Duration{"": 0, "90s": 90 * time.Second, "1h30m": 90 * time.Minute, "3d": 72 * time.Hour, "2w": 14 * 24 * time.Hour, "1.5d": 36 * time.Hour}
	for in, want := range cases {
		got, err := in.Std()
		if err != nil || got != want {
			t.Errorf("%q: got %v %v want %v", in, got, err, want)
		}
	}
	for _, bad := range []Duration{"x", "-1h", "3dd", "d"} {
		if _, err := bad.Std(); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestDurationOfRoundTrip(t *testing.T) {
	for _, v := range []time.Duration{72 * time.Hour, time.Hour, 5 * time.Minute, 90 * time.Second, 1500 * time.Millisecond} {
		got, err := DurationOf(v).Std()
		if err != nil || got != v {
			t.Errorf("%v -> %q -> %v %v", v, DurationOf(v), got, err)
		}
	}
	if DurationOf(72*time.Hour) != "3d" || DurationOf(time.Hour) != "1h" {
		t.Fatal("shortest unit")
	}
}

// Defaults must equal the values admiral-init hardcoded before policy existed.
func TestDefaultsMatchLegacyHardcodes(t *testing.T) {
	e := EffectiveOf(nil)
	want := map[string][2]time.Duration{
		"boot":      {e.BootConnectivityBudget, time.Hour},
		"deadman":   {e.MaxOffline, 72 * time.Hour},
		"stall":     {e.WatchdogStall, 5 * time.Minute},
		"oopswin":   {e.KernelFatalWindow, 10 * time.Minute},
		"probation": {e.WorkloadTrialProbation, 3 * time.Minute},
		"backoff":   {e.CrashBackoffMax, 30 * time.Second},
		"hb":        {e.HeartbeatInterval, 60 * time.Second},
		"tick":      {e.ProbeTick, 30 * time.Second},
		"pong":      {e.ProbeTimeout, 15 * time.Second},
		"latency":   {e.HighLatency, 12 * time.Second},
		"bg":        {e.BreakGlassAfter, 15 * time.Minute},
		"rebuild":   {e.RebuildAfter, 30 * time.Minute},
		"metrics":   {e.MetricsInterval, 30 * time.Second},
		"logs":      {e.LogsInterval, 2 * time.Second},
		"events":    {e.EventsInterval, 2 * time.Second},
		"state":     {e.StateRecheckInterval, 30 * time.Second},
		"update":    {e.UpdateCheckInterval, 24 * time.Hour},
		"integ":     {e.IntegrityScrubInterval, 24 * time.Hour},
		"scrub":     {e.FilesystemScrubInterval, 30 * 24 * time.Hour},
		"trim":      {e.TrimInterval, 24 * time.Hour},
		"backup":    {e.VolumeBackupInterval, time.Hour},
		"recent":    {e.RetentionRecentEvery, 8 * time.Hour},
	}
	for k, v := range want {
		if v[0] != v[1] {
			t.Errorf("%s: %v want %v", k, v[0], v[1])
		}
	}
	if e.KernelFatalCount != 3 || e.OSTrialBoots != 3 || e.WorkloadTrialFailures != 3 || e.WorkloadTrialBoots != 2 || e.OfflineBufferFiles != 1000 {
		t.Fatalf("int defaults: %+v", e)
	}
	if len(e.Clamped) != 0 {
		t.Fatalf("defaults clamped: %v", e.Clamped)
	}
	if PresenceWindowFor(0) != 150*time.Second {
		t.Fatal("presence default must stay 150s")
	}
}

func TestResolveMostSpecificWins(t *testing.T) {
	org := &DevicePolicy{Health: &HealthPolicy{MaxOffline: "7d", KernelFatalCount: ip(5)}, Connectivity: &ConnectivityPolicy{NTPServers: []string{"ntp.org.local"}}}
	fleet := &DevicePolicy{Health: &HealthPolicy{MaxOffline: "1d"}}
	dev := &DevicePolicy{Connectivity: &ConnectivityPolicy{NTPServers: []string{"10.0.0.1"}}}
	r := Resolve(org, nil, fleet, dev)
	if r.Health.MaxOffline != "1d" || *r.Health.KernelFatalCount != 5 || !reflect.DeepEqual(r.Connectivity.NTPServers, []string{"10.0.0.1"}) {
		t.Fatalf("resolve: %+v %+v", r.Health, r.Connectivity)
	}
	*org.Health.KernelFatalCount = 9
	if *r.Health.KernelFatalCount != 5 {
		t.Fatal("resolve must not alias inputs")
	}
	if r.Telemetry != nil || r.Maintenance != nil {
		t.Fatal("empty blocks must be dropped")
	}
	if Resolve() != nil || Resolve(nil, &DevicePolicy{}, &DevicePolicy{Health: &HealthPolicy{}}) != nil {
		t.Fatal("nothing set must resolve to nil")
	}
}

func TestValidate(t *testing.T) {
	p := &DevicePolicy{
		Health:       &HealthPolicy{MaxOffline: "5m", OSTrialBoots: ip(0), BootConnectivityBudget: "bogus"},
		Connectivity: &ConnectivityPolicy{NTPServers: []string{"ok.example", "bad host", "x\nserver evil"}, ProbeTargets: []string{"a:443", "nope"}, DNSServers: []string{"1.1.1.1", "dns.example"}},
	}
	got := map[string]bool{}
	for _, i := range p.Validate() {
		got[i.Path] = true
	}
	for _, want := range []string{"health.maxOffline", "health.osTrialBoots", "health.bootConnectivityBudget", "connectivity.ntpServers[1]", "connectivity.ntpServers[2]", "connectivity.probeTargets[1]", "connectivity.dnsServers[1]"} {
		if !got[want] {
			t.Errorf("missing issue %s (got %v)", want, got)
		}
	}
	if issues := DefaultDevicePolicy().Validate(); len(issues) != 0 {
		t.Fatalf("defaults invalid: %v", issues)
	}
}

func TestEffectiveClampsAndCrossRules(t *testing.T) {
	e := EffectiveOf(&DevicePolicy{
		Health:       &HealthPolicy{MaxOffline: "1m", WatchdogStall: "2m"},
		Connectivity: &ConnectivityPolicy{HeartbeatInterval: "5m", ProbeTimeout: "60s", BreakGlassAfter: "1h", RebuildAfter: "10m", NTPServers: []string{"a.example", "A.example", "bad host"}},
	})
	if e.MaxOffline != time.Hour {
		t.Errorf("maxOffline floor: %v", e.MaxOffline)
	}
	if e.ProbeTick != 150*time.Second || e.WatchdogStall != 450*time.Second {
		t.Errorf("stall must cover 3 probe ticks: tick %v stall %v", e.ProbeTick, e.WatchdogStall)
	}
	if e.ProbeTimeout != 60*time.Second { // 3/4 of 150s is 112s, so 60s stands
		t.Errorf("probe timeout %v", e.ProbeTimeout)
	}
	if e.RebuildAfter != time.Hour {
		t.Errorf("rebuild >= breakglass: %v", e.RebuildAfter)
	}
	if !reflect.DeepEqual(e.NTPServers, []string{"a.example"}) {
		t.Errorf("ntp dedupe/drop: %v", e.NTPServers)
	}
	if len(e.Clamped) == 0 {
		t.Error("clamped paths not reported")
	}
	e = EffectiveOf(&DevicePolicy{Connectivity: &ConnectivityPolicy{HeartbeatInterval: "20s", ProbeTimeout: "60s"}})
	if e.ProbeTimeout != 7500*time.Millisecond {
		t.Errorf("probe timeout must stay under the tick: %v", e.ProbeTimeout)
	}
}

func TestEffectivePolicyRoundTrip(t *testing.T) {
	d := DefaultDevicePolicy()
	b, _ := json.Marshal(d)
	var back DevicePolicy
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	e1, e2 := EffectiveOf(d), EffectiveOf(&back)
	e1.Clamped, e2.Clamped = nil, nil
	if !reflect.DeepEqual(e1, e2) || len(EffectiveOf(d).Clamped) != 0 {
		t.Fatalf("round trip differs")
	}
}

func TestRegistryProxyValidate(t *testing.T) {
	for _, tc := range []struct {
		mode RegistryProxyMode
		ok   bool
	}{
		{"", true}, {RegistryProxyOff, true}, {RegistryProxyAuto, true}, {RegistryProxyAlways, true},
		{"AUTO", false}, {"sometimes", false},
	} {
		issues := (&DevicePolicy{RegistryProxy: &RegistryProxyPolicy{Mode: tc.mode}}).Validate()
		if (len(issues) == 0) != tc.ok {
			t.Errorf("mode %q: ok=%v issues=%v", tc.mode, tc.ok, issues)
		}
		if !tc.ok && issues[0].Path != "registryProxy.mode" {
			t.Errorf("mode %q: path %q", tc.mode, issues[0].Path)
		}
	}
	if (&DevicePolicy{RegistryProxy: &RegistryProxyPolicy{}}).Validate() != nil {
		t.Error("nil section content must be valid")
	}
}

func TestRegistryProxyJSONRoundTrip(t *testing.T) {
	for _, m := range []RegistryProxyMode{RegistryProxyOff, RegistryProxyAuto, RegistryProxyAlways} {
		in := &DevicePolicy{RegistryProxy: &RegistryProxyPolicy{Mode: m}}
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out DevicePolicy
		if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, &out) {
			t.Fatalf("%s: %v %+v", b, err, out)
		}
	}
	if b, _ := json.Marshal(&DevicePolicy{}); string(b) != "{}" {
		t.Fatalf("empty policy must omit registryProxy: %s", b)
	}
}

// admrl-core carries no CBOR codec, so pin the wire keys instead: DevicePolicy
// key 5 -> RegistryProxy, RegistryProxyPolicy key 1 -> Mode, keyasint.
func TestRegistryProxyCBORKeys(t *testing.T) {
	f, ok := reflect.TypeOf(DevicePolicy{}).FieldByName("RegistryProxy")
	if !ok || f.Tag.Get("cbor") != "5,keyasint,omitempty" {
		t.Fatalf("DevicePolicy.RegistryProxy cbor tag: %q", f.Tag.Get("cbor"))
	}
	m, _ := reflect.TypeOf(RegistryProxyPolicy{}).FieldByName("Mode")
	if m.Tag.Get("cbor") != "1,keyasint,omitempty" {
		t.Fatalf("RegistryProxyPolicy.Mode cbor tag: %q", m.Tag.Get("cbor"))
	}
	seen := map[string]string{}
	rt := reflect.TypeOf(DevicePolicy{})
	for i := 0; i < rt.NumField(); i++ {
		k := rt.Field(i).Tag.Get("cbor")
		if prev, dup := seen[k]; dup {
			t.Fatalf("duplicate cbor key %s: %s, %s", k, prev, rt.Field(i).Name)
		}
		seen[k] = rt.Field(i).Name
	}
}

func TestRegistryProxyResolve(t *testing.T) {
	org := &DevicePolicy{RegistryProxy: &RegistryProxyPolicy{Mode: RegistryProxyAuto}}
	dev := &DevicePolicy{RegistryProxy: &RegistryProxyPolicy{Mode: RegistryProxyOff}}
	if r := Resolve(org, &DevicePolicy{RegistryProxy: &RegistryProxyPolicy{}}); r.RegistryProxy == nil || r.RegistryProxy.Mode != RegistryProxyAuto {
		t.Fatalf("empty layer must not override: %+v", r)
	}
	if r := Resolve(org, dev); r.RegistryProxy.Mode != RegistryProxyOff {
		t.Fatalf("most specific wins: %+v", r.RegistryProxy)
	}
	if Resolve(&DevicePolicy{RegistryProxy: &RegistryProxyPolicy{}}) != nil {
		t.Fatal("empty section must resolve to nil")
	}
	if rp := DefaultDevicePolicy().RegistryProxy; rp == nil || rp.Mode != RegistryProxyAuto {
		t.Fatalf("default policy must report registryProxy auto: %+v", rp)
	}
}
