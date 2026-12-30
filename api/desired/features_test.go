package desired

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/container"
)

// TestFeatureNamesPinned: feature names are wire contract.
func TestFeatureNamesPinned(t *testing.T) {
	want := []string{
		"bootloader.policy", "configs", "deps.completed", "deps.healthy", "devices", "envelope", "health", "init", "ipc.share", "labels", "limits.cpu",
		"limits.memlow", "limits.pids", "limits.shm", "limits.sysctls", "limits.ulimits", "net.dns", "net.names",
		"process.args", "process.user", "restart.max", "security.caps", "security.nonewprivs", "security.policy", "security.privileged", "ssh.supportkeys", "stop", "systemd", "update.hold", "wifi",
	}
	if got := KnownFeatures(); !reflect.DeepEqual(got, want) {
		t.Fatalf("KnownFeatures:\n got %v\nwant %v", got, want)
	}
	for _, f := range want {
		if !ValidFeatureName(f) || !IsKnownFeature(f) {
			t.Errorf("%q: valid=%v known=%v", f, ValidFeatureName(f), IsKnownFeature(f))
		}
	}
	for _, f := range []string{"", "Health", "net..dns", ".x", "x.", "1x", "net-dns", "net.dns "} {
		if ValidFeatureName(f) {
			t.Errorf("ValidFeatureName(%q) = true", f)
		}
	}
	if IsKnownFeature("future.thing") || !ValidFeatureName("future.thing") {
		t.Error("unknown well-formed feature")
	}
}

func TestServiceFeatures(t *testing.T) {
	one := func(n int) *int { return &n }
	cases := []struct {
		name string
		svc  container.Service
		want []string
	}{
		{"baseline", container.Service{
			Name: "a", Image: "i", Command: []string{"x"}, Environment: map[string]string{"A": "b"},
			Ports: []container.Port{{Port: 80}}, Restart: container.RestartOnFailure, Secrets: []string{"*"},
			Resources: &container.Resources{MemoryBytes: 1}, ReadOnlyRoot: true, Interactive: true,
			DependsOn:       []container.Dependency{{Service: "b"}, {Service: "c", Condition: container.DependencyStarted}},
			ProcessDefaults: container.ProcessDefaultsRoot, DNS: &container.DNSConfig{},
			Requires: []string{"health"}, // ignored by the derivation
		}, nil},
		{"args", container.Service{Args: []string{"-v"}}, []string{FeatureProcessArgs}},
		{"user", container.Service{User: "1"}, []string{FeatureProcessUser}},
		{"groupAdd", container.Service{GroupAdd: []string{"1"}}, []string{FeatureProcessUser}},
		{"workingDir", container.Service{WorkingDir: "/w"}, []string{FeatureProcessUser}},
		{"processDefaults image", container.Service{ProcessDefaults: container.ProcessDefaultsImage}, []string{FeatureProcessUser}},
		{"hostname", container.Service{Hostname: "h"}, []string{FeatureNetNames}},
		{"aliases", container.Service{Aliases: []string{"h"}}, []string{FeatureNetNames}},
		{"extraHosts", container.Service{ExtraHosts: []container.ExtraHost{{Host: "h", IP: "1.1.1.1"}}}, []string{FeatureNetNames}},
		{"dns", container.Service{DNS: &container.DNSConfig{Search: []string{"lan"}}}, []string{FeatureNetDNS}},
		{"labels", container.Service{Labels: map[string]string{"a": "b"}}, []string{FeatureLabels}},
		{"restart max", container.Service{RestartMaxAttempts: 3}, []string{FeatureRestartMax}},
		{"privileged", container.Service{Privileged: true}, []string{FeatureSecurityPrivileged}},
		{"capAdd", container.Service{CapAdd: []string{"CAP_CHOWN"}}, []string{FeatureSecurityCaps}},
		{"capDrop", container.Service{CapDrop: []string{"ALL"}}, []string{FeatureSecurityCaps}},
		{"devices", container.Service{Devices: []container.Device{{Source: "/dev/x"}}}, []string{FeatureDevices}},
		{"ulimits", container.Service{Ulimits: map[string]container.Ulimit{"nofile": {}}}, []string{FeatureLimitsUlimits}},
		{"sysctls", container.Service{Sysctls: map[string]string{"net.x": "1"}}, []string{FeatureLimitsSysctls}},
		{"shm", container.Service{ShmSizeBytes: 1}, []string{FeatureLimitsShm}},
		{"ipc join", container.Service{IPC: "service:a"}, []string{FeatureIPCShare}},
		{"ipc shareable", container.Service{IPC: container.IPCShareable}, []string{FeatureIPCShare}},
		{"stop signal", container.Service{StopSignal: "SIGINT"}, []string{FeatureStop}},
		{"stop grace", container.Service{StopGraceSeconds: 30}, []string{FeatureStop}},
		{"init", container.Service{Init: true}, []string{FeatureInit}},
		{"cpus", container.Service{Resources: &container.Resources{MilliCPUs: 500}}, []string{FeatureLimitsCPU}},
		{"pids", container.Service{Resources: &container.Resources{PidsLimit: 10}}, []string{FeatureLimitsPids}},
		{"memlow", container.Service{Resources: &container.Resources{MemoryLowBytes: 1}}, []string{FeatureLimitsMemLow}},
		{"healthcheck", container.Service{Healthcheck: &container.Healthcheck{Test: []string{"CMD", "x"}}}, []string{FeatureHealth}},
		{"dep healthy", container.Service{DependsOn: []container.Dependency{{Service: "b", Condition: container.DependencyHealthy}}}, []string{FeatureDepsHealthy}},
		{"dep completed", container.Service{DependsOn: []container.Dependency{{Service: "b", Condition: container.DependencyCompleted}}}, []string{FeatureDepsCompleted}},
		{"configs", container.Service{Configs: []container.ConfigMount{{Source: "a", Target: "/a", UID: one(0)}}}, []string{FeatureConfigs}},
		{"systemd", container.Service{Systemd: true}, []string{FeatureSystemd}},
		{"wifi read", container.Service{Wifi: container.WifiRead}, []string{FeatureWifi}},
		{"no new privileges", container.Service{NoNewPrivileges: true}, []string{FeatureSecurityNoNewPrivs}},
		{"update hold", container.Service{UpdateHold: true}, []string{FeatureUpdateHold}},
		{"wifi config", container.Service{Wifi: container.WifiConfig}, []string{FeatureWifi}},
		{"several sorted", container.Service{Init: true, Args: []string{"x"}, Healthcheck: &container.Healthcheck{}, Labels: map[string]string{"a": "b"},
			DependsOn: []container.Dependency{{Service: "b", Condition: container.DependencyHealthy}, {Service: "c", Condition: container.DependencyHealthy}}},
			[]string{FeatureDepsHealthy, FeatureHealth, FeatureInit, FeatureLabels, FeatureProcessArgs}},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		got := ServiceFeatures(tc.svc)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		for _, f := range got {
			covered[f] = true
		}
	}
	// Every known feature is derivable from some field.
	covered[FeatureSSHSupportKeys] = true   // an agent capability, not a service field
	covered[FeatureEnvelope] = true         // an agent capability, not a service field
	covered[FeatureBootloaderPolicy] = true // an agent capability, not a service field
	covered[FeatureSecurityPolicy] = true   // an agent capability, not a service field
	for _, f := range KnownFeatures() {
		if !covered[f] {
			t.Errorf("feature %q is never derived", f)
		}
	}
}

func featureSet() container.ServiceSet {
	return container.ServiceSet{Services: []container.Service{
		{Name: "web", Image: "i", Args: []string{"-v"}, DependsOn: []container.Dependency{{Service: "db", Condition: container.DependencyHealthy}}},
		{Name: "db", Image: "i", Healthcheck: &container.Healthcheck{Test: []string{"CMD", "x"}}},
		{Name: "cache", Image: "i"},
	}}
}

func TestSetFeaturesAndStamp(t *testing.T) {
	s := featureSet()
	if got := SetFeatures(s); !reflect.DeepEqual(got, []string{FeatureDepsHealthy, FeatureHealth, FeatureProcessArgs}) {
		t.Errorf("SetFeatures: %v", got)
	}
	if SetFeatures(container.ServiceSet{}) != nil {
		t.Error("SetFeatures of empty set")
	}
	s.Services[2].Requires = []string{"stale"}
	StampRequires(&s)
	if !reflect.DeepEqual(s.Services[0].Requires, []string{FeatureDepsHealthy, FeatureProcessArgs}) ||
		!reflect.DeepEqual(s.Services[1].Requires, []string{FeatureHealth}) || s.Services[2].Requires != nil {
		t.Errorf("StampRequires: %+v", s.Services)
	}
	if err := s.Validate(); err != nil {
		t.Errorf("stamped set invalid: %v", err)
	}
}

func TestCheckSetFeatures(t *testing.T) {
	s := featureSet()
	if err := CheckSetFeatures(s, KnownFeatures()); err != nil {
		t.Errorf("full agent: %v", err)
	}
	if err := CheckSetFeatures(container.ServiceSet{Services: []container.Service{{Name: "a", Image: "i"}}}, nil); err != nil {
		t.Errorf("baseline set on baseline agent: %v", err)
	}

	// Derived features are checked even when Requires was not stamped.
	err := CheckSetFeatures(s, []string{FeatureHealth})
	var ue *UnsupportedFeaturesError
	if !errors.As(err, &ue) {
		t.Fatalf("want *UnsupportedFeaturesError, got %v", err)
	}
	want := []ServiceMissingFeatures{{Service: "web", Missing: []string{FeatureDepsHealthy, FeatureProcessArgs}}}
	if !reflect.DeepEqual(ue.Services, want) {
		t.Errorf("missing: %+v", ue.Services)
	}
	if !strings.Contains(err.Error(), `service "web" needs deps.healthy, process.args`) {
		t.Errorf("error text: %v", err)
	}

	// A feature from a newer backend that this agent does not know refuses
	// the set; results are sorted by service name.
	s.Services[2].Requires = []string{"future.thing"}
	s.Services[1].Requires = []string{FeatureHealth}
	err = CheckSetFeatures(s, KnownFeatures())
	if !errors.As(err, &ue) || len(ue.Services) != 1 || ue.Services[0].Service != "cache" ||
		!reflect.DeepEqual(ue.Missing(), []string{"future.thing"}) {
		t.Errorf("unknown requirement: %v", err)
	}
	err = CheckSetFeatures(s, nil)
	if !errors.As(err, &ue) || len(ue.Services) != 3 || ue.Services[0].Service != "cache" || ue.Services[1].Service != "db" ||
		!reflect.DeepEqual(ue.Missing(), []string{FeatureDepsHealthy, "future.thing", FeatureHealth, FeatureProcessArgs}) {
		t.Errorf("baseline agent: %v", err)
	}
}

func TestMissingAndNormalize(t *testing.T) {
	if got := MissingFeatures([]string{"a", "b"}, []string{"c", "a", "c", "d"}); !reflect.DeepEqual(got, []string{"c", "d"}) {
		t.Errorf("MissingFeatures: %v", got)
	}
	if MissingFeatures([]string{"a"}, nil) != nil || MissingFeatures(nil, nil) != nil {
		t.Error("MissingFeatures empty")
	}
	if got := NormalizeFeatures([]string{"stop", "health", "stop", "Bad", "", "future.x"}); !reflect.DeepEqual(got, []string{"future.x", "health", "stop"}) {
		t.Errorf("NormalizeFeatures: %v", got)
	}
	if NormalizeFeatures(nil) != nil {
		t.Error("NormalizeFeatures(nil)")
	}
	if HostFeatures(ProtocolServices-1, []string{"health"}) != nil {
		t.Error("legacy protocol has features")
	}
	if HostFeatures(ProtocolServices, nil) != nil {
		t.Error("protocol 2 without features is not baseline")
	}
	if got := HostFeatures(ProtocolServices, []string{"stop", "health"}); !reflect.DeepEqual(got, []string{"health", "stop"}) {
		t.Errorf("HostFeatures: %v", got)
	}
}

// TestPullRequestFeaturesCompat pins key 6 and checks both decode directions.
func TestPullRequestFeaturesCompat(t *testing.T) {
	type oldPullRequest struct {
		Protocol        int    `cbor:"1,keyasint,omitempty"`
		KnownGeneration int64  `cbor:"2,keyasint,omitempty"`
		KnownRevision   string `cbor:"3,keyasint,omitempty"`
		AgentVersion    string `cbor:"4,keyasint,omitempty"`
		BootID          string `cbor:"5,keyasint,omitempty"`
	}
	in := PullRequest{Protocol: ProtocolServices, KnownGeneration: 4, AgentVersion: "1.2.3", BootID: "b", Features: []string{"health", "stop"}}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if f, ok := m[6].([]any); !ok || len(f) != 2 || f[0] != "health" {
		t.Errorf("Features not at key 6: %v", m)
	}
	var old oldPullRequest
	if err := cbor.Unmarshal(b, &old); err != nil || old != (oldPullRequest{Protocol: 2, KnownGeneration: 4, AgentVersion: "1.2.3", BootID: "b"}) {
		t.Errorf("old decoder: %+v %v", old, err)
	}
	b, _ = cbor.Marshal(oldPullRequest{Protocol: 2, KnownGeneration: 1})
	var nw PullRequest
	if err := cbor.Unmarshal(b, &nw); err != nil || nw.Features != nil || nw.Protocol != 2 {
		t.Errorf("new decoder on old payload: %+v %v", nw, err)
	}
	var rt PullRequest
	b, _ = cbor.Marshal(in)
	if err := cbor.Unmarshal(b, &rt); err != nil || !reflect.DeepEqual(rt, in) {
		t.Errorf("cbor round trip: %+v %v", rt, err)
	}
	jb, _ := json.Marshal(in)
	if !strings.Contains(string(jb), `"features":["health","stop"]`) {
		t.Errorf("json: %s", jb)
	}
	jb, _ = json.Marshal(PullRequest{Protocol: 1})
	if strings.Contains(string(jb), "features") {
		t.Errorf("zero Features emitted: %s", jb)
	}
	if m := func() map[int]any {
		b, _ := cbor.Marshal(PullRequest{Protocol: 1})
		var m map[int]any
		_ = cbor.Unmarshal(b, &m)
		return m
	}(); len(m) != 1 {
		t.Errorf("zero Features in cbor: %v", m)
	}
}

// TestBundleCarriesComposeSet: a bundle with a compose set round-trips, and
// an old bundle decoder that predates Services still decodes the rest.
func TestBundleCarriesComposeSet(t *testing.T) {
	set := featureSet()
	set.ConfigFiles = []container.ConfigFile{{Name: "app.conf", Content: []byte("a=1\n")}}
	set.Services[2].Configs = []container.ConfigMount{{Source: "app.conf", Target: "/etc/app.conf"}}
	set.FillConfigDigests()
	StampRequires(&set)
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	in := Bundle{Generation: 3, Revision: "r", Services: &set}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Bundle
	if err := cbor.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.Services, in.Services) {
		t.Fatalf("bundle services:\n got %+v\nwant %+v", out.Services, in.Services)
	}
	if err := CheckSetFeatures(*out.Services, KnownFeatures()); err != nil {
		t.Errorf("decoded set: %v", err)
	}
	type oldBundle struct {
		Generation int64  `cbor:"1,keyasint,omitempty"`
		Revision   string `cbor:"2,keyasint,omitempty"`
	}
	var ob oldBundle
	if err := cbor.Unmarshal(b, &ob); err != nil || ob.Generation != 3 || ob.Revision != "r" {
		t.Errorf("old bundle decoder: %+v %v", ob, err)
	}
}
