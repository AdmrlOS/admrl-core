package container

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// okSet returns a valid two-service set; mutate a copy per case.
func okSet() ServiceSet {
	return ServiceSet{
		ConfigurationName: "shop",
		Version:           3,
		Services: []Service{
			{
				Name: "web", Image: "ghcr.io/acme/web:1.4",
				Ports:        []Port{{Port: 8080, Protocol: "tcp", HostPort: 80}},
				VolumeMounts: []VolumeMount{{Name: "data", Destination: "/var/lib/web", ReadOnly: true}},
				DependsOn:    []Dependency{{Service: "db", Condition: DependencyHealthy}},
				Restart:      RestartAlways,
				Interactive:  true,
			},
			{
				Name: "db", Image: "docker.io/library/postgres:16",
				Ports:        []Port{{Port: 5432, Protocol: "tcp"}},
				VolumeMounts: []VolumeMount{{Name: "data", Destination: "/var/lib/postgresql/data"}},
				Healthcheck:  &Healthcheck{Test: []string{HealthTestCmd, "pg_isready"}, IntervalSeconds: 10, TimeoutSeconds: 5},
				Secrets:      []string{"/admrl/secrets/pg"},
			},
		},
		Volumes:  map[string]Volume{"data": {Backup: &BackupPolicy{Enabled: true}}},
		EdgeWire: &EdgeWireConfiguration{Services: []EdgeWireService{{Name: "web", Protocol: "tcp", Port: 8080, Service: "web"}}},
	}
}

func svc(s *ServiceSet, name string) *Service {
	for i := range s.Services {
		if s.Services[i].Name == name {
			return &s.Services[i]
		}
	}
	panic("no service " + name)
}

func TestServiceSetValidateOK(t *testing.T) {
	ok := map[string]func(*ServiceSet){
		"base":           func(*ServiceSet) {},
		"single service": func(s *ServiceSet) { *s = ServiceSet{Services: []Service{{Name: "app", Image: "i"}}} },
		"single no edgewire svc": func(s *ServiceSet) {
			*s = ServiceSet{Services: []Service{{Name: "app", Image: "i"}},
				EdgeWire: &EdgeWireConfiguration{Services: []EdgeWireService{{Name: "x", Protocol: "tcp", Port: 1}}}}
		},
		"name 32 chars": func(s *ServiceSet) {
			s.Services[0].Name = "a" + strings.Repeat("b", 31)
			s.EdgeWire = nil
			svc(s, "db").DependsOn = nil
		},
		"name with -_ 0-9": func(s *ServiceSet) { svc(s, "db").Name = "db_1-x"; svc(s, "web").DependsOn[0].Service = "db_1-x" },
		"same container port, different hostPort": func(s *ServiceSet) {
			svc(s, "db").Ports = []Port{{Port: 8080, HostPort: 8081}}
		},
		"restart on-failure": func(s *ServiceSet) { svc(s, "web").Restart = RestartOnFailure },
		"restart no":         func(s *ServiceSet) { svc(s, "web").Restart = RestartNo },
		"restart empty":      func(s *ServiceSet) { svc(s, "web").Restart = "" },
		"dep default cond":   func(s *ServiceSet) { svc(s, "web").DependsOn[0].Condition = "" },
		"dep started":        func(s *ServiceSet) { svc(s, "web").DependsOn[0].Condition = DependencyStarted },
		"network bridge":     func(s *ServiceSet) { s.Network = &SetNetwork{Mode: NetworkModeBridge} },
		"network empty mode": func(s *ServiceSet) { s.Network = &SetNetwork{} },
		"host mode distinct ports": func(s *ServiceSet) {
			s.Network = &SetNetwork{Mode: NetworkModeHost}
			svc(s, "web").Ports = []Port{{Port: 8080}}
		},
		"healthcheck shell": func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{HealthTestCmdShell, "pg_isready -q"}}
		},
		"healthcheck min": func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, IntervalSeconds: 5, TimeoutSeconds: 5}
		},
		"healthcheck defaults": func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}} },
		"healthcheck timeout=ivl": func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, IntervalSeconds: 60, TimeoutSeconds: 60, StartPeriodSeconds: 120, Retries: 9}
		},
		"udp port":                     func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Port: 53, Protocol: "udp"}} },
		"same hostPort other protocol": func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Port: 80, Protocol: "udp"}} },
		"high port bit-preserved": func(s *ServiceSet) {
			svc(s, "db").Ports = []Port{{Port: p16(50000), Protocol: "tcp"}}
		},
		"memory limit":                        func(s *ServiceSet) { svc(s, "db").Resources = &Resources{MemoryBytes: 512 << 20} },
		"edgewire no svc, multi nil edgewire": func(s *ServiceSet) { s.EdgeWire = nil },
		"edgewire empty services":             func(s *ServiceSet) { s.EdgeWire = &EdgeWireConfiguration{} },
		"secrets star":                        func(s *ServiceSet) { svc(s, "db").Secrets = []string{"*"} },
		"declared order not topological":      func(s *ServiceSet) { s.Services[0], s.Services[1] = s.Services[1], s.Services[0] },
	}
	for name, mut := range ok {
		s := okSet()
		mut(&s)
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestServiceSetValidateErrors(t *testing.T) {
	bad := []struct {
		name string
		mut  func(*ServiceSet)
		want string
	}{
		{"no services", func(s *ServiceSet) { s.Services = nil; s.EdgeWire = nil }, "at least one service"},
		{"empty name", func(s *ServiceSet) { s.Services[0].Name = "" }, "must match"},
		{"upper case name", func(s *ServiceSet) { s.Services[0].Name = "Web" }, "must match"},
		{"digit first", func(s *ServiceSet) { s.Services[0].Name = "1web" }, "must match"},
		{"dot in name", func(s *ServiceSet) { s.Services[0].Name = "we.b" }, "must match"},
		{"space in name", func(s *ServiceSet) { s.Services[0].Name = "we b" }, "must match"},
		{"name 33 chars", func(s *ServiceSet) { s.Services[0].Name = "a" + strings.Repeat("b", 32) }, "must match"},
		{"newline in name", func(s *ServiceSet) { s.Services[0].Name = "web\n" }, "must match"},
		{"reserved ssh", func(s *ServiceSet) { s.Services[0].Name = "ssh" }, "reserved"},
		{"reserved exec", func(s *ServiceSet) { s.Services[0].Name = "exec" }, "reserved"},
		{"reserved debug", func(s *ServiceSet) { s.Services[0].Name = "debug" }, "reserved"},
		{"duplicate name", func(s *ServiceSet) { s.Services[1].Name = "web" }, "duplicate name"},
		{"missing image", func(s *ServiceSet) { svc(s, "db").Image = "" }, "image: required"},
		{"bad network mode", func(s *ServiceSet) { s.Network = &SetNetwork{Mode: "overlay"} }, "network.mode"},
		{"bad restart", func(s *ServiceSet) { svc(s, "web").Restart = "unless-stopped" }, "restart"},
		{"dep unknown", func(s *ServiceSet) { svc(s, "web").DependsOn[0].Service = "cache" }, "unknown service"},
		{"dep twice", func(s *ServiceSet) {
			svc(s, "web").DependsOn = append(svc(s, "web").DependsOn, Dependency{Service: "db"})
		}, "listed twice"},
		{"dep bad condition", func(s *ServiceSet) { svc(s, "web").DependsOn[0].Condition = "service_completed_successfully" }, "unknown condition"},
		{"healthy needs healthcheck", func(s *ServiceSet) { svc(s, "db").Healthcheck = nil }, "requires a healthcheck"},
		{"self dependency", func(s *ServiceSet) { svc(s, "web").DependsOn = []Dependency{{Service: "web"}} }, "cycle"},
		{"two-cycle", func(s *ServiceSet) { svc(s, "db").DependsOn = []Dependency{{Service: "web"}} }, "cycle"},
		{"three-cycle", func(s *ServiceSet) {
			s.Services = append(s.Services, Service{Name: "cache", Image: "i", DependsOn: []Dependency{{Service: "web"}}})
			svc(s, "db").DependsOn = []Dependency{{Service: "cache"}}
		}, "cycle"},
		{"two interactive", func(s *ServiceSet) { svc(s, "db").Interactive = true }, "at most one service may be interactive"},
		{"hostPort clash explicit", func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Port: 5432, HostPort: 80}} }, "hostPort 80/tcp already used"},
		{"hostPort clash effective", func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Port: 80}} }, "hostPort 80/tcp already used"},
		{"hostPort clash effective reverse", func(s *ServiceSet) {
			svc(s, "web").Ports = []Port{{Port: 8080}}
			svc(s, "db").Ports = []Port{{Port: 1, HostPort: 8080}}
		}, "hostPort 8080/tcp already used"},
		{"hostPort clash same service", func(s *ServiceSet) { svc(s, "web").Ports = []Port{{Port: 80}, {Port: 81, HostPort: 80}} }, "hostPort 80/tcp already used"},
		{"host mode port clash", func(s *ServiceSet) {
			s.Network = &SetNetwork{Mode: NetworkModeHost}
			svc(s, "web").Ports = []Port{{Port: 8080, HostPort: 9000}}
			svc(s, "db").Ports = []Port{{Port: 8080, HostPort: 9001}}
		}, "host network mode"},
		{"port zero", func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Protocol: "tcp"}} }, "port required"},
		{"bad protocol", func(s *ServiceSet) { svc(s, "db").Ports = []Port{{Port: 1, Protocol: "sctp"}} }, "must be tcp or udp"},
		{"volume undefined", func(s *ServiceSet) { svc(s, "db").VolumeMounts[0].Name = "nope" }, "not defined in volumes"},
		{"volume none defined", func(s *ServiceSet) { s.Volumes = nil }, "not defined in volumes"},
		{"volume relative dest", func(s *ServiceSet) { svc(s, "db").VolumeMounts[0].Destination = "var/lib" }, "absolute"},
		{"secret empty", func(s *ServiceSet) { svc(s, "db").Secrets = []string{""} }, "secrets[0]"},
		{"memory negative", func(s *ServiceSet) { svc(s, "db").Resources = &Resources{MemoryBytes: -1} }, "memoryBytes"},
		{"edgewire service required", func(s *ServiceSet) { s.EdgeWire.Services[0].Service = "" }, "service required"},
		{"edgewire service unknown", func(s *ServiceSet) { s.EdgeWire.Services[0].Service = "ghost" }, "unknown service"},
		{"edgewire unknown with single", func(s *ServiceSet) {
			*s = ServiceSet{Services: []Service{{Name: "app", Image: "i"}},
				EdgeWire: &EdgeWireConfiguration{Services: []EdgeWireService{{Name: "x", Service: "ghost"}}}}
		}, "unknown service"},
		{"hc no test", func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{} }, "test: required"},
		{"hc bad form", func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"NONE"}} }, "must be CMD or CMD-SHELL"},
		{"hc bare CMD", func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD"}} }, "needs a command"},
		{"hc shell extra args", func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD-SHELL", "a", "b"}} }, "exactly one"},
		{"hc interval low", func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, IntervalSeconds: 4, TimeoutSeconds: 1}
		}, "below the minimum"},
		{"hc timeout over interval", func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, IntervalSeconds: 10, TimeoutSeconds: 11}
		}, "exceeds intervalSeconds"},
		{"hc timeout over default interval", func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, TimeoutSeconds: 31}
		}, "exceeds intervalSeconds 30"},
		{"hc negative", func(s *ServiceSet) { svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, Retries: -1} }, "must not be negative"},
		{"hc negative start period", func(s *ServiceSet) {
			svc(s, "db").Healthcheck = &Healthcheck{Test: []string{"CMD", "x"}, StartPeriodSeconds: -1}
		}, "must not be negative"},
	}
	for _, tc := range bad {
		s := okSet()
		tc.mut(&s)
		err := s.Validate()
		if err == nil {
			t.Errorf("%s: want error containing %q, got nil", tc.name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err, tc.want)
		}
	}
}

func TestServiceSetValidateDoesNotMutate(t *testing.T) {
	s := okSet()
	want := okSet()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatal("Validate mutated the set")
	}
}

func names(ss []Service) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = s.Name
	}
	return out
}

func TestTopoOrder(t *testing.T) {
	dep := func(n ...string) []Dependency {
		var d []Dependency
		for _, x := range n {
			d = append(d, Dependency{Service: x})
		}
		return d
	}
	cases := []struct {
		name string
		svcs []Service
		want []string
	}{
		{"single", []Service{{Name: "a"}}, []string{"a"}},
		{"independent sorted by name", []Service{{Name: "c"}, {Name: "a"}, {Name: "b"}}, []string{"a", "b", "c"}},
		{"chain against name order", []Service{{Name: "a", DependsOn: dep("b")}, {Name: "b", DependsOn: dep("c")}, {Name: "c"}}, []string{"c", "b", "a"}},
		{"diamond", []Service{
			{Name: "app", DependsOn: dep("cache", "db")},
			{Name: "db", DependsOn: dep("init")},
			{Name: "cache", DependsOn: dep("init")},
			{Name: "init"},
		}, []string{"init", "cache", "db", "app"}},
		{"ties among ready after dependency", []Service{
			{Name: "z"}, {Name: "m", DependsOn: dep("z")}, {Name: "b", DependsOn: dep("z")}, {Name: "a", DependsOn: dep("b")},
		}, []string{"z", "b", "a", "m"}},
		{"lower name unlocked later still waits", []Service{
			{Name: "a", DependsOn: dep("z")}, {Name: "b"}, {Name: "z"},
		}, []string{"b", "z", "a"}},
		{"duplicate dependency entries tolerated", []Service{
			{Name: "a", DependsOn: dep("b", "b")}, {Name: "b"},
		}, []string{"b", "a"}},
	}
	for _, tc := range cases {
		in := append([]Service(nil), tc.svcs...)
		got, err := ServiceSet{Services: tc.svcs}.TopoOrder()
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(names(got), tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, names(got), tc.want)
		}
		if !reflect.DeepEqual(tc.svcs, in) {
			t.Errorf("%s: input reordered", tc.name)
		}
	}

	// Determinism: every permutation of the input yields the same order.
	base := []Service{
		{Name: "app", DependsOn: dep("cache", "db")}, {Name: "db", DependsOn: dep("init")},
		{Name: "cache", DependsOn: dep("init")}, {Name: "init"}, {Name: "zeta"}, {Name: "alpha"},
	}
	want, err := ServiceSet{Services: base}.TopoOrder()
	if err != nil {
		t.Fatal(err)
	}
	for r := 1; r < len(base); r++ {
		rot := append(append([]Service(nil), base[r:]...), base[:r]...)
		got, err := ServiceSet{Services: rot}.TopoOrder()
		if err != nil || !reflect.DeepEqual(names(got), names(want)) {
			t.Errorf("rotation %d: %v %v, want %v", r, names(got), err, names(want))
		}
	}

	// Empty set.
	if got, err := (ServiceSet{}).TopoOrder(); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}

	errCases := map[string]struct {
		svcs []Service
		want string
	}{
		"unknown":   {[]Service{{Name: "a", DependsOn: dep("x")}}, "unknown service"},
		"duplicate": {[]Service{{Name: "a"}, {Name: "a"}}, "duplicate service"},
		"self":      {[]Service{{Name: "a", DependsOn: dep("a")}}, "cycle"},
		"cycle":     {[]Service{{Name: "a", DependsOn: dep("b")}, {Name: "b", DependsOn: dep("a")}, {Name: "c"}}, "cycle involving a, b"},
	}
	for name, tc := range errCases {
		_, err := ServiceSet{Services: tc.svcs}.TopoOrder()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want containing %q", name, err, tc.want)
		}
	}
}

func TestEffectiveHelpers(t *testing.T) {
	if (Port{Port: 8080}).EffectiveHostPort() != 8080 || (Port{Port: 8080, HostPort: 80}).EffectiveHostPort() != 80 {
		t.Error("EffectiveHostPort")
	}
	if got := (Port{Port: p16(65535)}).EffectivePort(); got != 65535 {
		t.Errorf("EffectivePort high = %d", got)
	}
	if (Service{}).EffectiveRestart() != RestartAlways || (Service{Restart: RestartNo}).EffectiveRestart() != RestartNo {
		t.Error("EffectiveRestart")
	}
	if (Dependency{}).EffectiveCondition() != DependencyStarted || (Dependency{Condition: DependencyHealthy}).EffectiveCondition() != DependencyHealthy {
		t.Error("EffectiveCondition")
	}
	h := Healthcheck{}
	if h.EffectiveIntervalSeconds() != 30 || h.EffectiveTimeoutSeconds() != 5 || h.EffectiveRetries() != 3 {
		t.Error("healthcheck defaults")
	}
	h = Healthcheck{IntervalSeconds: 7, TimeoutSeconds: 6, Retries: 1}
	if h.EffectiveIntervalSeconds() != 7 || h.EffectiveTimeoutSeconds() != 6 || h.EffectiveRetries() != 1 {
		t.Error("healthcheck explicit")
	}
	if (ServiceSet{}).EffectiveNetworkMode() != NetworkModeBridge ||
		(ServiceSet{Network: &SetNetwork{}}).EffectiveNetworkMode() != NetworkModeBridge ||
		(ServiceSet{Network: &SetNetwork{Mode: NetworkModeHost}}).EffectiveNetworkMode() != NetworkModeHost {
		t.Error("EffectiveNetworkMode")
	}
	if !reflect.DeepEqual(ReservedServiceNames(), []string{"debug", "exec", "ssh"}) {
		t.Error("ReservedServiceNames")
	}
	if ValidateServiceName("web") != nil || ValidateServiceName("ssh") == nil || ValidateServiceName("") == nil {
		t.Error("ValidateServiceName")
	}
}

func TestStateConstantsPinned(t *testing.T) {
	m := map[string]string{
		WorkloadStateRunning: "RUNNING", WorkloadStateStopped: "STOPPED", WorkloadStateError: "ERROR",
		WorkloadStateCrashing: "CRASHING", WorkloadStateStaging: "STAGING", WorkloadStateStaged: "STAGED",
		WorkloadStateDegraded: "DEGRADED",
		RestartAlways:         "always", RestartOnFailure: "on-failure", RestartNo: "no",
		DependencyStarted: "service_started", DependencyHealthy: "service_healthy",
		NetworkModeBridge: "bridge", NetworkModeHost: "host",
		HealthStarting: "starting", HealthHealthy: "healthy", HealthUnhealthy: "unhealthy",
	}
	for got, want := range m {
		if got != want {
			t.Errorf("constant %q, want %q", got, want)
		}
	}
}

// cborMap encodes v and returns its top-level integer-keyed map.
func cborMap(t *testing.T, v any) map[int]any {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func wantKeys(t *testing.T, name string, m map[int]any, keys ...int) {
	t.Helper()
	if len(m) != len(keys) {
		t.Errorf("%s: keys %v, want exactly %v", name, m, keys)
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			t.Errorf("%s: key %d missing in %v", name, k, m)
		}
	}
}

// TestNewFieldKeys pins every new CBOR key: these are wire contract.
func TestNewFieldKeys(t *testing.T) {
	now := time.Date(2026, 11, 3, 1, 2, 3, 0, time.UTC)
	code := 3
	wantKeys(t, "Port", cborMap(t, Port{Port: 1, Protocol: "tcp", HostPort: 2}), 1, 2, 3)
	if m := cborMap(t, Port{HostPort: 80}); m[3] != uint64(80) {
		t.Errorf("Port.HostPort not at key 3: %v", m)
	}
	wantKeys(t, "EdgeWireService", cborMap(t, EdgeWireService{Name: "n", Protocol: "tcp", Port: 1, Service: "web"}), 1, 2, 3, 4)
	if m := cborMap(t, EdgeWireService{Service: "web"}); m[4] != "web" {
		t.Errorf("EdgeWireService.Service not at key 4: %v", m)
	}
	if m := cborMap(t, ContainerCommand{Action: "START", Service: "web"}); m[1] != "START" || m[2] != "web" || len(m) != 2 {
		t.Errorf("ContainerCommand keys: %v", m)
	}
	if m := cborMap(t, ContainerStatus{Services: []ServiceStatus{{Name: "web"}}}); len(m) != 1 || m[11] == nil {
		t.Errorf("ContainerStatus.Services not at key 11: %v", m)
	}
	if m := cborMap(t, WorkloadReport{Set: &ServiceSet{Version: 1}}); len(m) != 1 || m[5] == nil {
		t.Errorf("WorkloadReport.Set not at key 5: %v", m)
	}

	wantKeys(t, "ServiceSet", cborMap(t, ServiceSet{
		ConfigurationName: "c", Version: 1, UpdatedAt: now, DesiredState: "RUNNING", StageOnly: true,
		Services: []Service{{Name: "a"}}, Volumes: map[string]Volume{"v": {}}, Network: &SetNetwork{Mode: "host"},
		Options: &Options{}, Signature: &SignaturePolicy{Required: true}, SecretFiles: []SecretFile{{Path: "/p"}},
		EdgeWire: &EdgeWireConfiguration{},
	}), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
	wantKeys(t, "Service", cborMap(t, Service{
		Name: "n", Image: "i", Command: []string{"c"}, Environment: map[string]string{"A": "b"}, Mounts: []Mount{{Type: "tmpfs"}},
		VolumeMounts: []VolumeMount{{Name: "v"}}, Ports: []Port{{Port: 1}}, Auth: &AuthConfig{Username: "u"},
		Resources: &Resources{MemoryBytes: 1}, DependsOn: []Dependency{{Service: "x"}}, Restart: "no",
		Healthcheck: &Healthcheck{Test: []string{"CMD", "x"}}, Secrets: []string{"*"}, Interactive: true,
		ReadOnlyRoot: true, EphemeralRoot: true,
	}), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
	wantKeys(t, "VolumeMount", cborMap(t, VolumeMount{Name: "n", Destination: "/d", ReadOnly: true}), 1, 2, 3)
	wantKeys(t, "Resources", cborMap(t, Resources{MemoryBytes: 1}), 1)
	wantKeys(t, "Dependency", cborMap(t, Dependency{Service: "s", Condition: DependencyHealthy}), 1, 2)
	wantKeys(t, "Healthcheck", cborMap(t, Healthcheck{Test: []string{"CMD", "x"}, IntervalSeconds: 5, TimeoutSeconds: 5, StartPeriodSeconds: 1, Retries: 1}), 1, 2, 3, 4, 5)
	wantKeys(t, "SetNetwork", cborMap(t, SetNetwork{Mode: "host"}), 1)
	wantKeys(t, "ServiceStatus", cborMap(t, ServiceStatus{
		Name: "n", State: "RUNNING", StartedAt: now, Error: "e", Image: "i", ImageDigest: "d", ExitCode: &code,
		Restarts: 1, Health: &ServiceHealth{Status: HealthHealthy}, Transition: &ContainerTransition{State: "starting"},
	}), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	wantKeys(t, "ServiceHealth", cborMap(t, ServiceHealth{Status: "healthy", FailingStreak: 1, CheckedAt: now, Last: "ok"}), 1, 2, 3, 4)
}

func TestServiceSetRoundTrip(t *testing.T) {
	now := time.Date(2026, 11, 3, 1, 2, 3, 0, time.UTC)
	code := 137
	in := okSet()
	in.UpdatedAt = now
	in.DesiredState = "RUNNING"
	in.Network = &SetNetwork{Mode: NetworkModeBridge}
	in.Options = &Options{HostResolvconf: true, RetentionLimit: 2}
	in.Signature = &SignaturePolicy{Required: true}
	in.SecretFiles = []SecretFile{{Path: "/admrl/secrets/pg", Content: []byte("x")}}
	svc(&in, "db").Environment = map[string]string{"A": "b"}
	svc(&in, "db").Auth = &AuthConfig{Username: "u"}
	svc(&in, "db").Resources = &Resources{MemoryBytes: 512 << 20}
	rep := WorkloadReport{
		Set: &in,
		Status: &ContainerStatus{
			State: WorkloadStateDegraded,
			Services: []ServiceStatus{{
				Name: "web", State: WorkloadStateStopped, StartedAt: now, ExitCode: &code, Restarts: 2,
				Health: &ServiceHealth{Status: HealthUnhealthy, FailingStreak: 3, CheckedAt: now, Last: "boom"},
			}},
		},
		Timestamp: now,
	}

	jb, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var jo WorkloadReport
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rep, jo) {
		t.Fatalf("json round trip:\n got %+v\nwant %+v", jo, rep)
	}
	for _, k := range []string{`"hostPort":80`, `"volumeMounts"`, `"dependsOn"`, `"intervalSeconds":10`, `"services"`, `"set"`} {
		if !strings.Contains(string(jb), k) {
			t.Errorf("json missing %s: %s", k, jb)
		}
	}

	cb, err := cbor.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var co WorkloadReport
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	if !co.Set.UpdatedAt.Equal(now) || !co.Timestamp.Equal(now) || !co.Status.Services[0].StartedAt.Equal(now) {
		t.Fatalf("cbor times: %+v", co)
	}
	co.Set.UpdatedAt, co.Timestamp, co.Status.Services[0].StartedAt = now, now, now
	co.Status.Services[0].Health.CheckedAt = now
	if !reflect.DeepEqual(rep, co) {
		t.Fatalf("cbor round trip:\n got %+v\nwant %+v", co, rep)
	}
	if err := co.Set.Validate(); err != nil {
		t.Fatalf("decoded set invalid: %v", err)
	}
}

func TestPortBitPreserving(t *testing.T) {
	in := Port{Port: p16(40000), Protocol: "tcp", HostPort: 65000}
	if in.Port >= 0 {
		t.Fatal("expected wrapped int16")
	}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Port
	if err := cbor.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out != in || out.EffectivePort() != 40000 || out.EffectiveHostPort() != 65000 {
		t.Fatalf("got %+v", out)
	}
}

// Decode compatibility: a peer built before this change keeps decoding
// payloads that carry the new keys, and new code decodes old payloads.
func TestDecodeCompat(t *testing.T) {
	type oldPort struct {
		Port     int16  `cbor:"1,keyasint,omitempty,omitzero"`
		Protocol string `cbor:"2,keyasint,omitempty,omitzero"`
	}
	type oldEdgeWireService struct {
		Name     string `cbor:"1,keyasint,omitempty,omitzero"`
		Protocol string `cbor:"2,keyasint,omitempty,omitzero"`
		Port     uint16 `cbor:"3,keyasint,omitempty,omitzero"`
	}
	type oldCommand struct {
		Action string `cbor:"1,keyasint,omitempty,omitzero"`
	}
	type oldStatus struct {
		State string `cbor:"1,keyasint,omitempty,omitzero"`
		Image string `cbor:"5,keyasint,omitempty,omitzero"`
	}
	type oldReport struct {
		Status        *oldStatus     `cbor:"1,keyasint,omitempty,omitzero"`
		Configuration *Configuration `cbor:"2,keyasint,omitempty,omitzero"`
		DeviceID      string         `cbor:"3,keyasint,omitempty,omitzero"`
	}

	b, _ := cbor.Marshal(Port{Port: 8080, Protocol: "tcp", HostPort: 80})
	var op oldPort
	if err := cbor.Unmarshal(b, &op); err != nil || op != (oldPort{Port: 8080, Protocol: "tcp"}) {
		t.Errorf("old Port: %+v %v", op, err)
	}
	b, _ = cbor.Marshal(EdgeWireService{Name: "web", Protocol: "tcp", Port: 8080, Service: "web"})
	var oe oldEdgeWireService
	if err := cbor.Unmarshal(b, &oe); err != nil || oe != (oldEdgeWireService{Name: "web", Protocol: "tcp", Port: 8080}) {
		t.Errorf("old EdgeWireService: %+v %v", oe, err)
	}
	b, _ = cbor.Marshal(ContainerCommand{Action: "RESTART", Service: "web"})
	var oc oldCommand
	if err := cbor.Unmarshal(b, &oc); err != nil || oc.Action != "RESTART" {
		t.Errorf("old ContainerCommand: %+v %v", oc, err)
	}
	b, _ = cbor.Marshal(WorkloadReport{
		Status:   &ContainerStatus{State: WorkloadStateDegraded, Image: "web:1", Services: []ServiceStatus{{Name: "web"}}},
		DeviceID: "d1",
		Set:      &ServiceSet{Version: 1, Services: []Service{{Name: "web", Image: "web:1"}}},
	})
	var or oldReport
	if err := cbor.Unmarshal(b, &or); err != nil || or.DeviceID != "d1" || or.Status.State != "DEGRADED" || or.Status.Image != "web:1" || or.Configuration != nil {
		t.Errorf("old WorkloadReport: %+v %v", or, err)
	}

	// New code on an old payload: new fields stay zero.
	b, _ = cbor.Marshal(oldPort{Port: 8080, Protocol: "tcp"})
	var np Port
	if err := cbor.Unmarshal(b, &np); err != nil || np.HostPort != 0 || np.EffectiveHostPort() != 8080 {
		t.Errorf("new Port on old payload: %+v %v", np, err)
	}
	b, _ = cbor.Marshal(oldReport{Status: &oldStatus{State: "RUNNING"}, DeviceID: "d1"})
	var nr WorkloadReport
	if err := cbor.Unmarshal(b, &nr); err != nil || nr.Set != nil || nr.Status.Services != nil {
		t.Errorf("new WorkloadReport on old payload: %+v %v", nr, err)
	}
}

func TestZeroValuesOmitted(t *testing.T) {
	for name, v := range map[string]any{
		"Port": Port{}, "ContainerCommand": ContainerCommand{}, "ContainerStatus": ContainerStatus{},
		"WorkloadReport": WorkloadReport{}, "EdgeWireService": EdgeWireService{},
	} {
		b, _ := json.Marshal(v)
		for _, k := range []string{"hostPort", `"service"`, `"services"`, `"set"`} {
			if strings.Contains(string(b), k) {
				t.Errorf("%s: zero value emits %s: %s", name, k, b)
			}
		}
	}
}

// p16 stores a port above 32767 the way the wire does: bit-preserving in an int16.
func p16(n uint16) int16 { return int16(n) }
