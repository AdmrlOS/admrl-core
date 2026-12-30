package container

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func intp(n int) *int { return &n }

// composeSet returns a valid set that sets every compose round-trip field.
func composeSet() ServiceSet {
	return ServiceSet{
		ConfigurationName: "lobby",
		Version:           7,
		ConfigFiles: []ConfigFile{
			{Name: "mosquitto.conf", Content: []byte("listener 1883\n")},
			{Name: "empty.yaml"},
		},
		Volumes: map[string]Volume{"data": {}},
		Services: []Service{
			{
				Name: "broker", Image: "eclipse-mosquitto:2",
				Args:            []string{"mosquitto", "-c", "/mosquitto/config/mosquitto.conf"},
				User:            "1883:1883",
				GroupAdd:        []string{"dialout", "20"},
				WorkingDir:      "/mosquitto",
				ProcessDefaults: ProcessDefaultsImage,
				Hostname:        "broker-1",
				Aliases:         []string{"mqtt", "mqtt.local"},
				ExtraHosts:      []ExtraHost{{Host: "gw", IP: ExtraHostGateway}, {Host: "nas.lan", IP: "192.168.1.5"}},
				DNS:             &DNSConfig{Servers: []string{"1.1.1.1", "2606:4700::1111"}, Search: []string{"lan"}, Options: []string{"ndots:2"}},
				Labels:          map[string]string{"com.example.tier": "edge"},
				Restart:         RestartOnFailure, RestartMaxAttempts: 5,
				Privileged:   true,
				CapAdd:       []string{"CAP_NET_ADMIN", "CAP_CHOWN"},
				CapDrop:      []string{"CAP_MKNOD"},
				Devices:      []Device{{Source: "/dev/ttyUSB0", Target: "/dev/zigbee", Permissions: "rw"}, {Source: "/dev/apex_0"}},
				Ulimits:      map[string]Ulimit{"nofile": {Soft: 1024, Hard: 4096}, "core": {Soft: -1, Hard: -1}},
				Sysctls:      map[string]string{"net.ipv4.ip_forward": "1", "kernel.shmmax": "68719476736"},
				ShmSizeBytes: 512 << 20,
				StopSignal:   "SIGINT", StopGraceSeconds: 30,
				Init:         true,
				Resources:    &Resources{MemoryBytes: 512 << 20, MilliCPUs: 1500, PidsLimit: 200, MemoryLowBytes: 128 << 20},
				Healthcheck:  &Healthcheck{Test: []string{HealthTestCmdShell, "mosquitto_sub -t x -C 1 -W 2"}, OnUnhealthy: OnUnhealthyNone},
				DependsOn:    []Dependency{{Service: "migrate", Condition: DependencyCompleted}},
				VolumeMounts: []VolumeMount{{Name: "data", Destination: "/mosquitto/data"}},
				Configs: []ConfigMount{
					{Source: "mosquitto.conf", Target: "/mosquitto/config/mosquitto.conf", Mode: 0o440, UID: intp(1883), GID: intp(0)},
					{Source: "empty.yaml", Target: "/etc/empty.yaml"},
				},
				Requires: []string{"configs", "init"},
			},
			{Name: "migrate", Image: "busybox", Command: []string{"true"}, Restart: RestartNo, IPC: "service:broker"},
		},
	}
}

func TestComposeSetValidateOK(t *testing.T) {
	ok := map[string]func(*ServiceSet){
		"full":                 func(*ServiceSet) {},
		"process root":         func(s *ServiceSet) { s.Services[0].ProcessDefaults = ProcessDefaultsRoot },
		"user name only":       func(s *ServiceSet) { s.Services[0].User = "node" },
		"user uid only":        func(s *ServiceSet) { s.Services[0].User = "472" },
		"completed restart no": func(s *ServiceSet) { s.Services[1].Restart = RestartOnFailure },
		"cap ALL":              func(s *ServiceSet) { s.Services[0].CapAdd = []string{CapabilityAll} },
		"ulimit hard unlimited": func(s *ServiceSet) {
			s.Services[0].Ulimits = map[string]Ulimit{"nofile": {Soft: 10, Hard: -1}}
		},
		"sysctl mqueue":         func(s *ServiceSet) { s.Services[0].Sysctls = map[string]string{"fs.mqueue.msg_max": "20"} },
		"config default mode":   func(s *ServiceSet) { s.Services[0].Configs[0].Mode = 0 },
		"config sha matches":    func(s *ServiceSet) { s.FillConfigDigests() },
		"stripped report form":  func(s *ServiceSet) { *s = s.StripConfigContent() },
		"no memory, memlow set": func(s *ServiceSet) { s.Services[0].Resources.MemoryBytes = 0 },
		"onUnhealthy restart":   func(s *ServiceSet) { s.Services[0].Healthcheck.OnUnhealthy = OnUnhealthyRestart },
		"unreferenced config": func(s *ServiceSet) {
			s.ConfigFiles = append(s.ConfigFiles, ConfigFile{Name: "spare"})
		},
		"config at max size": func(s *ServiceSet) {
			s.ConfigFiles[0].Content = make([]byte, MaxConfigFileBytes)
		},
		"alias equals own name": func(s *ServiceSet) { s.Services[0].Aliases = []string{"broker"} },
		"ipc owner shareable":   func(s *ServiceSet) { s.Services[0].IPC = IPCShareable },
		"ipc private":           func(s *ServiceSet) { s.Services[1].IPC = "" },
		"ipc owner sizes shm":   func(s *ServiceSet) { s.Services[0].ShmSizeBytes = 1 << 30 },
	}
	for name, mut := range ok {
		s := composeSet()
		mut(&s)
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestComposeSetValidateErrors(t *testing.T) {
	b := func(s *ServiceSet) *Service { return &s.Services[0] }
	bad := []struct {
		name string
		mut  func(*ServiceSet)
		want string
	}{
		{"args and command", func(s *ServiceSet) { b(s).Command = []string{"x"} }, "mutually exclusive"},
		{"user two colons", func(s *ServiceSet) { b(s).User = "a:b:c" }, "user:"},
		{"user empty part", func(s *ServiceSet) { b(s).User = "1000:" }, "user:"},
		{"user space", func(s *ServiceSet) { b(s).User = "a b" }, "user:"},
		{"groupAdd bad", func(s *ServiceSet) { b(s).GroupAdd = []string{"a:b"} }, "groupAdd[0]"},
		{"workingDir relative", func(s *ServiceSet) { b(s).WorkingDir = "app" }, "workingDir"},
		{"processDefaults bad", func(s *ServiceSet) { b(s).ProcessDefaults = "docker" }, "processDefaults"},
		{"hostname dot", func(s *ServiceSet) { b(s).Hostname = "a.b" }, "hostname"},
		{"hostname dash end", func(s *ServiceSet) { b(s).Hostname = "a-" }, "hostname"},
		{"alias bad", func(s *ServiceSet) { b(s).Aliases = []string{"under_score"} }, "aliases[0]"},
		{"alias is other service", func(s *ServiceSet) { b(s).Aliases = []string{"migrate"} }, "already names service"},
		{"alias twice across services", func(s *ServiceSet) { s.Services[1].Aliases = []string{"MQTT"} }, "already names service"},
		{"extraHost bad ip", func(s *ServiceSet) { b(s).ExtraHosts[1].IP = "nas" }, "extraHosts[1]"},
		{"extraHost bad host", func(s *ServiceSet) { b(s).ExtraHosts[0].Host = "" }, "extraHosts[0]"},
		{"dns server", func(s *ServiceSet) { b(s).DNS.Servers = []string{"dns.google"} }, "dns.servers[0]"},
		{"dns search", func(s *ServiceSet) { b(s).DNS.Search = []string{"-x"} }, "dns.search[0]"},
		{"dns option space", func(s *ServiceSet) { b(s).DNS.Options = []string{"a b"} }, "dns.options[0]"},
		{"label empty key", func(s *ServiceSet) { b(s).Labels = map[string]string{"": "x"} }, "labels"},
		{"label run.oci", func(s *ServiceSet) { b(s).Labels = map[string]string{"run.oci.hooks.stdout": "/etc/shadow"} }, "reserved"},
		{"label run.oci upper", func(s *ServiceSet) { b(s).Labels = map[string]string{"RUN.OCI.keep_original_groups": "1"} }, "reserved"},
		{"label io.kubernetes", func(s *ServiceSet) { b(s).Labels = map[string]string{"io.kubernetes.cri.sandbox-id": "x"} }, "reserved"},
		{"label org.opencontainers", func(s *ServiceSet) { b(s).Labels = map[string]string{"org.opencontainers.image.title": "x"} }, "reserved"},
		{"label org.systemd", func(s *ServiceSet) { b(s).Labels = map[string]string{"org.systemd.property.x": "x"} }, "reserved"},
		{"label module.wasm", func(s *ServiceSet) { b(s).Labels = map[string]string{"module.wasm.image/variant": "compat"} }, "reserved"},
		{"label org.criu", func(s *ServiceSet) { b(s).Labels = map[string]string{"org.criu.config": "x"} }, "reserved"},
		{"label io.containerd", func(s *ServiceSet) { b(s).Labels = map[string]string{"io.containerd.x": "x"} }, "reserved"},
		{"label key too long", func(s *ServiceSet) { b(s).Labels = map[string]string{strings.Repeat("k", MaxLabelKeyBytes+1): "x"} }, "byte limit"},
		{"label value too long", func(s *ServiceSet) { b(s).Labels = map[string]string{"k": strings.Repeat("v", MaxLabelValueBytes+1)} }, "byte limit"},
		{"too many labels", func(s *ServiceSet) {
			b(s).Labels = map[string]string{}
			for i := 0; i <= MaxLabels; i++ {
				b(s).Labels["com.example.l"+strings.Repeat("x", i)] = "v"
			}
		}, "exceeds the limit"},
		{"restart max negative", func(s *ServiceSet) { b(s).RestartMaxAttempts = -1 }, "restartMaxAttempts"},
		{"restart max with always", func(s *ServiceSet) { b(s).Restart = RestartAlways }, "only valid with restart on-failure"},
		{"cap unknown", func(s *ServiceSet) { b(s).CapAdd = []string{"CAP_FLY"} }, "capAdd[0]"},
		{"cap no prefix", func(s *ServiceSet) { b(s).CapAdd = []string{"NET_ADMIN"} }, "capAdd[0]"},
		{"cap twice", func(s *ServiceSet) { b(s).CapDrop = []string{"CAP_MKNOD", "CAP_MKNOD"} }, "listed twice"},
		{"cap add and drop", func(s *ServiceSet) { b(s).CapDrop = []string{"CAP_CHOWN"} }, "both list"},
		{"device outside dev", func(s *ServiceSet) { b(s).Devices[0].Source = "/tmp/x" }, "devices[0]"},
		{"device unclean", func(s *ServiceSet) { b(s).Devices[0].Source = "/dev/../etc/shadow" }, "devices[0]"},
		{"device target relative", func(s *ServiceSet) { b(s).Devices[0].Target = "dev/x" }, "devices[0]"},
		{"device perms", func(s *ServiceSet) { b(s).Devices[0].Permissions = "rwx" }, "permissions"},
		{"device perms dup", func(s *ServiceSet) { b(s).Devices[0].Permissions = "rr" }, "permissions"},
		{"ulimit unknown", func(s *ServiceSet) { b(s).Ulimits = map[string]Ulimit{"files": {}} }, "unknown name"},
		{"ulimit soft over hard", func(s *ServiceSet) { b(s).Ulimits = map[string]Ulimit{"nofile": {Soft: 10, Hard: 5}} }, "exceeds hard"},
		{"ulimit soft unlimited hard set", func(s *ServiceSet) { b(s).Ulimits = map[string]Ulimit{"nofile": {Soft: -1, Hard: 5}} }, "exceeds hard"},
		{"ulimit below -1", func(s *ServiceSet) { b(s).Ulimits = map[string]Ulimit{"nofile": {Soft: -2, Hard: -2}} }, "-1 (unlimited)"},
		{"sysctl host", func(s *ServiceSet) { b(s).Sysctls = map[string]string{"vm.swappiness": "1"} }, "not namespaced"},
		{"sysctl net with host network", func(s *ServiceSet) { s.Network = &SetNetwork{Mode: NetworkModeHost} }, "net.* is not allowed with host network"},
		{"shm negative", func(s *ServiceSet) { b(s).ShmSizeBytes = -1 }, "shmSizeBytes"},
		{"ipc host", func(s *ServiceSet) { b(s).IPC = "host" }, `ipc: "host" must be`},
		{"ipc private literal", func(s *ServiceSet) { b(s).IPC = "private" }, "ipc:"},
		{"ipc empty target", func(s *ServiceSet) { s.Services[1].IPC = "service:" }, "ipc:"},
		{"ipc self", func(s *ServiceSet) { b(s).IPC = "service:broker" }, "names the service itself"},
		{"ipc unknown", func(s *ServiceSet) { s.Services[1].IPC = "service:camera" }, `unknown service "camera"`},
		{"ipc chain", func(s *ServiceSet) { b(s).IPC = "service:migrate" }, "joins"},
		{"ipc joiner shm", func(s *ServiceSet) { s.Services[1].ShmSizeBytes = 1 }, `set it on "broker"`},
		{"stop signal lower", func(s *ServiceSet) { b(s).StopSignal = "sigint" }, "stopSignal"},
		{"stop signal unknown", func(s *ServiceSet) { b(s).StopSignal = "SIGFOO" }, "stopSignal"},
		{"stop signal kill", func(s *ServiceSet) { b(s).StopSignal = "SIGKILL" }, "cannot stop"},
		{"stop signal stop", func(s *ServiceSet) { b(s).StopSignal = "SIGSTOP" }, "cannot stop"},
		{"stop signal chld", func(s *ServiceSet) { b(s).StopSignal = "SIGCHLD" }, "cannot stop"},
		{"stop signal 9", func(s *ServiceSet) { b(s).StopSignal = "9" }, "stopSignal"},
		{"stop signal 19", func(s *ServiceSet) { b(s).StopSignal = "19" }, "stopSignal"},
		{"stop signal 17", func(s *ServiceSet) { b(s).StopSignal = "17" }, "stopSignal"},
		{"health interval too long", func(s *ServiceSet) {
			b(s).Healthcheck.IntervalSeconds = MaxHealthcheckDurationSeconds + 1
		}, "at most"},
		{"health timeout too long", func(s *ServiceSet) {
			b(s).Healthcheck.IntervalSeconds = MaxHealthcheckDurationSeconds + 5
			b(s).Healthcheck.TimeoutSeconds = MaxHealthcheckDurationSeconds + 1
		}, "at most"},
		{"health start period too long", func(s *ServiceSet) {
			b(s).Healthcheck.StartPeriodSeconds = MaxHealthcheckDurationSeconds + 1
		}, "at most"},
		{"health retries too many", func(s *ServiceSet) { b(s).Healthcheck.Retries = MaxHealthcheckRetries + 1 }, "retries"},
		{"stop grace too long", func(s *ServiceSet) { b(s).StopGraceSeconds = MaxStopGraceSeconds + 1 }, "stopGraceSeconds"},
		{"cpus negative", func(s *ServiceSet) { b(s).Resources.MilliCPUs = -1 }, "must not be negative"},
		{"memlow over memory", func(s *ServiceSet) { b(s).Resources.MemoryLowBytes = 1 << 30 }, "memoryLowBytes"},
		{"onUnhealthy bad", func(s *ServiceSet) { b(s).Healthcheck.OnUnhealthy = "stop" }, "onUnhealthy"},
		{"completed on always", func(s *ServiceSet) { s.Services[1].Restart = "" }, "requires \"migrate\" to have restart"},
		{"requires empty", func(s *ServiceSet) { b(s).Requires = []string{""} }, "requires[0]"},
		{"config name bad", func(s *ServiceSet) { s.ConfigFiles[0].Name = ".hidden" }, "configFiles[0]"},
		{"config name dup", func(s *ServiceSet) { s.ConfigFiles[1].Name = "mosquitto.conf" }, "duplicate name"},
		{"config too big", func(s *ServiceSet) { s.ConfigFiles[0].Content = make([]byte, MaxConfigFileBytes+1) }, "byte limit"},
		{"configs total too big", func(s *ServiceSet) {
			for i := 0; i < 5; i++ {
				s.ConfigFiles = append(s.ConfigFiles, ConfigFile{Name: "big" + string(rune('a'+i)), Content: make([]byte, MaxConfigFileBytes)})
			}
		}, "in total"},
		{"config sha mismatch", func(s *ServiceSet) { s.ConfigFiles[0].SHA256 = ConfigSHA256([]byte("other")) }, "sha256"},
		{"config sha traversal on empty file", func(s *ServiceSet) { s.ConfigFiles[1].SHA256 = "../../victim-dir/x" }, "64 lowercase hex"},
		{"config sha upper", func(s *ServiceSet) {
			s.ConfigFiles[0].SHA256 = strings.ToUpper(ConfigSHA256(s.ConfigFiles[0].Content))
		}, "64 lowercase hex"},
		{"config sha short on stripped", func(s *ServiceSet) {
			s.ConfigFiles[0].Content = nil
			s.ConfigFiles[0].SHA256 = "abc"
		}, "64 lowercase hex"},
		{"config source undefined", func(s *ServiceSet) { b(s).Configs[0].Source = "nope" }, "not defined in configFiles"},
		{"config target relative", func(s *ServiceSet) { b(s).Configs[0].Target = "etc/x" }, "clean absolute"},
		{"config target root", func(s *ServiceSet) { b(s).Configs[0].Target = "/" }, "clean absolute"},
		{"config target unclean", func(s *ServiceSet) { b(s).Configs[0].Target = "/etc/../x" }, "clean absolute"},
		{"config target admrl", func(s *ServiceSet) { b(s).Configs[0].Target = "/admrl/secrets/x" }, "reserved"},
		{"config target proc", func(s *ServiceSet) { b(s).Configs[0].Target = "/proc/x" }, "reserved"},
		{"config target dup", func(s *ServiceSet) { b(s).Configs[1].Target = b(s).Configs[0].Target }, "already used by a config"},
		{"config target on volume", func(s *ServiceSet) { b(s).Configs[1].Target = "/mosquitto/data" }, "already used by a volume mount"},
		{"config target on mount", func(s *ServiceSet) {
			b(s).Mounts = []Mount{{Type: "tmpfs", Destination: "/etc/empty.yaml"}}
		}, "already used by a mount"},
		{"config mode", func(s *ServiceSet) { b(s).Configs[0].Mode = 0o1777 }, "exceeds 0777"},
		{"config uid negative", func(s *ServiceSet) { b(s).Configs[0].UID = intp(-1) }, "must not be negative"},
	}
	for _, tc := range bad {
		s := composeSet()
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

// TestComposeFieldKeys pins every new CBOR key: these are wire contract.
func TestComposeFieldKeys(t *testing.T) {
	s := composeSet()
	full := s.Services[0]
	m := cborMap(t, Service{
		Name: "n", Args: full.Args, User: full.User, GroupAdd: full.GroupAdd, WorkingDir: full.WorkingDir,
		ProcessDefaults: full.ProcessDefaults, Hostname: full.Hostname, Aliases: full.Aliases,
		ExtraHosts: full.ExtraHosts, DNS: full.DNS, Labels: full.Labels, RestartMaxAttempts: 1,
		Privileged: true, CapAdd: full.CapAdd, CapDrop: full.CapDrop, Devices: full.Devices,
		Ulimits: full.Ulimits, Sysctls: full.Sysctls, ShmSizeBytes: 1, StopSignal: "SIGINT",
		StopGraceSeconds: 1, Init: true, Requires: []string{"init"}, Configs: full.Configs,
	})
	want := []int{1}
	for k := 17; k <= 39; k++ {
		want = append(want, k)
	}
	wantKeys(t, "Service compose fields", m, want...)
	if k := cborMap(t, Service{Name: "n", IPC: "service:a"}); k[41] != "service:a" || len(k) != 2 {
		t.Errorf("Service.IPC must be CBOR key 41: %v", k)
	}
	if m[18] != "1883:1883" || m[22] != "broker-1" || m[35] != "SIGINT" || m[37] != true {
		t.Errorf("Service scalar keys moved: %v", m)
	}

	wantKeys(t, "Resources", cborMap(t, Resources{MemoryBytes: 1, MilliCPUs: 2, PidsLimit: 3, MemoryLowBytes: 4}), 1, 2, 3, 4)
	if m := cborMap(t, Resources{MilliCPUs: 1500}); m[2] != uint64(1500) || len(m) != 1 {
		t.Errorf("Resources.MilliCPUs not at key 2: %v", m)
	}
	if m := cborMap(t, Healthcheck{OnUnhealthy: OnUnhealthyNone}); m[6] != "none" || len(m) != 1 {
		t.Errorf("Healthcheck.OnUnhealthy not at key 6: %v", m)
	}
	if m := cborMap(t, ServiceSet{ConfigFiles: []ConfigFile{{Name: "a"}}}); m[13] == nil || len(m) != 1 {
		t.Errorf("ServiceSet.ConfigFiles not at key 13: %v", m)
	}
	wantKeys(t, "ExtraHost", cborMap(t, ExtraHost{Host: "h", IP: "1.2.3.4"}), 1, 2)
	wantKeys(t, "DNSConfig", cborMap(t, *full.DNS), 1, 2, 3)
	wantKeys(t, "Device", cborMap(t, full.Devices[0]), 1, 2, 3)
	wantKeys(t, "Ulimit", cborMap(t, Ulimit{Soft: 1, Hard: 2}), 1, 2)
	wantKeys(t, "ConfigFile", cborMap(t, ConfigFile{Name: "a", Content: []byte("x"), SHA256: "s"}), 1, 2, 3)
	wantKeys(t, "ConfigMount", cborMap(t, full.Configs[0]), 1, 2, 3, 4, 5)
	// A zero uid is a real value (root) and must survive: pointer, not omitted.
	if m := cborMap(t, ConfigMount{UID: intp(0)}); len(m) != 1 || m[4] != uint64(0) {
		t.Errorf("ConfigMount.UID 0 not kept at key 4: %v", m)
	}
	if DependencyCompleted != "service_completed_successfully" || ProcessDefaultsImage != "image" || ProcessDefaultsRoot != "root" ||
		OnUnhealthyRestart != "restart" || OnUnhealthyNone != "none" || ExtraHostGateway != "host-gateway" || CapabilityAll != "ALL" {
		t.Error("compose constants changed")
	}
}

func TestComposeRoundTrip(t *testing.T) {
	in := composeSet()
	in.FillConfigDigests()
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo ServiceSet
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, jo) {
		t.Fatalf("json round trip:\n got %+v\nwant %+v", jo, in)
	}
	for _, k := range []string{`"args"`, `"user"`, `"groupAdd"`, `"workingDir"`, `"processDefaults"`, `"hostname"`, `"aliases"`,
		`"extraHosts"`, `"dns"`, `"labels"`, `"restartMaxAttempts"`, `"privileged"`, `"capAdd"`, `"capDrop"`, `"devices"`,
		`"ulimits"`, `"sysctls"`, `"shmSizeBytes"`, `"stopSignal"`, `"stopGraceSeconds"`, `"init"`, `"requires"`, `"configs"`,
		`"ipc"`, `"configFiles"`, `"milliCpus"`, `"pidsLimit"`, `"memoryLowBytes"`, `"onUnhealthy"`, `"uid":1883`, `"gid":0`} {
		if !strings.Contains(string(jb), k) {
			t.Errorf("json missing %s", k)
		}
	}
	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co ServiceSet
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	// Empty content decodes as nil after omitempty; that is the same file.
	in.ConfigFiles[1].Content = nil
	if !reflect.DeepEqual(in, co) {
		t.Fatalf("cbor round trip:\n got %+v\nwant %+v", co, in)
	}
	if err := co.Validate(); err != nil {
		t.Fatalf("decoded set invalid: %v", err)
	}
}

// TestComposeDecodeCompat: a peer built before the compose fields keeps
// decoding payloads that carry them, and new code decodes old payloads with
// every new field at its zero value.
func TestComposeDecodeCompat(t *testing.T) {
	type oldResources struct {
		MemoryBytes int64 `cbor:"1,keyasint,omitempty,omitzero"`
	}
	type oldHealthcheck struct {
		Test    []string `cbor:"1,keyasint,omitempty,omitzero"`
		Retries int      `cbor:"5,keyasint,omitempty,omitzero"`
	}
	type oldService struct {
		Name        string            `cbor:"1,keyasint,omitempty,omitzero"`
		Image       string            `cbor:"2,keyasint,omitempty,omitzero"`
		Command     []string          `cbor:"3,keyasint,omitempty,omitzero"`
		Environment map[string]string `cbor:"4,keyasint,omitempty,omitzero"`
		Resources   *oldResources     `cbor:"9,keyasint,omitempty,omitzero"`
		DependsOn   []Dependency      `cbor:"10,keyasint,omitempty,omitzero"`
		Restart     string            `cbor:"11,keyasint,omitempty,omitzero"`
		Healthcheck *oldHealthcheck   `cbor:"12,keyasint,omitempty,omitzero"`
		ReadOnly    bool              `cbor:"15,keyasint,omitempty,omitzero"`
	}
	type oldSet struct {
		ConfigurationName string       `cbor:"1,keyasint,omitempty,omitzero"`
		Version           int          `cbor:"2,keyasint,omitempty,omitzero"`
		Services          []oldService `cbor:"6,keyasint,omitempty,omitzero"`
	}
	type oldReport struct {
		DeviceID string  `cbor:"3,keyasint,omitempty,omitzero"`
		Set      *oldSet `cbor:"5,keyasint,omitempty,omitzero"`
	}

	in := composeSet()
	in.Services[0].Environment = map[string]string{"TZ": "UTC"}
	in.Services[0].ReadOnlyRoot = true
	in.Services[0].Healthcheck.Retries = 4
	b, err := cbor.Marshal(WorkloadReport{DeviceID: "d1", Set: &in})
	if err != nil {
		t.Fatal(err)
	}
	var or oldReport
	if err := cbor.Unmarshal(b, &or); err != nil {
		t.Fatalf("old decoder on new payload: %v", err)
	}
	got := or.Set.Services[0]
	if or.DeviceID != "d1" || or.Set.Version != 7 || got.Name != "broker" || got.Image != "eclipse-mosquitto:2" ||
		got.Environment["TZ"] != "UTC" || got.Resources.MemoryBytes != 512<<20 || got.Restart != RestartOnFailure ||
		got.Healthcheck.Retries != 4 || !got.ReadOnly || len(got.DependsOn) != 1 {
		t.Errorf("old decoder lost baseline fields: %+v", or.Set)
	}

	old := oldSet{ConfigurationName: "c", Version: 2, Services: []oldService{{
		Name: "web", Image: "i", Command: []string{"run"}, Resources: &oldResources{MemoryBytes: 1},
		Healthcheck: &oldHealthcheck{Test: []string{"CMD", "x"}},
	}}}
	b, _ = cbor.Marshal(old)
	var ns ServiceSet
	if err := cbor.Unmarshal(b, &ns); err != nil {
		t.Fatalf("new decoder on old payload: %v", err)
	}
	want := ServiceSet{ConfigurationName: "c", Version: 2, Services: []Service{{
		Name: "web", Image: "i", Command: []string{"run"}, Resources: &Resources{MemoryBytes: 1},
		Healthcheck: &Healthcheck{Test: []string{"CMD", "x"}},
	}}}
	if !reflect.DeepEqual(ns, want) {
		t.Errorf("new decoder on old payload:\n got %+v\nwant %+v", ns, want)
	}
	if err := ns.Validate(); err != nil {
		t.Errorf("old payload no longer validates: %v", err)
	}

	// JSON: old shapes ignore new keys too (encoding/json default).
	jb, _ := json.Marshal(in)
	var oj struct {
		Services []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
		} `json:"services"`
	}
	if err := json.Unmarshal(jb, &oj); err != nil || oj.Services[0].Name != "broker" {
		t.Errorf("old json shape: %+v %v", oj, err)
	}
}

func TestComposeZeroValuesOmitted(t *testing.T) {
	for name, v := range map[string]any{
		"Service": Service{Name: "a"}, "Resources": Resources{}, "Healthcheck": Healthcheck{}, "ServiceSet": ServiceSet{},
		"ConfigMount": ConfigMount{}, "Device": Device{},
	} {
		jb, _ := json.Marshal(v)
		for _, k := range []string{"args", "user", "groupAdd", "workingDir", "processDefaults", "hostname", "aliases", "extraHosts",
			`"dns"`, "labels", "restartMaxAttempts", "privileged", "capAdd", "capDrop", `"devices"`, "ulimits", "sysctls",
			"shmSizeBytes", "stopSignal", "stopGraceSeconds", `"init"`, "requires", `"configs"`, "configFiles", "milliCpus",
			"pidsLimit", "memoryLowBytes", "onUnhealthy", `"ipc"`, `"mode"`, `"uid"`, `"gid"`, `"permissions"`} {
			if strings.Contains(string(jb), k) {
				t.Errorf("%s: zero value emits %s: %s", name, k, jb)
			}
		}
	}
	// The baseline service encodes to exactly its name: no new CBOR keys leak.
	wantKeys(t, "baseline Service", cborMap(t, Service{Name: "a"}), 1)
}

func TestComposeEffectiveHelpers(t *testing.T) {
	if (Device{Source: "/dev/a"}).EffectiveTarget() != "/dev/a" || (Device{Source: "/dev/a", Target: "/dev/b"}).EffectiveTarget() != "/dev/b" {
		t.Error("Device.EffectiveTarget")
	}
	if (Device{}).EffectivePermissions() != "rwm" || (Device{Permissions: "r"}).EffectivePermissions() != "r" {
		t.Error("Device.EffectivePermissions")
	}
	if (ConfigMount{}).EffectiveMode() != 0o444 || (ConfigMount{Mode: 0o600}).EffectiveMode() != 0o600 {
		t.Error("ConfigMount.EffectiveMode")
	}
	var nilDNS *DNSConfig
	if !nilDNS.IsZero() || !(&DNSConfig{}).IsZero() || (&DNSConfig{Options: []string{"x"}}).IsZero() {
		t.Error("DNSConfig.IsZero")
	}
	if got, err := NormalizeCapability(" net_admin "); err != nil || got != "CAP_NET_ADMIN" {
		t.Errorf("NormalizeCapability: %q %v", got, err)
	}
	if got, err := NormalizeCapability("CAP_SYS_ADMIN"); err != nil || got != "CAP_SYS_ADMIN" {
		t.Errorf("NormalizeCapability prefixed: %q %v", got, err)
	}
	if got, err := NormalizeCapability("all"); err != nil || got != "ALL" {
		t.Errorf("NormalizeCapability all: %q %v", got, err)
	}
	if _, err := NormalizeCapability("fly"); err == nil {
		t.Error("NormalizeCapability accepted fly")
	}
	if got, err := NormalizeSignal("term"); err != nil || got != "SIGTERM" {
		t.Errorf("NormalizeSignal: %q %v", got, err)
	}
	if _, err := NormalizeSignal("15"); err == nil {
		t.Error("NormalizeSignal accepted a number")
	}
	for key, host := range map[string]bool{"kernel.sem": false, "fs.mqueue.queues_max": false, "net.core.somaxconn": false} {
		if err := ValidateSysctl(key, host); err != nil {
			t.Errorf("ValidateSysctl(%q): %v", key, err)
		}
	}
	for _, key := range []string{"kernel.panic", "net.", "fs.mqueue.", "vm.overcommit_memory"} {
		if ValidateSysctl(key, false) == nil {
			t.Errorf("ValidateSysctl(%q) accepted", key)
		}
	}
	if ValidateSysctl("net.ipv4.ip_forward", true) == nil {
		t.Error("ValidateSysctl net.* with host network accepted")
	}
	for _, l := range [][]string{KnownCapabilities(), DangerousCapabilities(), KnownSignals(), UlimitNames()} {
		if !sortedUnique(l) {
			t.Errorf("not sorted/unique: %v", l)
		}
	}
	for _, c := range DangerousCapabilities() {
		if !knownCapabilities[c] {
			t.Errorf("dangerous %s is not a known capability", c)
		}
	}
}

func sortedUnique(l []string) bool {
	for i := 1; i < len(l); i++ {
		if l[i-1] >= l[i] {
			return false
		}
	}
	return true
}

func TestConfigDigestsAndStrip(t *testing.T) {
	s := composeSet()
	s.FillConfigDigests()
	if s.ConfigFiles[0].SHA256 != ConfigSHA256([]byte("listener 1883\n")) || s.ConfigFiles[1].SHA256 != ConfigSHA256(nil) {
		t.Fatalf("FillConfigDigests: %+v", s.ConfigFiles)
	}
	if ConfigSHA256(nil) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Error("ConfigSHA256 is not hex sha256")
	}
	raw := composeSet()
	st := raw.StripConfigContent()
	for i, f := range st.ConfigFiles {
		if f.Content != nil || f.SHA256 != ConfigSHA256(raw.ConfigFiles[i].Content) {
			t.Errorf("stripped[%d] = %+v", i, f)
		}
	}
	if string(raw.ConfigFiles[0].Content) != "listener 1883\n" || raw.ConfigFiles[0].SHA256 != "" {
		t.Error("StripConfigContent mutated the receiver")
	}
	if got, ok := raw.LookupConfigFile("empty.yaml"); !ok || got.Name != "empty.yaml" {
		t.Error("LookupConfigFile")
	}
	if _, ok := raw.LookupConfigFile("nope"); ok {
		t.Error("LookupConfigFile found nope")
	}
	if e := (ServiceSet{}).StripConfigContent(); e.ConfigFiles != nil {
		t.Error("strip of empty set")
	}
}

func TestHostAccess(t *testing.T) {
	s := composeSet()
	s.Options = &Options{HostNamespaces: []string{"network", "IPC", "pid", "pid"}}
	s.Services[0].CapAdd = []string{"CAP_SYS_ADMIN", "CAP_CHOWN", "CAP_NET_ADMIN"}
	s.Services[0].Mounts = []Mount{
		{Type: "bind", Source: "/dev/bus/usb", Destination: "/dev/bus/usb"},
		{Type: "bind", Source: "/dev/shm", Destination: "/dev/shm"},
		{Type: "bind", Source: "/dev/null", Destination: "/x"},
		{Source: "/dev/video0", Destination: "/dev/video0", Options: []string{"rbind", "ro"}},
		{Type: "tmpfs", Source: "/dev/fake", Destination: "/tmp"},
	}
	s.Services[1].CapAdd = []string{CapabilityAll}
	// Declared out of name order: the result is by service name.
	s.Services[0], s.Services[1] = s.Services[1], s.Services[0]
	got := s.HostAccess()
	want := []HostAccessUse{
		{Kind: HostAccessNamespace, Detail: "ipc", Legacy: true},
		{Kind: HostAccessNamespace, Detail: "pid", Legacy: true},
		{Service: "broker", Kind: HostAccessPrivileged},
		{Service: "broker", Kind: HostAccessCapability, Detail: "CAP_NET_ADMIN"},
		{Service: "broker", Kind: HostAccessCapability, Detail: "CAP_SYS_ADMIN"},
		{Service: "broker", Kind: HostAccessDevice, Detail: "/dev/ttyUSB0"},
		{Service: "broker", Kind: HostAccessDevice, Detail: "/dev/apex_0"},
		{Service: "broker", Kind: HostAccessDevice, Detail: "/dev/bus/usb", Legacy: true},
		{Service: "broker", Kind: HostAccessDevice, Detail: "/dev/video0", Legacy: true},
		{Service: "migrate", Kind: HostAccessCapability, Detail: "ALL"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HostAccess:\n got %+v\nwant %+v", got, want)
	}
	if got[0].String() != "namespace ipc" || got[2].String() != "service broker: privileged" ||
		got[3].String() != "service broker: capability CAP_NET_ADMIN" {
		t.Errorf("String: %q %q %q", got[0], got[2], got[3])
	}
	if u := (ServiceSet{Services: []Service{{Name: "a", Image: "i", CapAdd: []string{"CAP_CHOWN"}}}}).HostAccess(); u != nil {
		t.Errorf("benign set has uses: %+v", u)
	}
	v1 := Configuration{
		Options: &Options{HostNamespaces: []string{"pid"}},
		Mounts:  []Mount{{Type: "bind", Source: "/dev/ttyACM0", Destination: "/dev/ttyACM0"}},
	}
	wantV1 := []HostAccessUse{
		{Kind: HostAccessNamespace, Detail: "pid", Legacy: true},
		{Kind: HostAccessDevice, Detail: "/dev/ttyACM0", Legacy: true},
	}
	if got := v1.HostAccess(); !reflect.DeepEqual(got, wantV1) {
		t.Errorf("Configuration.HostAccess: %+v", got)
	}
	if !IsDangerousCapability("ALL") || IsDangerousCapability("CAP_CHOWN") || !IsDangerousCapability("CAP_SYS_RAWIO") {
		t.Error("IsDangerousCapability")
	}
}

// TestComposeLimitsAccept pins the inclusive edges of the label, stop
// signal and healthcheck bounds.
func TestComposeLimitsAccept(t *testing.T) {
	s := composeSet()
	svc := &s.Services[0]
	svc.Labels = map[string]string{}
	for i := 0; i < MaxLabels-2; i++ {
		svc.Labels["com.example.l"+strings.Repeat("x", i)] = "v"
	}
	svc.Labels[strings.Repeat("k", MaxLabelKeyBytes)] = strings.Repeat("v", MaxLabelValueBytes)
	svc.Labels["oci.run.not-reserved"] = "x"
	svc.StopSignal = "SIGQUIT"
	svc.Healthcheck.IntervalSeconds = MaxHealthcheckDurationSeconds
	svc.Healthcheck.TimeoutSeconds = MaxHealthcheckDurationSeconds
	svc.Healthcheck.StartPeriodSeconds = MaxHealthcheckDurationSeconds
	svc.Healthcheck.Retries = MaxHealthcheckRetries
	s.ConfigFiles[1].SHA256 = ConfigSHA256(nil)
	s.FillConfigDigests()
	if err := s.Validate(); err != nil {
		t.Fatalf("limits: %v", err)
	}
	stripped := s.StripConfigContent()
	if err := stripped.Validate(); err != nil {
		t.Fatalf("stripped: %v", err)
	}
}

// TestServiceIPCGolden pins the wire bytes of a joiner: an agent and a
// backend built from different trees agree on them.
func TestServiceIPCGolden(t *testing.T) {
	b, err := cbor.Marshal(Service{Name: "b", IPC: "service:a"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(b), "a2016162182969736572766963653a61"; got != want {
		t.Fatalf("cbor %s, want %s", got, want)
	}
}

func TestIPCGroup(t *testing.T) {
	s := ServiceSet{Services: []Service{
		{Name: "cam"}, {Name: "ai", IPC: "service:cam"}, {Name: "solo"}, {Name: "own", IPC: IPCShareable},
	}}
	for _, tc := range []struct{ svc, want string }{{"cam", "cam"}, {"ai", "cam"}, {"solo", ""}, {"own", "own"}} {
		i := slices.IndexFunc(s.Services, func(m Service) bool { return m.Name == tc.svc })
		if got := s.IPCGroup(s.Services[i]); got != tc.want {
			t.Errorf("IPCGroup(%s) = %q, want %q", tc.svc, got, tc.want)
		}
	}
}

// Wifi is CBOR key 42, validated, and a host access use of its own kind.
func TestServiceWifi(t *testing.T) {
	if k := cborMap(t, Service{Name: "n", Wifi: WifiConfig}); k[42] != "config" || len(k) != 2 {
		t.Errorf("Service.Wifi must be CBOR key 42: %v", k)
	}
	b, err := cbor.Marshal(Service{Name: "b", Wifi: WifiRead})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(b), "a2016162182a6472656164"; got != want {
		t.Fatalf("cbor %s, want %s", got, want)
	}
	s := composeSet()
	for _, bad := range []string{"write", "CONFIG", "all"} {
		s.Services[0].Wifi = bad
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "wifi:") {
			t.Errorf("wifi %q: %v", bad, err)
		}
	}
	for _, ok := range []string{"", WifiRead, WifiConfig} {
		s.Services[0].Wifi = ok
		if err := s.Validate(); err != nil {
			t.Errorf("wifi %q: %v", ok, err)
		}
	}
	got := (Service{Name: "a", Wifi: WifiConfig}).HostAccess()
	want := []HostAccessUse{{Service: "a", Kind: HostAccessWifi, Detail: "config"}}
	if !reflect.DeepEqual(got, want) || got[0].String() != "service a: wifi config" {
		t.Errorf("HostAccess %+v", got)
	}
	if u := (Service{Name: "a"}).HostAccess(); u != nil {
		t.Errorf("no wifi, no use: %+v", u)
	}
}

// NoNewPrivileges is CBOR key 45 and only takes rights away, so no fleet
// policy gates it.
func TestServiceNoNewPrivileges(t *testing.T) {
	if k := cborMap(t, Service{Name: "n", NoNewPrivileges: true}); k[45] != true || len(k) != 2 {
		t.Errorf("Service.NoNewPrivileges must be CBOR key 45: %v", k)
	}
	if u := (Service{Name: "n", NoNewPrivileges: true}).HostAccess(); u != nil {
		t.Errorf("host access %+v", u)
	}
}

// UpdateHold is CBOR key 44 and no host access use: it opens nothing of the
// host, so the fleet's host-access policy does not gate it.
func TestServiceUpdateHold(t *testing.T) {
	if k := cborMap(t, Service{Name: "n", UpdateHold: true}); k[44] != true || len(k) != 2 {
		t.Errorf("Service.UpdateHold must be CBOR key 44: %v", k)
	}
	if k := cborMap(t, Service{Name: "n"}); len(k) != 1 {
		t.Errorf("an unset UpdateHold must not be encoded: %v", k)
	}
	if u := (Service{Name: "n", UpdateHold: true}).HostAccess(); u != nil {
		t.Errorf("host access %+v", u)
	}
}
