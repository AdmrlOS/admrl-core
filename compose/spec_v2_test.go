package compose

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

func twoServiceSpec() *ConfigurationSpec {
	return &ConfigurationSpec{
		Version: 2,
		Network: &SetNetwork{Mode: "bridge"},
		Services: map[string]Service{
			"web": {Image: " ghcr.io/acme/web:1.4 ", Ports: []ServicePort{{Port: 8080, Protocol: "TCP", HostPort: 80}},
				Volumes:   []ServiceVolume{{Name: "data", Destination: "/var/lib/web", ReadOnly: true}},
				DependsOn: map[string]ServiceDependency{"db": {Condition: container.DependencyStarted}},
				Restart:   "always", Secrets: []string{"/admrl/secrets/web.env"}, Resources: &ServiceResources{Memory: "512Mi"},
				Healthcheck: &ServiceHealthcheck{Test: []string{"CMD", "curl", "-f", "http://localhost:8080/healthz"}, Interval: "30s", Timeout: "5s", Retries: 3, StartPeriod: "20s"}},
			"db": {Image: "docker.io/library/postgres:16", Volumes: []ServiceVolume{{Name: "data", Destination: "/var/lib/postgresql/data"}},
				Ports: []ServicePort{{Port: 8080}}},
		},
		Volumes:  map[string]SetVolume{"data": {Backup: &VolumeBackup{Enabled: true}}},
		EdgeWire: &EdgeWireConfiguration{Services: []container.EdgeWireService{{Name: "http", Protocol: "tcp", Port: 8080, Service: "web"}}},
	}
}

func TestValidateV2_ValidSetCanonicalises(t *testing.T) {
	s := twoServiceSpec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.DesiredState != DesiredStateRunning || s.Services["web"].Image != "ghcr.io/acme/web:1.4" || s.Services["web"].Ports[0].Protocol != "tcp" ||
		s.Services["db"].Ports[0].Protocol != "tcp" {
		t.Fatalf("not canonicalised: %+v", s)
	}
}

func TestValidateV2_Rules(t *testing.T) {
	type mut func(*ConfigurationSpec)
	svc := func(s *ConfigurationSpec, name string, f func(*Service)) {
		v := s.Services[name]
		f(&v)
		s.Services[name] = v
	}
	cases := []struct {
		name  string
		mut   mut
		field string
	}{
		{"no services", func(s *ConfigurationSpec) { s.Services = nil }, "spec.services"},
		{"bad version", func(s *ConfigurationSpec) { s.Version = 3 }, "spec.version"},
		{"bad desired", func(s *ConfigurationSpec) { s.DesiredState = "PAUSED" }, "spec.desiredState"},
		{"bad network", func(s *ConfigurationSpec) { s.Network.Mode = "overlay" }, "spec.network.mode"},
		{"bad name", func(s *ConfigurationSpec) { s.Services["Web"] = Service{Image: "x"} }, "spec.services.Web"},
		{"reserved name", func(s *ConfigurationSpec) { s.Services["ssh"] = Service{Image: "x"} }, "spec.services.ssh"},
		{"no image", func(s *ConfigurationSpec) { svc(s, "db", func(v *Service) { v.Image = " " }) }, "spec.services.db.image"},
		{"host port clash", func(s *ConfigurationSpec) {
			svc(s, "db", func(v *Service) { v.Ports = []ServicePort{{Port: 5432, HostPort: 80}} })
		}, "spec.services.web.ports[0]"},
		{"host mode container port clash", func(s *ConfigurationSpec) { s.Network.Mode = "host" }, "spec.services.web.ports[0]"},
		{"unknown volume", func(s *ConfigurationSpec) {
			svc(s, "db", func(v *Service) { v.Volumes = []ServiceVolume{{Name: "nope", Destination: "/x"}} })
		}, "spec.services.db.volumes[0].name"},
		{"relative destination", func(s *ConfigurationSpec) {
			svc(s, "db", func(v *Service) { v.Volumes[0].Destination = "data" })
		}, "spec.services.db.volumes[0].destination"},
		{"ro volume rw attachment", func(s *ConfigurationSpec) { s.Volumes["data"] = SetVolume{Options: []string{"ro"}} }, "spec.services.db.volumes[0].readOnly"},
		{"two tty", func(s *ConfigurationSpec) {
			svc(s, "db", func(v *Service) { v.TTY = true })
			svc(s, "web", func(v *Service) { v.TTY = true })
		}, "spec.services"},
		{"unknown dependency", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.DependsOn = map[string]ServiceDependency{"cache": {}} })
		}, "spec.services"},
		{"cycle", func(s *ConfigurationSpec) {
			svc(s, "db", func(v *Service) { v.DependsOn = map[string]ServiceDependency{"web": {}} })
		}, "spec.services"},
		{"healthy needs healthcheck", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.DependsOn = map[string]ServiceDependency{"db": {Condition: "service_healthy"}} })
		}, "spec.services"},
		{"restart", func(s *ConfigurationSpec) { svc(s, "db", func(v *Service) { v.Restart = "unless-stopped" }) }, "spec.services"},
		{"memory unparsable", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Resources.Memory = "lots" })
		}, "spec.services.web.resources.memory"},
		{"memory too small", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Resources.Memory = "1Ki" })
		}, "spec.services.web.resources.memory"},
		{"healthcheck interval", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Healthcheck.Interval = "2s" })
		}, "spec.services.web.healthcheck"},
		{"healthcheck fraction", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Healthcheck.Timeout = "1500ms" })
		}, "spec.services.web.healthcheck"},
		{"secrets star not alone", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Secrets = []string{"*", "/a"} })
		}, "spec.services.web.secrets"},
		{"secrets relative", func(s *ConfigurationSpec) {
			svc(s, "web", func(v *Service) { v.Secrets = []string{"a"} })
		}, "spec.services.web.secrets[0]"},
		{"edgewire service required", func(s *ConfigurationSpec) { s.EdgeWire.Services[0].Service = "" }, "spec.edgewire.services[0].service"},
		{"edgewire unknown service", func(s *ConfigurationSpec) { s.EdgeWire.Services[0].Service = "cache" }, "spec.edgewire.services[0].service"},
	}
	for _, c := range cases {
		s := twoServiceSpec()
		c.mut(s)
		err := s.Validate()
		var fe *FieldError
		if !errors.As(err, &fe) {
			t.Errorf("%s: want *FieldError, got %v", c.name, err)
			continue
		}
		if fe.Field != c.field {
			t.Errorf("%s: field %q, want %q (%v)", c.name, fe.Field, c.field, err)
		}
	}
	// tcp/53 and udp/53 coexist; host mode allows distinct ports.
	s := twoServiceSpec()
	s.Network.Mode = "host"
	db := s.Services["db"]
	db.Ports = []ServicePort{{Port: 53, Protocol: "udp"}, {Port: 53, Protocol: "tcp"}}
	s.Services["db"] = db
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSpecJSON_VersionDetection(t *testing.T) {
	var v2 ConfigurationSpec
	if err := json.Unmarshal([]byte(`{"version":2,"services":{"web":{"image":"x"}},"options":{}}`), &v2); err != nil || v2.SubmittedAsV1() {
		t.Fatalf("v2: %v %v", err, v2.SubmittedAsV1())
	}
	var v1 ConfigurationSpec
	if err := json.Unmarshal([]byte(`{"image":"x","options":{"host_namespaces":["net"]}}`), &v1); err != nil || !v1.SubmittedAsV1() {
		t.Fatalf("v1: %v", err)
	}
	if v1.Services[MigratedServiceName].Image != "x" || v1.EffectiveNetworkMode() != "host" || v1.HasLegacyResidue() {
		t.Fatalf("v1 input must be canonical v2 (net alias dropped): %+v residue=%v", v1, v1.HasLegacyResidue())
	}
	for _, bad := range []string{
		`{"version":3,"services":{}}`,
		`{"version":"2","services":{}}`,
		`{"version":2,"image":"x"}`,                           // v1 key in a v2 body
		`{"image":"x","services":{}}`,                         // v2 key in a v1 body
		`{"image":"x","options":{"host_namespaces":["pid"]}}`, // rejected by migration
		`{"image":"x","edgewire":{"services":[{"name":"a","protocol":"tcp","port":1,"service":"web"}]}}`,
	} {
		var s ConfigurationSpec
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	var s ConfigurationSpec
	err := json.Unmarshal([]byte(`{"image":"x","options":{"host_namespaces":["pid"]}}`), &s)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "spec.options.host_namespaces" {
		t.Fatalf("rejection must be a FieldError on host_namespaces: %v", err)
	}
}

func TestParseMemory(t *testing.T) {
	for in, want := range map[string]int64{
		"536870912": 536870912, "512Mi": 512 << 20, "1Gi": 1 << 30, "1G": 1e9, "500M": 500e6, "64K": 64e3, "2Ti": 2 << 40,
		"512m": 512 << 20, "1g": 1 << 30, "512mb": 512 << 20, "100k": 100 << 10, " 1Gi ": 1 << 30,
	} {
		got, err := ParseMemory(in)
		if err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "Mi", "-1Mi", "0", "1.5Gi", "lots", "9223372036854775807Ki"} {
		if _, err := ParseMemory(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSecretWarningsAndCeiling(t *testing.T) {
	s := twoServiceSpec()
	w := s.SecretWarnings([]string{"/admrl/secrets/other"})
	if len(w) != 1 || !strings.Contains(w[0], "spec.services.web.secrets") {
		t.Fatalf("warnings: %v", w)
	}
	if len(s.SecretWarnings([]string{"/admrl/secrets/web.env"})) != 0 {
		t.Fatal("present file warned")
	}
	if err := s.ValidateMemoryCeiling(1 << 30); err != nil {
		t.Fatal(err)
	}
	if err := s.ValidateMemoryCeiling(256 << 20); err == nil {
		t.Fatal("512Mi under a 256Mi ceiling accepted")
	}
}
