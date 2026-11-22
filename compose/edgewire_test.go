package compose

import (
	"encoding/json"
	"github.com/qdynamicsco/admrl-core/api/container"
	"testing"
)

func TestEdgeWireServicesValidation(t *testing.T) {
	for _, body := range []string{
		`{"services":[{"name":"web","protocol":"tcp","port":8080,"address":"127.0.0.1:22"}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":8080,"host":"10.0.0.1"}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":8080,"allow_lan":true}]}`,
		`{"services":[{"name":"web","protocol":"unix","port":80}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":0}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":65536}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":-1}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":1.5}]}`,
		`{"services":[{"name":"web","protocol":"tcp","port":80},{"name":"web","protocol":"udp","port":80}]}`,
		`{"services":[{"name":"ssh","protocol":"tcp","port":80}]}`,
	} {
		var e EdgeWireConfiguration
		if err := json.Unmarshal([]byte(body), &e); err == nil && e.Validate() == nil {
			t.Errorf("accepted %s", body)
		}
	}
	s := &SpecV1{Image: "app", EdgeWire: &EdgeWireConfiguration{Services: []container.EdgeWireService{{Name: "web", Protocol: "tcp", Port: 65535}, {Name: "dns", Protocol: "udp", Port: 53}}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if w := s.EdgeWireForWorkload(); w == nil || w.Services[0].Port != 65535 {
		t.Fatalf("wire %+v", w)
	}
	// Host-network workloads keep their services: the agent restricts dials to
	// workload-owned listeners.
	s.Options.HostNamespaces = []string{"network"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if w := s.EdgeWireForWorkload(); w == nil || len(w.Services) != 2 {
		t.Fatalf("host network dropped services: %+v", w)
	}
}
