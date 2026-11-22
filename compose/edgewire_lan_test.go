package compose

import (
	"encoding/json"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

func TestEdgeWireLANConfiguration(t *testing.T) {
	svc := []container.EdgeWireService{{Name: "http", Protocol: "tcp", Port: 80, LAN: true}, {Name: "db", Protocol: "tcp", Port: 5432}}
	for name, tc := range map[string]struct {
		e    *EdgeWireConfiguration
		want bool
	}{
		"nil":             {nil, false},
		"no lan":          {&EdgeWireConfiguration{Services: svc}, false},
		"disabled":        {&EdgeWireConfiguration{Services: svc, LAN: &container.EdgeWireLAN{}}, false},
		"enabled":         {&EdgeWireConfiguration{Services: svc, LAN: &container.EdgeWireLAN{Enabled: true}}, true},
		"no lan services": {&EdgeWireConfiguration{Services: svc[1:], LAN: &container.EdgeWireLAN{Enabled: true}}, false},
	} {
		if got := tc.e.LANEnabled(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for n, ok := range map[int]bool{-1: false, 0: true, 64: true, 65: false} {
		e := &EdgeWireConfiguration{Services: svc, LAN: &container.EdgeWireLAN{Enabled: true, MaxSessions: n}}
		if (e.Validate() == nil) != ok {
			t.Errorf("maxSessions %d: %v", n, e.Validate())
		}
	}
	// The workload message carries a copy of the LAN settings and the
	// per-service lan flag; the JSON form is spec.edgewire.lan.
	adv := false
	s := &SpecV1{EdgeWire: &EdgeWireConfiguration{Services: svc, LAN: &container.EdgeWireLAN{Enabled: true, Port: 47999, MaxSessions: 4, Advertise: &adv}}}
	w := s.EdgeWireForWorkload()
	if w == nil || w.LAN == nil || !w.LAN.Enabled || w.LAN.Port != 47999 || w.LAN.MaxSessions != 4 || *w.LAN.Advertise || !w.Services[0].LAN {
		t.Fatalf("%+v", w)
	}
	w.LAN.Port = 1
	*w.LAN.Advertise = true
	if s.EdgeWire.LAN.Port != 47999 || adv {
		t.Fatal("workload message aliases the spec")
	}
	raw, _ := json.Marshal(s.EdgeWire)
	var back EdgeWireConfiguration
	if err := json.Unmarshal(raw, &back); err != nil || !back.LANEnabled() || back.LAN.MaxSessions != 4 {
		t.Fatalf("%s %v", raw, err)
	}
}
