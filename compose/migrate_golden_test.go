package compose

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

type containerEdge = container.EdgeWireService

var updateMigrationGolden = flag.Bool("update-migration-golden", false, "rewrite testdata/spec_v2_migrated.golden.json")

type corpusCase struct {
	Name   string          `json:"name"`
	Note   string          `json:"note,omitempty"`
	Expect string          `json:"expect,omitempty"` // "", "residue", "rejected"
	Spec   json.RawMessage `json:"spec"`
}

// V1CorpusFiles are the version-1 spec fixtures the migration golden runs
// over: the synthetic corpus plus any redacted export dropped next to it
// (testdata/spec_v1_export_*.json, same format).
func v1CorpusFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "spec_v1_*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no version-1 corpus in testdata: %v", err)
	}
	return files
}

func loadV1Corpus(t *testing.T) []corpusCase {
	t.Helper()
	var out []corpusCase
	for _, f := range v1CorpusFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Cases []corpusCase `json:"cases"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for i := range doc.Cases {
			doc.Cases[i].Name = filepath.Base(f) + "/" + doc.Cases[i].Name
		}
		out = append(out, doc.Cases...)
	}
	return out
}

func decodeV1Strict(t *testing.T, raw []byte) *SpecV1 {
	t.Helper()
	var v1 SpecV1
	if err := strictJSON(raw, &v1); err != nil {
		t.Fatalf("corpus spec is not a valid version-1 spec: %v", err)
	}
	return &v1
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMigrationGolden_LegacyRoundTripIsByteIdentical is the spec 4.1 rule:
// LegacyFromV2(MigrateSpecV1(x)) == x byte for byte for every stored version.
// Checked on the in-memory value and its JSON (API) bytes here; the BSON
// (storage) bytes and both storage paths are checked by the backend codec
// test (backend storage codec).
func TestMigrationGolden_LegacyRoundTripIsByteIdentical(t *testing.T) {
	cases := loadV1Corpus(t)
	golden := map[string]json.RawMessage{}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			x := decodeV1Strict(t, c.Spec)
			v2, rep := MigrateSpecV1(x)
			switch c.Expect {
			case "rejected":
				if !rep.Rejected() || !v2.HasLegacyResidue() {
					t.Fatalf("want a rejection with residue, got %+v residue=%v", rep, v2.HasLegacyResidue())
				}
			case "residue":
				if rep.Rejected() || !v2.HasLegacyResidue() || len(rep.Notes) == 0 {
					t.Fatalf("want residue with a note and no rejection, got %+v", rep)
				}
			default:
				if rep.Rejected() || v2.HasLegacyResidue() || len(rep.Notes) > 0 {
					t.Fatalf("want a clean migration, got %+v residue=%v", rep, v2.HasLegacyResidue())
				}
			}

			// 1. In memory and JSON bytes.
			back, ok := LegacyFromV2(v2)
			if !ok {
				t.Fatalf("LegacyFromV2 refused a migrated spec: %v", LegacyBlockers(v2))
			}
			if !reflect.DeepEqual(back, x) {
				t.Fatalf("round trip differs:\n got %#v\nwant %#v", back, x)
			}
			if g, w := mustJSON(t, back), mustJSON(t, x); !bytes.Equal(g, w) {
				t.Fatalf("JSON differs:\n got %s\nwant %s", g, w)
			}

			// Storage paths (lazy read, write) are proved in the backend, which
			// owns the BSON codec.

			// 4. API round trip: the v2 JSON a client GETs and PUTs back
			// (no residue: API input is canonical) renders the same.
			if !v2.HasLegacyResidue() {
				var api ConfigurationSpec
				if err := json.Unmarshal(mustJSON(t, v2), &api); err != nil {
					t.Fatalf("v2 JSON does not decode: %v", err)
				}
				if api.SubmittedAsV1() {
					t.Fatal("v2 JSON decoded as version 1")
				}
				// The byte comparison is as stored (BSON omitempty makes []
				// and absent the same): backend storage codec test.
				if _, ok := LegacyFromV2(&api); !ok {
					t.Fatalf("API round trip not expressible: %v", LegacyBlockers(&api))
				}
				// The migrated spec is a valid version-2 spec (it can be
				// re-saved) and stays expressible after canonicalisation.
				// Validity parity: a spec the version-1 API accepted is a
				// valid version-2 spec, and the reverse.
				v1err := decodeV1Strict(t, c.Spec).Validate()
				cp := api
				v2err := cp.Validate()
				if (v1err == nil) != (v2err == nil) {
					t.Fatalf("validation parity: v1 %v, v2 %v", v1err, v2err)
				}
				if v2err == nil {
					if err := RequireLegacyExpressible(&cp); err != nil {
						t.Fatalf("migrated spec fails the write gate: %v", err)
					}
				}
			}
			golden[c.Name] = mustJSON(t, v2)
		})
	}
	path := filepath.Join("testdata", "spec_v2_migrated.golden.json")
	got, err := json.MarshalIndent(golden, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateMigrationGolden {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-migration-golden)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("migrated v2 golden changed; review and run with -update-migration-golden")
	}
	t.Logf("migration golden: %d version-1 specs round-trip byte-identically", len(cases))
}

func TestMigrateSpecV1_Mapping(t *testing.T) {
	x := &SpecV1{
		Image: "img", DesiredState: "RUNNING", Command: []string{"a"}, Environment: map[string]string{"K": "V"},
		Mounts:               []Mount{{Type: "tmpfs", Source: "tmpfs", Destination: "/tmp"}},
		Ports:                []Port{{Port: 8080, Protocol: "tcp"}},
		RegistryCredentialID: "cred",
		Volumes:              map[string]VolumeMount{"b": {Destination: "/b", Options: []string{"ro"}}, "a": {Source: "/s", Destination: "/a", Options: []string{"rw"}}},
		Options: ContainerOptions{TTY: true, ReadOnlyRoot: true, EphemeralRoot: true, HostNamespaces: []string{"network"},
			HostResolvconf: true, HostHostsFile: true, AllDevicesAllowed: false, ExposeDBus: true, DisableHostBluetooth: true,
			ImageCleaning: &ImageCleaningPolicy{Enabled: true, RetentionCount: 4}},
		EdgeWire: &EdgeWireConfiguration{},
	}
	v2, rep := MigrateSpecV1(x)
	if rep.Rejected() {
		t.Fatal(rep)
	}
	if v2.Version != 2 || v2.EffectiveNetworkMode() != "host" || len(v2.Services) != 1 {
		t.Fatalf("set: %+v", v2)
	}
	app := v2.Services[MigratedServiceName]
	if app.Image != "img" || !app.TTY || !app.ReadOnlyRoot || !app.EphemeralRoot || app.RegistryCredentialID != "cred" ||
		!reflect.DeepEqual(app.Secrets, []string{"*"}) || app.Ports[0].HostPort != 0 {
		t.Fatalf("service: %+v", app)
	}
	if !reflect.DeepEqual(app.Volumes, []ServiceVolume{{Name: "a", Destination: "/a"}, {Name: "b", Destination: "/b", ReadOnly: true}}) {
		t.Fatalf("attachments: %+v", app.Volumes)
	}
	if v2.Volumes["a"].Source != "/s" || !reflect.DeepEqual(v2.Volumes["b"].Options, []string{"ro"}) {
		t.Fatalf("set volumes: %+v", v2.Volumes)
	}
	o := v2.Options
	if !o.HostResolv || !o.HostHosts || !o.IsolateDevices || !o.ExposeDBus || !o.DisableHostBluetooth || o.ImageCleaning.RetentionCount != 4 {
		t.Fatalf("options: %+v", o)
	}
	v2, _ = MigrateSpecV1(&SpecV1{Image: "i", EdgeWire: &EdgeWireConfiguration{Services: []containerEdge{{Name: "web", Protocol: "tcp", Port: 80}}}})
	if v2.EdgeWire.Services[0].Service != MigratedServiceName || v2.EffectiveNetworkMode() != "bridge" {
		t.Fatalf("edgewire/network: %+v %s", v2.EdgeWire, v2.EffectiveNetworkMode())
	}
}

func TestDefaultConfigurationSpec_OneServiceHostNetwork(t *testing.T) {
	d := GetDefaultConfigurationSpec()
	if d.Version != 2 || len(d.Services) != 1 || d.EffectiveNetworkMode() != "host" {
		t.Fatalf("default: %+v", d)
	}
	back, ok := LegacyFromV2(d)
	if !ok || !reflect.DeepEqual(back, DefaultSpecV1()) {
		t.Fatalf("default does not render as before: %v", LegacyBlockers(d))
	}
}

func TestLegacyFromV2_Blockers(t *testing.T) {
	base := func() *ConfigurationSpec {
		return &ConfigurationSpec{Version: 2, Services: map[string]Service{"web": {Image: "i", Secrets: []string{"*"}}}}
	}
	if _, ok := LegacyFromV2(base()); !ok {
		t.Fatalf("single service with secrets * must be expressible: %v", LegacyBlockers(base()))
	}
	cases := map[string]func(*ConfigurationSpec){
		"two services": func(s *ConfigurationSpec) { s.Services["db"] = Service{Image: "pg", Secrets: []string{"*"}} },
		"restart no":   func(s *ConfigurationSpec) { svc := s.Services["web"]; svc.Restart = "no"; s.Services["web"] = svc },
		"memory": func(s *ConfigurationSpec) {
			svc := s.Services["web"]
			svc.Resources = &ServiceResources{Memory: "64Mi"}
			s.Services["web"] = svc
		},
		"healthcheck": func(s *ConfigurationSpec) {
			svc := s.Services["web"]
			svc.Healthcheck = &ServiceHealthcheck{Test: []string{"CMD", "x"}}
			s.Services["web"] = svc
		},
		"secrets subset": func(s *ConfigurationSpec) {
			svc := s.Services["web"]
			svc.Secrets = []string{"/a"}
			s.Services["web"] = svc
		},
		"secrets none": func(s *ConfigurationSpec) { svc := s.Services["web"]; svc.Secrets = nil; s.Services["web"] = svc },
		"host port": func(s *ConfigurationSpec) {
			svc := s.Services["web"]
			svc.Ports = []ServicePort{{Port: 80, HostPort: 8080}}
			s.Services["web"] = svc
		},
		"unattached volume": func(s *ConfigurationSpec) { s.Volumes = map[string]SetVolume{"data": {}} },
		"backup": func(s *ConfigurationSpec) {
			s.Volumes = map[string]SetVolume{"data": {Backup: &VolumeBackup{Enabled: true}}}
			svc := s.Services["web"]
			svc.Volumes = []ServiceVolume{{Name: "data", Destination: "/d"}}
			s.Services["web"] = svc
		},
	}
	for name, mut := range cases {
		s := base()
		mut(s)
		if _, ok := LegacyFromV2(s); ok {
			t.Errorf("%s: want not expressible", name)
		}
		if err := RequireLegacyExpressible(s); err == nil {
			t.Errorf("%s: write gate accepted it", name)
		}
	}
	// A sole service not named app renders too; edgewire service is stripped.
	s := base()
	s.EdgeWire = &EdgeWireConfiguration{Services: []containerEdge{{Name: "http", Protocol: "tcp", Port: 80, Service: "web"}}}
	v1, ok := LegacyFromV2(s)
	if !ok || v1.EdgeWire.Services[0].Service != "" || v1.Image != "i" {
		t.Fatalf("sole service: %+v %v", v1, LegacyBlockers(s))
	}
}
