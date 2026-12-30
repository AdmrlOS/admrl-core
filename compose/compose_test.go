package compose

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

var updateComposeGolden = flag.Bool("update-compose-golden", false, "rewrite testdata/compose/<case>/*.golden.*")

// composeCaseMeta is the export identity of every corpus case.
func composeCaseMeta(name string, res *ComposeResult) ComposeExportMeta {
	n := res.Name
	if n == "" {
		n = name
	}
	return ComposeExportMeta{ID: "00000000-0000-4000-8000-00000000c0de", Name: n, Version: 1}
}

type composeCaseIssues struct {
	Import struct {
		Warnings []ComposeIssue `json:"warnings"`
		Errors   []ComposeIssue `json:"errors"`
	} `json:"import"`
	Export struct {
		Warnings []ComposeIssue `json:"warnings"`
	} `json:"export"`
}

func golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *updateComposeGolden {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) // #nosec G304 -- test fixture path
	if err != nil {
		t.Fatalf("%v (run with -update-compose-golden)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("golden mismatch for %s (run with -update-compose-golden):\n%s", path, got)
	}
}

// loadComposeCase translates testdata/compose/<name>/input.yaml with the
// case's options.json.
func loadComposeCase(t *testing.T, name string) *ComposeResult {
	t.Helper()
	dir := filepath.Join("testdata", "compose", name)
	src, err := os.ReadFile(filepath.Join(dir, "input.yaml")) // #nosec G304 -- test fixture path
	if err != nil {
		t.Fatal(err)
	}
	var opts ComposeImportOptions
	if b, err := os.ReadFile(filepath.Join(dir, "options.json")); err == nil { // #nosec G304 -- test fixture path
		if err := json.Unmarshal(b, &opts); err != nil {
			t.Fatal(err)
		}
	}
	return ComposeToSpecWith(src, opts)
}

// The golden corpus (section 8): per case the import result (spec and
// issues) and the canonical export are pinned, and every successful case
// satisfies the round-trip invariants.
func TestComposeCorpus(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("testdata", "compose", "*", "input.yaml"))
	if err != nil || len(dirs) < 15 {
		t.Fatalf("compose corpus missing: %v %d", err, len(dirs))
	}
	for _, in := range dirs {
		dir := filepath.Dir(in)
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			res := loadComposeCase(t, name)
			var iss composeCaseIssues
			iss.Import.Warnings, iss.Import.Errors = res.Warnings, res.Errors
			iss.Export.Warnings = []ComposeIssue{}
			var export []byte
			if res.OK() {
				spec, err := json.MarshalIndent(res.Spec, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				golden(t, filepath.Join(dir, "spec.golden.json"), append(spec, '\n'))
				var w []ComposeIssue
				export, w, err = SpecToCompose(res.Spec, composeCaseMeta(name, res))
				if err != nil {
					t.Fatalf("export: %v", err)
				}
				iss.Export.Warnings = w
				golden(t, filepath.Join(dir, "export.golden.yaml"), export)

				// The result round-trips through the strict API decoder.
				var back ConfigurationSpec
				if err := json.Unmarshal(spec, &back); err != nil {
					t.Fatalf("strict decode: %v", err)
				}
				if err := back.Validate(); err != nil {
					t.Fatalf("validate: %v", err)
				}
				// Invariants 1-4.
				re := ComposeToSpec(export)
				if !re.OK() || len(re.Warnings) != 0 {
					t.Fatalf("export does not import cleanly: %+v %+v", re.Errors, re.Warnings)
				}
				again, _, _ := SpecToCompose(re.Spec, composeCaseMeta(name, res))
				if !bytes.Equal(again, export) {
					t.Fatalf("export not byte-stable:\n%s", again)
				}
				if !reflect.DeepEqual(Canonical(re.Spec), Canonical(res.Spec)) {
					t.Fatal("Canonical(import(export(import(c)))) != Canonical(import(c))")
				}
			}
			b, _ := json.MarshalIndent(iss, "", "  ")
			golden(t, filepath.Join(dir, "issues.golden.json"), append(b, '\n'))
		})
	}
}

// Expected issues per case (section 8 table), asserted explicitly so a
// careless -update cannot hide a regression. Each entry is "path" or
// "path~substring".
func TestComposeCorpusExpectations(t *testing.T) {
	cases := map[string]struct {
		warnings, errors, exportWarnings []string
	}{
		"web_db_redis": {
			warnings:       []string{"services.app.restart~unless-stopped", "services.db.restart~unless-stopped", "services.redis.restart~unless-stopped"},
			exportWarnings: []string{"services.db.environment.POSTGRES_PASSWORD"},
		},
		"home_assistant": {
			warnings: []string{"services.homeassistant.volumes[0]~named volume config", "services.homeassistant.volumes[1]~TZ", "services.homeassistant.volumes[2]~exposeDBus", "services.homeassistant.container_name", "services.homeassistant.restart~unless-stopped"},
		},
		"frigate": {
			warnings:       []string{"services.frigate.volumes[1]~named volume config", "services.frigate.volumes[2]~named volume storage", "services.frigate.volumes[0]~TZ"},
			exportWarnings: []string{"services.frigate.environment.FRIGATE_RTSP_PASSWORD"},
		},
		"mosquitto": {
			warnings: []string{"services.mosquitto.volumes[0]~not uploaded", "services.mosquitto.volumes[1]~not uploaded", "services.mosquitto.volumes[2]~not uploaded"},
		},
		"mosquitto_file": {
			warnings: []string{"services.broker.volumes[0]~created empty"},
		},
		"host_access":                {},
		"node_red":                   {},
		"grafana_prometheus":         {warnings: []string{"services.prometheus.volumes[0]~config prometheus.yml was created empty"}, exportWarnings: []string{"services.grafana.environment.GF_SECURITY_ADMIN_PASSWORD"}},
		"node_exporter_negative":     {errors: []string{"services.node-exporter.pid", "services.node-exporter.volumes[0]~host paths", "services.node-exporter.volumes[1]~host paths"}},
		"profiles":                   {warnings: []string{"services.debug~not requested"}},
		"env_file":                   {errors: []string{"services.web.env_file~inline"}},
		"extends":                    {errors: []string{"services.web.extends~--resolve", "include~--resolve"}},
		"build_with_image":           {warnings: []string{"services.web.build~ignored"}, errors: []string{"services.app.build", "services.app.image~required"}},
		"anchors_x_keys":             {warnings: []string{"x-*~x-common", "services.a.x-*~x-owner"}},
		"yaml11_scalars":             {},
		"units":                      {},
		"admrl_full":                 {},
		"pre_admiral_systemd":        {},
		"ros2_shared_memory":         {},
		"handheld_wifi":              {},
		"robot_update_hold":          {},
		"systemd_read_only_negative": {errors: []string{"services.root.x-admrl.systemd~writable root"}},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			res := loadComposeCase(t, name)
			check := func(kind string, list []ComposeIssue, wants []string) {
				for _, w := range wants {
					p, sub, _ := strings.Cut(w, "~")
					found := false
					for _, i := range list {
						if i.Path == p && strings.Contains(i.Message, sub) {
							found = true
						}
					}
					if !found {
						t.Errorf("missing %s %q in %+v", kind, w, list)
					}
				}
			}
			check("warning", res.Warnings, want.warnings)
			check("error", res.Errors, want.errors)
			if len(want.errors) == 0 {
				if !res.OK() {
					t.Fatalf("errors: %+v", res.Errors)
				}
				_, w, err := SpecToCompose(res.Spec, composeCaseMeta(name, res))
				if err != nil {
					t.Fatal(err)
				}
				check("export warning", w, want.exportWarnings)
			}
			if name == "admrl_full" || name == "host_access" || name == "node_red" || name == "units" || name == "yaml11_scalars" || name == "pre_admiral_systemd" || name == "ros2_shared_memory" || name == "handheld_wifi" || name == "robot_update_hold" {
				// Only the restart-default-free and fully explicit files
				// import without any warning.
				if len(res.Warnings) != 0 {
					t.Fatalf("%s: unexpected warnings %+v", name, res.Warnings)
				}
			}
		})
	}
}

// Mapping decisions asserted on the corpus.
func TestComposeCorpusMappings(t *testing.T) {
	ha := loadComposeCase(t, "home_assistant").Spec
	if ha.EffectiveNetworkMode() != "host" || !ha.Options.ExposeDBus || !ha.Services["homeassistant"].Privileged {
		t.Fatalf("home assistant: %+v", ha)
	}
	fr := loadComposeCase(t, "frigate").Spec.Services["frigate"]
	if fr.ShmSize != "512Mi" || fr.StopGracePeriod != "30s" || len(fr.Devices) != 2 || fr.Devices[1].Source != "/dev/apex_0" {
		t.Fatalf("frigate: %+v", fr)
	}
	mq := loadComposeCase(t, "mosquitto_file").Spec
	b := mq.Services["broker"]
	if c, ok := mq.Configs["mosquitto.conf"]; !ok || c.Content != "" || len(b.Configs) != 3 {
		t.Fatalf("mosquitto file: %+v %+v", mq.Configs, b.Configs)
	}
	if b.Configs[0].Target != "/acl" || b.Configs[2].Mode != 0o440 || *b.Configs[2].UID != 1883 {
		t.Fatalf("config mounts: %+v", b.Configs)
	}
	gp := loadComposeCase(t, "grafana_prometheus").Spec
	if gp.Services["grafana"].User != "472" || len(gp.Services["prometheus"].Args) != 2 || len(gp.Services["prometheus"].Command) != 0 {
		t.Fatalf("grafana/prometheus: %+v", gp.Services)
	}
	rs := loadComposeCase(t, "ros2_shared_memory").Spec
	if rs.EffectiveNetworkMode() != "host" || rs.Services["camera"].IPC != "shareable" || rs.Services["camera"].ShmSize != "1Gi" ||
		rs.Services["perception"].IPC != "service:camera" || rs.Services["telemetry"].IPC != "" {
		t.Fatalf("ros2 shared memory: %+v", rs.Services)
	}
	nr := loadComposeCase(t, "node_red").Spec.Services["node-red"]
	if nr.ProcessDefaults != container.ProcessDefaultsImage || nr.Restart != "always" {
		t.Fatalf("node-red (D2): %+v", nr)
	}
	u := loadComposeCase(t, "units").Spec.Services
	if u["web"].Resources.Memory != "1Gi" || u["web"].ShmSize != "512Mi" || u["web"].Resources.CPUs != "1.5" ||
		u["web"].Resources.MemoryReservation != "128Mi" || u["web"].Resources.Pids != 200 ||
		u["db"].Resources.Memory != "2Gi" || u["db"].Resources.MemoryReservation != "512Mi" || u["db"].Resources.CPUs != "0.25" {
		t.Fatalf("units (D5 binary): %+v %+v", u["web"].Resources, u["db"].Resources)
	}
	y := loadComposeCase(t, "yaml11_scalars").Spec.Services["web"]
	if y.Restart != "no" || y.Environment["FLAG"] != "on" || y.Environment["ANSWER"] != "no" || y.Environment["COUNT"] != "1000" ||
		y.Environment["TIME"] != "12:30" || y.Labels["flag"] != "off" {
		t.Fatalf("yaml 1.1 scalars: %+v %+v", y.Environment, y.Labels)
	}
	p := loadComposeCase(t, "profiles").Spec
	if _, ok := p.Services["metrics"]; !ok || len(p.Services) != 2 {
		t.Fatalf("profiles (D15): %v", p.ServiceNames())
	}
	a := loadComposeCase(t, "anchors_x_keys").Spec.Services
	if a["b"].Environment["LOG_LEVEL"] != "info" || a["a"].Restart != "always" {
		t.Fatalf("anchors: %+v", a)
	}
	pa := loadComposeCase(t, "pre_admiral_systemd").Spec
	if svc := pa.Services["pre-admiral"]; !svc.Systemd || svc.ProcessDefaults != container.ProcessDefaultsRoot || pa.EffectiveNetworkMode() != "host" || svc.StopGracePeriod != "90s" {
		t.Fatalf("pre-admiral systemd: %+v", pa)
	}
	if set, err := pa.WireSet(); err != nil || !set.Services[0].Systemd {
		t.Fatalf("pre-admiral wire: %+v %v", set, err)
	}
	full := loadComposeCase(t, "admrl_full").Spec
	w := full.Services["web"]
	if full.DesiredState != DesiredStateStopped || full.EdgeWire == nil || !w.TTY || !w.EphemeralRoot || w.RegistryCredentialID != "cred-1" ||
		w.ProcessDefaults != "root" || full.Services["db"].Healthcheck.OnUnhealthy != "none" || full.Services["db"].RestartMaxAttempts != 3 ||
		!full.Volumes["data"].Backup.Enabled || full.Configs["app.conf"].Content != "listen = 8080\ncost = $5\n" || w.Environment["PRICE"] != "$5" {
		t.Fatalf("admrl_full: %+v", full)
	}
	var gpio Mount
	for _, m := range w.Mounts {
		if m.Destination == "/dev/gpiochip0" {
			gpio = m
		}
	}
	if !reflect.DeepEqual(gpio.Options, []string{"rbind", "rw"}) {
		t.Fatalf("mountOptions: %+v", w.Mounts)
	}
}

// Decisions D1-D4, D11 on small inputs.
func TestComposeDecisions(t *testing.T) {
	res := ComposeToSpec([]byte(`
services:
  a:
    image: x.example.test/a:1
    command: ["--serve"]
    tty: true
    stdin_open: true
    healthcheck:
      test: curl -f localhost
      interval: 2s
  b:
    image: x.example.test/b:1
    entrypoint: /bin/b
    command: run
    restart: "on-failure:4"
    healthcheck:
      test: [CMD, "true"]
      interval: 10s
      timeout: 1m
`))
	if !res.OK() {
		t.Fatal(res.Errors)
	}
	a, b := res.Spec.Services["a"], res.Spec.Services["b"]
	if !reflect.DeepEqual(a.Args, []string{"--serve"}) || len(a.Command) != 0 || a.TTY {
		t.Fatalf("D1/D3: %+v", a)
	}
	if !reflect.DeepEqual(b.Command, []string{"/bin/b", "run"}) || len(b.Args) != 0 || b.Restart != "on-failure" || b.RestartMaxAttempts != 4 {
		t.Fatalf("D1 entrypoint/restart: %+v", b)
	}
	if a.ProcessDefaults != container.ProcessDefaultsImage || a.Restart != "always" {
		t.Fatalf("D2/D4: %+v", a)
	}
	if a.Healthcheck.Interval != "5s" || a.Healthcheck.Timeout != "5s" || a.Healthcheck.Retries != 3 || b.Healthcheck.Timeout != "10s" {
		t.Fatalf("D11: %+v %+v", a.Healthcheck, b.Healthcheck)
	}
	for _, p := range []string{"services.a.tty", "services.a.stdin_open", "services.a.restart", "services.a.healthcheck.interval", "services.b.healthcheck.timeout"} {
		if !hasIssue(res.Warnings, p) {
			t.Errorf("missing warning %s in %+v", p, res.Warnings)
		}
	}
}

func TestComposeXAdmrlRules(t *testing.T) {
	base := "services:\n  web:\n    image: x.example.test/web:1\n    restart: always\n"
	for _, c := range []struct{ name, yaml, path, mention string }{
		{"missing version", "x-admrl: {}\n" + base, "x-admrl.version", "required"},
		{"newer version", "x-admrl: {version: 2}\n" + base, "x-admrl.version", "newer Admiral"},
		{"unknown key", "x-admrl: {version: 1, frob: 1}\n" + base, "x-admrl.frob", "unknown"},
		{"unknown option", "x-admrl: {version: 1, options: {hostResolvX: true}}\n" + base, "x-admrl.hostResolvX", "unknown"},
		{"wrong type", "x-admrl: {version: 1, options: {hostResolv: 3}}\n" + base, "x-admrl.options.hostResolv", "bool"},
		{"service unknown key", base + "    x-admrl: {nope: true}\n", "services.web.x-admrl.nope", "unknown"},
		{"service secrets", base + "    x-admrl: {secrets: some}\n", "services.web.x-admrl.secrets", "all"},
		{"mount options target", base + "    x-admrl: {mountOptions: {/dev/x: [rbind]}}\n", "services.web.x-admrl.mountOptions./dev/x", "no bind mount"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := ComposeToSpec([]byte(c.yaml))
			for _, e := range res.Errors {
				if e.Path == c.path && strings.Contains(e.Message, c.mention) {
					return
				}
			}
			t.Fatalf("no error at %q mentioning %q: %+v", c.path, c.mention, res.Errors)
		})
	}
}

func TestComposeHostNetwork(t *testing.T) {
	res := ComposeToSpec([]byte(`
services:
  a:
    image: x.example.test/a:1
    network_mode: host
  b:
    image: x.example.test/b:1
`))
	if !res.OK() || res.Spec.EffectiveNetworkMode() != "host" {
		t.Fatalf("%+v", res)
	}
	if !hasIssue(res.Warnings, "services.a.network_mode") || !hasIssue(res.Warnings, "services.b") {
		t.Fatalf("warnings: %+v", res.Warnings)
	}
}

// Every rejected key is a hard error at its compose path naming the key; a
// result with errors carries no spec.
func TestComposeRejections(t *testing.T) {
	base := "services:\n  web:\n    image: x.example.test/web:1\n"
	cases := []struct {
		name, yaml, path, mention string
	}{
		{"build without image", "services:\n  web:\n    build: .\n", "services.web.build", "build"},
		{"extends", base + "    extends: {service: base}\n", "services.web.extends", "extends"},
		{"configs undefined", base + "    configs: [app]\n", "services.web.configs[0]", "not defined"},
		{"configs top external", base + "configs:\n  app: {external: true}\n", "configs.app.external", "not supported"},
		{"cdi device", base + "    devices: [\"nvidia.com/gpu=all\"]\n", "services.web.devices[0]", "CDI"},
		{"unknown cap", base + "    cap_add: [FROB]\n", "services.web.cap_add[0]", "unknown capability"},
		{"pid", base + "    pid: host\n", "services.web.pid", "pid"},
		{"ipc", base + "    ipc: host\n", "services.web.ipc", "ipc"},
		{"ipc container", base + "    ipc: container:abc\n", "services.web.ipc", "never shared"},
		{"ipc none", base + "    ipc: none\n", "services.web.ipc", "shareable"},
		{"ipc unknown service", base + "    ipc: service:camera\n", "services", "camera"},
		{"ipc joiner shm_size", "services:\n  a:\n    image: x.example.test/a:1\n  b:\n    image: x.example.test/b:1\n    ipc: service:a\n    shm_size: 64m\n", "services", `set it on "a"`},
		{"links", base + "    links: [db]\n", "services.web.links", "links"},
		{"scale", base + "    scale: 2\n", "services.web.scale", "scale"},
		{"userns_mode", base + "    userns_mode: host\n", "services.web.userns_mode", "userns_mode"},
		{"cpu_shares", base + "    cpu_shares: 512\n", "services.web.cpu_shares", "cpu_shares"},
		{"deploy replicas", base + "    deploy: {replicas: 3}\n", "services.web.deploy.replicas", "deploy.replicas"},
		{"deploy placement", base + "    deploy: {placement: {constraints: [x]}}\n", "services.web.deploy.placement", "placement"},
		{"deploy global", base + "    deploy: {mode: global}\n", "services.web.deploy.mode", "global"},
		{"security_opt", base + "    security_opt: [\"seccomp:unconfined\"]\n", "services.web.security_opt[0]", "seccomp"},
		{"bind mount absolute", base + "    volumes: [\"/srv/data:/data:ro\"]\n", "services.web.volumes[0]", "host paths"},
		{"docker sock", base + "    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n", "services.web.volumes[0]", "host paths"},
		{"anonymous volume", base + "    volumes: [\"/data\"]\n", "services.web.volumes[0]", "anonymous"},
		{"undeclared volume", base + "    volumes: [\"data:/data\"]\n", "services.web.volumes[0]", "top-level volumes"},
		{"external volume", base + "volumes:\n  v: {external: true}\n", "volumes.v.external", "external"},
		{"host ip short", base + "    ports: [\"127.0.0.1:80:8080\"]\n", "services.web.ports[0]", "host IP"},
		{"host ip long", base + "    ports: [{target: 80, host_ip: 127.0.0.1}]\n", "services.web.ports[0].host_ip", "host IP"},
		{"port range", base + "    ports: [\"8000-8010:8000-8010\"]\n", "services.web.ports[0]", "ranges"},
		{"env_file", base + "    env_file: .env\n", "services.web.env_file", "inline"},
		{"env without value", base + "    environment: [TOKEN]\n", "services.web.environment[0]", "TOKEN"},
		{"unresolved variable", base + "    environment: {TOKEN: \"${TOKEN}\"}\n", "services.web.environment.TOKEN", "TOKEN"},
		{"completed needs non-always target", "services:\n  web:\n    image: x.example.test/web:1\n    depends_on:\n      migrate: {condition: service_completed_successfully}\n  migrate:\n    image: x.example.test/m:1\n", "services", "service_completed_successfully"},
		{"network_mode none", base + "    network_mode: none\n", "services.web.network_mode", "none"},
		{"fixed address", base + "    networks: {default: {ipv4_address: 10.0.0.2}}\n", "services.web.networks.default.ipv4_address", "fixed"},
		{"working_dir relative", base + "    working_dir: app\n", "services", "workingDir"},
		{"unknown key", base + "    frobnicate: 1\n", "services.web.frobnicate", "frobnicate"},
		{"include", base + "include: [other.yaml]\n", "include", "include"},
		{"unknown top-level", base + "frob: 1\n", "frob", "frob"},
		{"no image", "services:\n  web:\n    restart: always\n", "services.web.image", "required"},
		{"bad service name", "services:\n  Web:\n    image: x.example.test/web:1\n", "services.Web", "Web"},
		{"reserved service name", "services:\n  exec:\n    image: x.example.test/web:1\n", "services.exec", "exec"},
		{"undefined secret", base + "    secrets: [token]\n", "services.web.secrets[0]", "token"},
		{"no services", "volumes: {}\n", "services", "at least one"},
		{"two documents", base + "---\n" + base, "", "exactly one"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := ComposeToSpec([]byte(c.yaml))
			if res.OK() || res.Spec != nil {
				t.Fatalf("expected an error, got %+v", res)
			}
			for _, e := range res.Errors {
				if e.Path == c.path && strings.Contains(e.Message, c.mention) {
					return
				}
			}
			t.Fatalf("no error at %q mentioning %q: %+v", c.path, c.mention, res.Errors)
		})
	}
}

func TestComposeAcceptedForms(t *testing.T) {
	res := ComposeToSpec([]byte(`
services:
  web:
    image: x.example.test/web:1
    restart: no
    environment:
      MODE: ${MODE-prod}
    healthcheck:
      test: ["NONE"]
    scale: 1
    security_opt: ["no-new-privileges:true"]
  job:
    image: x.example.test/job:1
    restart: on-failure
    healthcheck:
      disable: true
    env_file: []
`))
	if !res.OK() {
		t.Fatalf("%+v", res.Errors)
	}
	web := res.Spec.Services["web"]
	if web.Restart != "no" || web.Environment["MODE"] != "prod" || web.Healthcheck != nil || res.Spec.Services["job"].Healthcheck != nil {
		t.Fatalf("%+v", res.Spec)
	}
	if !hasIssue(res.Warnings, "services.job.env_file") || hasIssue(res.Warnings, "services.web.security_opt[0]") {
		t.Fatalf("warnings: %+v", res.Warnings)
	}
}

// The option used to be accepted and dropped with a note that it was always on,
// which it was not.
func TestComposeNoNewPrivileges(t *testing.T) {
	for opt, want := range map[string]bool{
		"no-new-privileges": true, "no-new-privileges:true": true, "no-new-privileges=true": true, "no-new-privileges:false": false,
	} {
		res := ComposeToSpec([]byte("services:\n  web:\n    image: x.example.test/web:1\n    security_opt: [\"" + opt + "\"]\n"))
		if !res.OK() || res.Spec.Services["web"].NoNewPrivileges != want {
			t.Fatalf("%s: %+v", opt, res)
		}
		out, _, err := SpecToCompose(res.Spec, ComposeExportMeta{})
		if err != nil || bytes.Contains(out, []byte("no-new-privileges:true")) != want {
			t.Fatalf("%s: export %v\n%s", opt, err, out)
		}
	}
	if ComposeToSpec([]byte("services:\n  web:\n    image: x.example.test/web:1\n    security_opt: [\"seccomp:unconfined\"]\n")).OK() {
		t.Fatal("another security_opt was accepted")
	}
}

func TestComposeLimits(t *testing.T) {
	if r := ComposeToSpec(bytes.Repeat([]byte("#"), MaxComposeBytes+1)); r.OK() {
		t.Fatal("oversized file accepted")
	}
	if r := ComposeToSpec([]byte("  \n")); r.OK() {
		t.Fatal("empty file accepted")
	}
	if r := ComposeToSpec([]byte("services: [\n")); r.OK() || r.Errors[0].Path != "" {
		t.Fatalf("malformed YAML: %+v", r.Errors)
	}
	// Alias expansion bombs are refused by the YAML decoder.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]\nservices: *g\n"
	if r := ComposeToSpec([]byte(bomb)); r.OK() {
		t.Fatal("alias bomb accepted")
	}
}

func TestSplitWords(t *testing.T) {
	for in, want := range map[string]string{
		`a b  c`:               "a|b|c",
		`sh -c "echo 'hi' $x"`: `sh|-c|echo 'hi' $x`,
		`a\ b 'c d' ""`:        "a b|c d|",
	} {
		got, err := splitWords(in)
		if err != nil || strings.Join(got, "|") != want {
			t.Fatalf("%q: %q %v", in, got, err)
		}
	}
	if _, err := splitWords(`"open`); err == nil {
		t.Fatal("unterminated quote")
	}
}

func TestComposeQuantities(t *testing.T) {
	for in, want := range map[string]int64{"1G": 1 << 30, "1g": 1 << 30, "512mb": 512 << 20, "512M": 512 << 20, "1024": 1024, "64k": 64 << 10, "1.5g": 3 << 29, "2Gi": 2 << 30, "100b": 100} {
		got, err := ParseComposeQuantity(in)
		if err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for n, want := range map[int64]string{1 << 30: "1Gi", 512 << 20: "512Mi", 1536 << 20: "1536Mi", 1000: "1000", 64 << 10: "64Ki"} {
		if got := FormatQuantity(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
	for in, want := range map[string]string{"1.5": "1.5", "2.000": "2", ".25": "0.25", "0.001": "0.001"} {
		m, err := ParseCPUs(in)
		if err != nil || FormatMilliCPUs(m) != want {
			t.Errorf("cpus %s: %d %v", in, m, err)
		}
	}
	if _, err := ParseCPUs("0.0001"); err == nil {
		t.Error("4 decimals accepted")
	}
}

// Update carry-over (D8): hand-written files keep the Admiral-only fields of
// the base version and list them; files with x-admrl are a full replace.
func TestComposeCarryOver(t *testing.T) {
	base := &ConfigurationSpec{Version: 2, DesiredState: DesiredStateStopped, Services: map[string]Service{
		"web": {Image: "x/web:1", RegistryCredentialID: "cred", Secrets: []string{SecretsAll}, TTY: true, EphemeralRoot: true,
			Healthcheck: &ServiceHealthcheck{Test: []string{"CMD", "true"}, OnUnhealthy: "none"}},
		"db": {Image: "x/db:1"},
	}, EdgeWire: &EdgeWireConfiguration{Services: []container.EdgeWireService{{Name: "ui", Protocol: "tcp", Port: 80, Service: "web"}}},
		Options: SetOptions{HostResolv: true}, Volumes: map[string]SetVolume{"data": {Backup: &VolumeBackup{Enabled: true}}}}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	src := []byte("services:\n  web:\n    image: x/web:2\n    restart: always\n    healthcheck: {test: [CMD, \"true\"]}\n    volumes: [data:/d]\n  db:\n    image: x/db:2\n    restart: always\nvolumes:\n  data: {}\n")
	res := ComposeToSpec(src)
	ApplyComposeCarryOver(res, base, 7)
	if !res.OK() {
		t.Fatal(res.Errors)
	}
	var paths []string
	for _, c := range res.CarriedOver {
		if c.From != "version 7" {
			t.Fatalf("from: %+v", c)
		}
		paths = append(paths, c.Path)
	}
	sort.Strings(paths)
	want := []string{"services.db.x-admrl.processDefaults", "services.web.x-admrl.ephemeralRoot", "services.web.x-admrl.onUnhealthy",
		"services.web.x-admrl.processDefaults", "services.web.x-admrl.registryCredentialId", "services.web.x-admrl.secrets",
		"services.web.x-admrl.tty", "volumes.data.x-admrl", "x-admrl.desiredState", "x-admrl.edgewire", "x-admrl.options"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("carried %v", paths)
	}
	w := res.Spec.Services["web"]
	if w.RegistryCredentialID != "cred" || !w.TTY || w.ProcessDefaults != "root" || res.Spec.DesiredState != DesiredStateStopped || !res.Spec.Options.HostResolv {
		t.Fatalf("%+v", res.Spec)
	}
	// Removing the EdgeWire target is an error.
	res = ComposeToSpec([]byte("services:\n  db:\n    image: x/db:2\n    restart: always\n"))
	ApplyComposeCarryOver(res, base, 7)
	if res.OK() || res.Spec != nil || !hasIssue(res.Errors, "x-admrl.edgewire.services[0].service") {
		t.Fatalf("removed target: %+v", res.Errors)
	}
	// x-admrl present: nothing is carried.
	res = ComposeToSpec(append([]byte("x-admrl: {version: 1}\n"), src...))
	ApplyComposeCarryOver(res, base, 7)
	if !res.OK() || len(res.CarriedOver) != 0 || res.Spec.Services["web"].RegistryCredentialID != "" {
		t.Fatalf("full replace: %+v", res)
	}
}

// Every stored version-1 configuration of the corpus migrates and exports
// without error (except legacy residue), byte-stable and round-tripping.
func TestComposeExportV1Corpus(t *testing.T) {
	for _, f := range []string{"spec_v1_export_staging.json", "spec_v1_corpus.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", f)) // #nosec G304 -- test fixture
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Cases []json.RawMessage `json:"cases"`
		}
		if err := json.Unmarshal(b, &doc); err != nil || len(doc.Cases) == 0 {
			t.Fatalf("%s: %v", f, err)
		}
		rows := doc.Cases
		exported, residue := 0, 0
		for i, raw := range rows {
			v1, ok := v1SpecOf(raw)
			if !ok {
				continue
			}
			v2, rep := MigrateSpecV1(v1)
			if rep.Err() != nil {
				continue
			}
			out, _, err := SpecToCompose(v2, ComposeExportMeta{Name: "row", Version: 1})
			if err != nil {
				if v2.HasLegacyResidue() {
					residue++
					continue
				}
				t.Fatalf("%s row %d: %v", f, i, err)
			}
			exported++
			res := ComposeToSpec(out)
			if !res.OK() || len(res.Warnings) != 0 {
				t.Fatalf("%s row %d: %+v %+v\n%s", f, i, res.Errors, res.Warnings, out)
			}
			again, _, _ := SpecToCompose(res.Spec, ComposeExportMeta{Name: "row", Version: 1})
			if !bytes.Equal(out, again) {
				t.Fatalf("%s row %d not byte-stable", f, i)
			}
			if !reflect.DeepEqual(Canonical(res.Spec), Canonical(v2)) {
				ja, _ := json.Marshal(Canonical(v2))
				jb, _ := json.Marshal(Canonical(res.Spec))
				t.Fatalf("%s row %d: canonical mismatch\n%s\n%s", f, i, ja, jb)
			}
		}
		if exported == 0 {
			t.Fatalf("%s: nothing exported", f)
		}
		t.Logf("%s: %d exported, %d legacy residue", f, exported, residue)
	}
}

// v1SpecOf decodes a corpus row: the spec itself or {spec: ...}.
func v1SpecOf(raw json.RawMessage) (*SpecV1, bool) {
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil {
		return nil, false
	}
	if s, ok := probe["spec"]; ok {
		raw = s
	}
	var v1 SpecV1
	if json.Unmarshal(raw, &v1) != nil || v1.Image == "" {
		return nil, false
	}
	return &v1, true
}

func hasIssue(list []ComposeIssue, p string) bool {
	for _, i := range list {
		if i.Path == p {
			return true
		}
	}
	return false
}
