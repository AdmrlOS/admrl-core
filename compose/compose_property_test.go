package compose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// Property tests of the compose round trip (specs/compose-roundtrip.md
// section 3 invariants, section 8): over generated valid specs,
//
//	P1 byte stability: export(import(export(s))) == export(s);
//	P2 semantic round trip: Canonical(import(export(s))) == Canonical(s);
//	P3 an export imports with zero warnings and zero errors;
//	and FuzzSpecToCompose: the output parses and has no unescaped $.

var tricky = []string{
	"plain", "yes", "no", "on", "off", "true", "null", "~", "0755", "1e3", "12:30", "2026-11-04",
	"a: b", "x #y", " lead", "trail ", "", "$HOME", "$$", "${X:-d}", "multi\nline", "tab\there",
	"*star", "&amp", "!bang", "|pipe", ">gt", "%pct", "@at", "`tick", "-dash", "[x]", "{y}", "a,b",
	"quote\"d", "back\\slash", "\u00e9t\u00e9", "0x1F", ".inf", "-1", "+1", "1_000",
}

type specGen struct{ r *rand.Rand }

func (g specGen) pick(xs []string) string { return xs[g.r.Intn(len(xs))] }
func (g specGen) chance(p float64) bool   { return g.r.Float64() < p }

func (g specGen) argv() []string {
	n := 1 + g.r.Intn(4)
	out := []string{"/bin/" + g.pick([]string{"sh", "app", "run"})}
	for i := 1; i < n; i++ {
		out = append(out, g.pick(tricky))
	}
	return out
}

func (g specGen) spec() *ConfigurationSpec {
	s := &ConfigurationSpec{Version: SpecVersion2, Services: map[string]Service{}}
	if g.chance(0.2) {
		s.DesiredState = DesiredStateStopped
	}
	host := g.chance(0.2)
	if host {
		s.Network = &SetNetwork{Mode: container.NetworkModeHost}
	} else if g.chance(0.5) {
		s.Network = &SetNetwork{Mode: container.NetworkModeBridge}
	}
	if g.chance(0.5) {
		s.Volumes = map[string]SetVolume{"data": {}, "logs": {}}
		if g.chance(0.4) {
			s.Volumes["data"] = SetVolume{Backup: &VolumeBackup{Enabled: g.chance(0.5)}, Options: []string{"rbind", "rw"}, Source: "/var/lib/x"}
		}
	}
	if g.chance(0.5) {
		s.Configs = map[string]SetConfig{
			"app.conf": {Content: g.pick([]string{"", "listener 1883\n", "a=$1\nb: ${X}\n", "no newline", "trail \n", "two\n\n", "  indented\n", "x\ty\n", "password=hunter2\n"})},
		}
	}
	o := &s.Options
	o.HostResolv, o.HostHosts, o.IsolateDevices = g.chance(0.5), g.chance(0.3), g.chance(0.3)
	o.ExposeDBus, o.DisableHostBluetooth = g.chance(0.2), g.chance(0.2)
	if g.chance(0.3) {
		o.ImageCleaning = &SetImageCleaning{Enabled: g.chance(0.5), RetentionCount: g.r.Intn(4), IntervalHours: g.r.Intn(3) * 12}
	}
	if g.chance(0.2) {
		o.Capabilities = []string{"CAP_CHOWN"}
	}
	names := []string{"api", "cache", "db", "web", "worker"}
	n := 1 + g.r.Intn(4)
	names = names[:n]
	nextPort := 1000
	usedAlias := map[string]bool{}
	ttyDone := false
	for i, name := range names {
		svc := Service{Image: "registry.example.test/" + name + ":" + fmt.Sprint(i+1)}
		switch g.r.Intn(3) {
		case 0:
			svc.Command = g.argv()
		case 1:
			svc.Args = g.argv()[1:]
			if len(svc.Args) == 0 {
				svc.Args = []string{"--flag"}
			}
		}
		if g.chance(0.6) {
			svc.Environment = map[string]string{}
			for j := 0; j < 1+g.r.Intn(4); j++ {
				svc.Environment[g.pick([]string{"A", "B_TOKEN", "MODE", "X1", "PATH_X"})] = g.pick(tricky)
			}
		}
		for j := 0; j < g.r.Intn(3); j++ {
			nextPort++
			p := ServicePort{Port: PortNumber(nextPort), Protocol: g.pick([]string{"tcp", "udp", ""})}
			if g.chance(0.5) {
				p.HostPort = PortNumber(nextPort + 20000)
			}
			svc.Ports = append(svc.Ports, p)
		}
		if s.Volumes != nil && g.chance(0.6) {
			svc.Volumes = append(svc.Volumes, ServiceVolume{Name: "data", Destination: "/data", ReadOnly: g.chance(0.3)})
		}
		if g.chance(0.5) {
			svc.Mounts = append(svc.Mounts, Mount{Type: "tmpfs", Source: "tmpfs", Destination: "/tmp", Options: g.pickOpts([][]string{nil, {"size=32m"}, {"size=1m", "mode=1777"}})})
		}
		if g.chance(0.4) {
			svc.Mounts = append([]Mount{{Type: "bind", Source: "/dev/ttyUSB0", Destination: "/dev/ttyUSB0", Options: g.pickOpts([][]string{{"rbind"}, {"rbind", "ro"}, {"ro", "rbind"}, nil, {"bind", "rw"}})}}, svc.Mounts...)
		}
		if g.chance(0.2) {
			// Nested destinations: order matters and must survive.
			svc.Mounts = append(svc.Mounts, Mount{Type: "tmpfs", Source: "tmpfs", Destination: "/run"},
				Mount{Type: "bind", Source: "/dev/gpiochip0", Destination: "/run/gpio", Options: []string{"rbind"}})
		}
		svc.Restart = g.pick([]string{"", "always", "on-failure", "no"})
		if svc.Restart == "on-failure" && g.chance(0.5) {
			svc.RestartMaxAttempts = 1 + g.r.Intn(5)
		}
		if g.chance(0.5) {
			iv := 5 + g.r.Intn(60)
			svc.Healthcheck = &ServiceHealthcheck{Interval: fmt.Sprintf("%ds", iv), Timeout: fmt.Sprintf("%ds", 1+g.r.Intn(iv)), Retries: g.r.Intn(6)}
			if g.chance(0.5) {
				svc.Healthcheck.Test = []string{container.HealthTestCmdShell, g.pick([]string{"pg_isready", "curl -f http://localhost/ || exit 1", "test -e $$x"})}
			} else {
				svc.Healthcheck.Test = append([]string{container.HealthTestCmd}, g.argv()...)
			}
			if g.chance(0.3) {
				svc.Healthcheck.StartPeriod = "20s"
			}
			if g.chance(0.3) {
				svc.Healthcheck.OnUnhealthy = g.pick([]string{container.OnUnhealthyNone, container.OnUnhealthyRestart})
			}
			if g.chance(0.2) {
				svc.Healthcheck.Interval, svc.Healthcheck.Timeout = "", ""
			}
		}
		for _, prev := range names[:i] {
			if !g.chance(0.4) {
				continue
			}
			if svc.DependsOn == nil {
				svc.DependsOn = map[string]ServiceDependency{}
			}
			ps := s.Services[prev]
			cond := g.pick([]string{"", container.DependencyStarted})
			if ps.Healthcheck != nil && g.chance(0.5) {
				cond = container.DependencyHealthy
			} else if (ps.Restart == "no" || ps.Restart == "on-failure") && g.chance(0.5) {
				cond = container.DependencyCompleted
			}
			svc.DependsOn[prev] = ServiceDependency{Condition: cond}
		}
		switch g.r.Intn(3) {
		case 0:
			svc.Secrets = []string{SecretsAll}
		case 1:
			svc.Secrets = []string{ComposeSecretsDir + "/" + name + ".env", "/etc/app/" + name + ".key"}
		}
		if !ttyDone && g.chance(0.2) {
			svc.TTY, ttyDone = true, true
		}
		svc.ReadOnlyRoot, svc.EphemeralRoot = g.chance(0.3), g.chance(0.3)
		if g.chance(0.3) {
			svc.RegistryCredentialID = "cred-" + name
		}
		if g.chance(0.5) {
			svc.Resources = &ServiceResources{}
			if g.chance(0.7) {
				svc.Resources.Memory = g.pick([]string{"512Mi", "1Gi", "512M", "100000000", "1536Mi", "65536Ki"})
			}
			if g.chance(0.5) {
				svc.Resources.CPUs = g.pick([]string{"1", "1.5", "0.25", "2.000", ".5"})
			}
			if g.chance(0.5) {
				svc.Resources.Pids = int64(10 + g.r.Intn(100))
			}
			if svc.Resources.Memory == "" && g.chance(0.5) {
				svc.Resources.MemoryReservation = "8Mi"
			}
		}
		if g.chance(0.3) {
			svc.User = g.pick([]string{"472", "1000:1000", "node", "app:staff"})
		}
		if g.chance(0.2) {
			svc.GroupAdd = []string{"dialout", "20"}
		}
		if g.chance(0.3) {
			svc.WorkingDir = "/usr/src/" + name
		}
		svc.ProcessDefaults = g.pick([]string{"", container.ProcessDefaultsRoot, container.ProcessDefaultsImage})
		if g.chance(0.2) {
			svc.Hostname = name + "-host"
		}
		if g.chance(0.2) {
			a := name + "-alias"
			if !usedAlias[a] {
				usedAlias[a] = true
				svc.Aliases = []string{a}
			}
		}
		if g.chance(0.2) {
			svc.ExtraHosts = []ServiceExtraHost{{Host: "printer.local", IP: "192.168.1.20"}, {Host: "gw", IP: container.ExtraHostGateway}, {Host: "v6", IP: "fe80::1"}}
		}
		if g.chance(0.2) {
			svc.DNS = &ServiceDNS{Servers: []string{"1.1.1.1", "9.9.9.9"}, Search: []string{"lan"}, Options: []string{"ndots:2", "edns0"}}
		}
		if g.chance(0.3) {
			svc.Labels = map[string]string{"com.example.team": g.pick(tricky), "tier": "1"}
		}
		svc.Privileged = g.chance(0.15)
		if g.chance(0.3) {
			svc.CapAdd = []string{"CAP_SYS_TIME", "CAP_NET_ADMIN"}
			if g.chance(0.5) {
				svc.CapDrop = []string{"CAP_MKNOD"}
			}
		}
		if g.chance(0.2) {
			svc.Devices = []ServiceDevice{{Source: "/dev/apex_0"}, {Source: "/dev/video0", Target: "/dev/video9", Permissions: "rw"}, {Source: "/dev/i2c-1", Permissions: "rwm"}}
		}
		if g.chance(0.2) {
			svc.Ulimits = map[string]ServiceUlimit{"nofile": {Soft: 1024, Hard: 4096}, "memlock": {Soft: -1, Hard: -1}}
		}
		if g.chance(0.2) {
			svc.Sysctls = map[string]string{"kernel.shmmax": "68719476736"}
			if !host {
				svc.Sysctls["net.core.somaxconn"] = "1024"
			}
		}
		if g.chance(0.2) {
			svc.ShmSize = g.pick([]string{"512Mi", "64M", "1Gi"})
		}
		if g.chance(0.2) {
			svc.StopSignal = g.pick([]string{"SIGINT", "SIGTERM", "SIGQUIT"})
		}
		if g.chance(0.2) {
			svc.StopGracePeriod = g.pick([]string{"30s", "1m", "10s"})
		}
		svc.Init = g.chance(0.2)
		if s.Configs != nil && (i == 0 || g.chance(0.4)) {
			c := ServiceConfig{Source: "app.conf", Target: "/etc/" + name + "/app.conf"}
			if g.chance(0.5) {
				c.Mode = uint32(g.pick2([]int{0o444, 0o440, 0o600, 0o755}))
				u, gg := 1883, 0
				c.UID, c.GID = &u, &gg
			}
			svc.Configs = append(svc.Configs, c)
		}
		s.Services[name] = svc
	}
	// Every config must be mounted somewhere (an unused config warns).
	if s.Configs != nil {
		used := false
		for _, svc := range s.Services {
			used = used || len(svc.Configs) > 0
		}
		if !used {
			s.Configs = nil
		}
	}
	if g.chance(0.3) {
		target := names[0]
		s.EdgeWire = &EdgeWireConfiguration{Services: []container.EdgeWireService{{Name: "ui", Protocol: "tcp", Port: 8080, Service: target}}}
	}
	if g.chance(0.15) {
		s.SignaturePolicy = &container.SignaturePolicy{Required: true, CosignKeys: []container.CosignKey{{Name: "release $key", PublicKey: testCosignPEM}}}
	}
	return s
}

func (g specGen) pickOpts(xs [][]string) []string {
	return append([]string(nil), xs[g.r.Intn(len(xs))]...)
}
func (g specGen) pick2(xs []int) int { return xs[g.r.Intn(len(xs))] }

var testCosignPEM = func() string {
	pub, _, err := ed25519.GenerateKey(rand.New(rand.NewSource(7))) // #nosec G404 -- test key
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}()

var propMeta = ComposeExportMeta{ID: "6f1c2e7a-0000-4000-8000-000000000001", Name: "prop", Version: 4}

// checkRoundTrip asserts P1-P3 for one valid spec.
func checkRoundTrip(t *testing.T, s *ConfigurationSpec) {
	t.Helper()
	out, _, err := SpecToCompose(s, propMeta)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	res := ComposeToSpec(out)
	if !res.OK() || len(res.Warnings) > 0 {
		t.Fatalf("P3: import of the export has issues: errors %+v warnings %+v\n%s", res.Errors, res.Warnings, out)
	}
	out2, _, err := SpecToCompose(res.Spec, propMeta)
	if err != nil || !bytes.Equal(out, out2) {
		t.Fatalf("P1: export not byte-stable (%v):\n%s\n----\n%s", err, out, out2)
	}
	a, b := Canonical(s), Canonical(res.Spec)
	if !reflect.DeepEqual(a, b) {
		ja, _ := json.MarshalIndent(a, "", " ")
		jb, _ := json.MarshalIndent(b, "", " ")
		t.Fatalf("P2: canonical mismatch\nexport:\n%s\nwant:\n%s\ngot:\n%s", out, ja, jb)
	}
}

func TestComposeRoundTripProperty(t *testing.T) {
	n := 10000
	if testing.Short() {
		n = 1000
	}
	r := rand.New(rand.NewSource(20261104)) // #nosec G404 -- deterministic test data
	g := specGen{r: r}
	valid := 0
	for i := 0; i < n; i++ {
		s := g.spec()
		if err := s.Validate(); err != nil {
			continue
		}
		valid++
		checkRoundTrip(t, s)
	}
	if valid < n*8/10 {
		t.Fatalf("generator too weak: %d of %d specs valid", valid, n)
	}
}

func FuzzSpecToCompose(f *testing.F) {
	for _, seed := range []int64{1, 2, 3, 42, 20261104} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seed int64) {
		s := specGen{r: rand.New(rand.NewSource(seed))}.spec() // #nosec G404 -- fuzz input
		if s.Validate() != nil {
			return
		}
		out, _, err := SpecToCompose(s, propMeta)
		if err != nil {
			t.Fatal(err)
		}
		// Every $ in the output is part of a $$ pair: nothing interpolates.
		if strings.Contains(strings.ReplaceAll(string(out), "$$", ""), "$") {
			t.Fatalf("unescaped $:\n%s", out)
		}
		checkRoundTrip(t, s)
	})
}

func FuzzComposeToSpec(f *testing.F) {
	for _, s := range []string{
		"services:\n  web:\n    image: x\n",
		"services:\n  a:\n    image: x\n    ports: [\"80:80\"]\n    volumes: [\"./c.conf:/c.conf\"]\n",
		"x-admrl: {version: 1}\nservices: {a: {image: x, x-admrl: {tty: true}}}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		res := ComposeToSpec(src)
		if res.OK() {
			if err := res.Spec.Validate(); err != nil {
				t.Fatalf("OK() but invalid: %v", err)
			}
		}
	})
}
