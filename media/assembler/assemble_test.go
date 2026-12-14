//go:build unix

package assembler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

// memRegistry is an in-memory registry: tags map to random images, pulls are
// by digest only (as the puller does), and every request's authenticator is
// recorded per registry host.
type memRegistry struct {
	tags  map[string]v1.Image
	byDig map[string]v1.Image
	pulls map[string]int
	auth  map[string]authn.Authenticator
}

func newMemRegistry(t *testing.T, refs ...string) *memRegistry {
	t.Helper()
	r := &memRegistry{tags: map[string]v1.Image{}, byDig: map[string]v1.Image{}, pulls: map[string]int{}, auth: map[string]authn.Authenticator{}}
	for _, ref := range refs {
		img, err := random.Image(2048, 2)
		if err != nil {
			t.Fatal(err)
		}
		r.tags[ref] = img
		d, _ := img.Digest()
		r.byDig[d.String()] = img
	}
	return r
}

func (r *memRegistry) alias(ref, to string) { r.tags[ref] = r.tags[to] }

func (r *memRegistry) Digest(_ context.Context, ref, _ string, a authn.Authenticator) (string, error) {
	img, ok := r.tags[ref]
	if !ok {
		return "", fmt.Errorf("MANIFEST_UNKNOWN: %s", ref)
	}
	p, _ := name.ParseReference(ref)
	r.auth[p.Context().RegistryStr()] = a
	d, _ := img.Digest()
	return d.String(), nil
}

func (r *memRegistry) Image(_ context.Context, ref, _ string, _ authn.Authenticator) (v1.Image, error) {
	d, err := name.NewDigest(ref)
	if err != nil {
		return nil, err
	}
	r.pulls[d.DigestStr()]++
	if img, ok := r.byDig[d.DigestStr()]; ok {
		return img, nil
	}
	return nil, errors.New("unknown digest")
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256Hex(data)
}

// standaloneISO builds a small installer-shaped ISO (isolinux, efiboot.img,
// assets/ with a baked agent).
func standaloneISO(t *testing.T, dst string) {
	t.Helper()
	boardsdktest.RequireTools(t, "xorriso", "mkfs.vfat")
	root := t.TempDir()
	for _, d := range []string{"isolinux", "boot/grub", "assets"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "isolinux", "isolinux.bin"), make([]byte, 2048), 0o644)
	efi := filepath.Join(root, "boot", "grub", "efiboot.img")
	os.WriteFile(efi, nil, 0o644)
	os.Truncate(efi, 2<<20)
	boardsdktest.Run(t, "mkfs.vfat", efi)
	os.WriteFile(filepath.Join(root, "assets", "admrl-0000-installer"), []byte("BSP-BAKED-AGENT"), 0o755)
	os.WriteFile(filepath.Join(root, "assets", "admrl-amd64-v00041"), []byte("OLD-AGENT"), 0o755)
	boardsdktest.Run(t, "xorriso", "-as", "mkisofs", "-r", "-J", "-volid", "ADMIRAL_ISO", "-o", dst, root)
}

// standaloneIn writes an IN dir: base media, agent and build.json.
func standaloneIn(t *testing.T, format string, mutate func(*standalone.BuildSpec)) (string, *standalone.BuildSpec) {
	t.Helper()
	in := t.TempDir()
	base := filepath.Join(in, "base."+format)
	if format == "img" {
		ti := boardsdktest.RealBase(t, "efi=16", "bootA=40", "bootB=40", "DATA=16", "MAIN=120")
		ti.Format(t, "efi", "mkfs.vfat", "-F", "16")
		data, err := os.ReadFile(ti.Path)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(base, data, 0o644)
	} else {
		standaloneISO(t, base)
	}
	os.WriteFile(filepath.Join(in, "agent"), []byte(boardsdktest.NewAgent), 0o755)
	spec := &standalone.BuildSpec{
		Version: standalone.SpecVersion, Board: "x86", Target: "x86", Architecture: "amd64", Format: format,
		BaseMedia:    standalone.File{Name: "base." + format, SHA256: fileSHA256(t, base)},
		Agent:        standalone.File{Name: "agent", SHA256: fileSHA256(t, filepath.Join(in, "agent"))},
		AgentVersion: "v00052.1",
		Seed: desired.Seed{Version: desired.SeedVersion, Compose: "name: shop\nservices:\n  api: {image: ghcr.io/acme/api:v1}\n", Bundle: desired.Bundle{Source: desired.SourceSeed, Services: &container.ServiceSet{Services: []container.Service{
			{Name: "api", Image: "ghcr.io/acme/api:v1"},
			{Name: "web", Image: "nginx:1.27"},
			{Name: "proxy", Image: "docker.io/library/nginx:1.27"},
		}}}},
		InstallPolicy: map[string]any{"version": 1, "fleet_id": "", "require_tpm": false},
		Output:        "admiral-x86-shop." + format,
	}
	if mutate != nil {
		mutate(spec)
	}
	data, _ := json.Marshal(spec)
	os.WriteFile(filepath.Join(in, "build.json"), data, 0o644)
	return in, spec
}

func shopRegistry(t *testing.T) *memRegistry {
	t.Helper()
	reg := newMemRegistry(t, "ghcr.io/acme/api:v1", "nginx:1.27")
	reg.alias("docker.io/library/nginx:1.27", "nginx:1.27")
	return reg
}

type progressLog []standalone.Progress

// runAssembleTestDeps runs RunAssemble with explicit seams and parses stderr.
func runAssembleTestDeps(t *testing.T, in, out, stdin string, deps Deps) (int, progressLog) {
	t.Helper()
	var stderr bytes.Buffer
	scratch := t.TempDir()
	code := RunAssemble(context.Background(), []string{"--spec", filepath.Join(in, "build.json"), "--out", out, "--scratch-dir", scratch}, strings.NewReader(stdin), &stderr, deps)
	var log progressLog
	for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
		var p standalone.Progress
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			t.Fatalf("stderr line %q is not Progress JSON: %v", line, err)
		}
		log = append(log, p)
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch not cleaned: %v", left)
	}
	return code, log
}

func runAssembleTest(t *testing.T, in, out string, stdin string, reg *memRegistry) (int, progressLog) {
	t.Helper()
	return runAssembleTestDeps(t, in, out, stdin, Deps{Registry: reg})
}

func (l progressLog) stages() string {
	var s []string
	for _, p := range l {
		if len(s) == 0 || s[len(s)-1] != p.Stage {
			s = append(s, p.Stage)
		}
	}
	return strings.Join(s, ",")
}

// assertStandalonePayload checks the provisioning files and the preload of
// standalone media: no token, no workload.json, compact policy, the agent
// injected as admrl-0000-installer, seed.json with filled archives, one tar
// per distinct digest.
func assertStandalonePayload(t *testing.T, files map[string]string, preload string, reg *memRegistry, endpoints bool) {
	t.Helper()
	if _, ok := files[media.TokenFileName]; ok {
		t.Fatal("standalone media carry a token")
	}
	if files["install-policy.json"] != `{"fleet_id":"","require_tpm":false,"version":1}`+"\n" {
		t.Fatalf("install-policy.json %q", files["install-policy.json"])
	}
	var agents []string
	for n := range files {
		if media.AgentRemovable(n) {
			agents = append(agents, n)
		}
	}
	if len(agents) != 1 || files["admrl-0000-installer"] != boardsdktest.NewAgent {
		t.Fatalf("agents %v, installer %q", agents, files["admrl-0000-installer"])
	}
	if cfg, ok := files["config.json"]; ok != endpoints || (ok && !strings.Contains(cfg, "/v1/device-auth/v2")) {
		t.Fatalf("config.json %v %q", ok, cfg)
	}
	raw, err := os.ReadFile(filepath.Join(preload, desired.SeedFileName))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := desired.ParseSeed(raw)
	if err != nil {
		t.Fatal(err)
	}
	dAPI, _ := reg.tags["ghcr.io/acme/api:v1"].Digest()
	dNginx, _ := reg.tags["nginx:1.27"].Digest()
	want := []desired.SeedArchive{
		{File: media.ArchiveName("ghcr.io/acme/api:v1", "amd64", dAPI.String()), Digest: dAPI.String(), Refs: []string{"ghcr.io/acme/api:v1"}},
		{File: media.ArchiveName("nginx:1.27", "amd64", dNginx.String()), Digest: dNginx.String(), Refs: []string{"nginx:1.27", "docker.io/library/nginx:1.27"}},
	}
	gotJ, _ := json.Marshal(seed.Archives)
	wantJ, _ := json.Marshal(want)
	if string(gotJ) != string(wantJ) {
		t.Fatalf("archives %s, want %s", gotJ, wantJ)
	}
	entries, _ := os.ReadDir(preload)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	wantNames := []string{want[0].File, want[1].File, desired.SeedFileName}
	sort.Strings(wantNames)
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("preload %v, want %v", names, wantNames)
	}
	for d, n := range reg.pulls {
		if n != 1 {
			t.Fatalf("%s pulled %d times", d, n)
		}
	}
}

// End to end: RunAssemble against a real small IMG and ISO, the registry
// swapped for an in-memory one.
func TestStandaloneAssembleEndToEnd(t *testing.T) {
	t.Run("img", func(t *testing.T) {
		in, spec := standaloneIn(t, "img", func(s *standalone.BuildSpec) {
			s.Endpoints = &standalone.Endpoints{API: "https://api-stg.admrl.co/v1/device-auth/v2", Pair: "https://pair.stg.example.com/devices/create"}
		})
		before := fileSHA256(t, filepath.Join(in, spec.BaseMedia.Name))
		out := t.TempDir()
		reg := shopRegistry(t)
		code, log := runAssembleTest(t, in, out, `{"auths":{"ghcr.io":{"username":"u","password":"p"}}}`, reg)
		if code != 0 {
			t.Fatalf("exit %d: %+v", code, log)
		}
		if log.stages() != "verify,pull,assemble,write,done" || log[len(log)-1].Output != spec.Output {
			t.Fatalf("progress %+v", log)
		}
		if fileSHA256(t, filepath.Join(in, spec.BaseMedia.Name)) != before {
			t.Fatal("input base media changed")
		}
		img := filepath.Join(out, spec.Output)
		info, err := os.Stat(img)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("output %v %v", info, err)
		}
		if entries, _ := os.ReadDir(out); len(entries) != 1 {
			t.Fatalf("out holds %v", entries)
		}
		ti := boardsdktest.ReadImage(t, img)
		files := ti.Data(t)
		if files["preserved.txt"] != "keep" {
			t.Fatal("unrelated DATA file touched")
		}
		restore := t.TempDir()
		part := boardsdktest.ExtractPart(t, ti.Parts["MAIN"])
		boardsdktest.Run(t, "btrfs", "check", "--readonly", part)
		boardsdktest.Run(t, "btrfs", "restore", part, restore)
		if _, err := os.Stat(filepath.Join(restore, "preload", "workload.json")); !os.IsNotExist(err) {
			t.Fatal("workload.json on standalone media")
		}
		assertStandalonePayload(t, files, filepath.Join(restore, "preload"), reg, true)
		if c, _ := reg.auth["ghcr.io"].Authorization(); c.Username != "u" || c.Password != "p" {
			t.Fatalf("ghcr.io auth %+v", c)
		}
		if reg.auth[name.DefaultRegistry] != authn.Anonymous {
			t.Fatal("docker hub not anonymous")
		}
	})
	t.Run("iso", func(t *testing.T) {
		in, spec := standaloneIn(t, "iso", nil)
		out := t.TempDir()
		reg := shopRegistry(t)
		code, log := runAssembleTest(t, in, out, "", reg)
		if code != 0 {
			t.Fatalf("exit %d: %+v", code, log)
		}
		assets := filepath.Join(t.TempDir(), "assets")
		boardsdktest.Run(t, "xorriso", "-osirrox", "on", "-indev", filepath.Join(out, spec.Output), "-extract", "/assets", assets)
		media.MakeTreeWritable(assets)
		files := map[string]string{}
		entries, _ := os.ReadDir(assets)
		for _, e := range entries {
			if e.Type().IsRegular() {
				b, _ := os.ReadFile(filepath.Join(assets, e.Name()))
				files[e.Name()] = string(b)
			}
		}
		assertStandalonePayload(t, files, filepath.Join(assets, "preload"), reg, false)
		if len(reg.auth) != 2 || reg.auth["ghcr.io"] != authn.Anonymous {
			t.Fatalf("anonymous pulls expected: %v", reg.auth)
		}
	})
}

func TestStandaloneAssembleFailures(t *testing.T) {
	boardsdktest.RequireTools(t, "xorriso", "mkfs.vfat")
	for _, tc := range []struct {
		name   string
		mutate func(*standalone.BuildSpec)
		files  func(in string)
		stdin  string
		reg    func(*memRegistry)
		args   []string
		exit   int
		code   string
	}{
		{name: "base sha mismatch", mutate: func(s *standalone.BuildSpec) { s.BaseMedia.SHA256 = strings.Repeat("0", 64) }, exit: 1, code: "media"},
		{name: "agent sha mismatch", mutate: func(s *standalone.BuildSpec) { s.Agent.SHA256 = strings.Repeat("0", 64) }, exit: 1, code: "media"},
		{name: "agent missing", files: func(in string) { os.Remove(filepath.Join(in, "agent")) }, exit: 1, code: "media"},
		{name: "bad spec version", mutate: func(s *standalone.BuildSpec) { s.Version = 2 }, exit: 2, code: "spec"},
		{name: "spec carries archives", mutate: func(s *standalone.BuildSpec) {
			s.Seed.Archives = []desired.SeedArchive{{File: "a.tar", Digest: "sha256:" + strings.Repeat("0", 64), Refs: []string{"x"}}}
		}, exit: 2, code: "spec"},
		{name: "seed with workload", mutate: func(s *standalone.BuildSpec) { s.Seed.Bundle.Workload = &container.Configuration{Image: "x"} }, exit: 2, code: "spec"},
		{name: "unknown spec key", files: func(in string) {
			b, _ := os.ReadFile(filepath.Join(in, "build.json"))
			os.WriteFile(filepath.Join(in, "build.json"), append(bytes.TrimSuffix(b, []byte("}")), []byte(`,"token":"x"}`)...), 0o644)
		}, exit: 2, code: "spec"},
		{name: "bad endpoints", mutate: func(s *standalone.BuildSpec) {
			s.Endpoints = &standalone.Endpoints{API: "http://x/v1/device-auth/v2", Pair: "https://p"}
		}, exit: 2, code: "spec"},
		{name: "fleet in policy", mutate: func(s *standalone.BuildSpec) { s.InstallPolicy["fleet_id"] = "f" }, exit: 2, code: "spec"},
		{name: "policy version", mutate: func(s *standalone.BuildSpec) { s.InstallPolicy["version"] = 2 }, exit: 2, code: "spec"},
		{name: "bad stdin", stdin: "not json", exit: 2, code: "spec"},
		{name: "image missing", reg: func(r *memRegistry) { delete(r.tags, "nginx:1.27") }, exit: 1, code: "pull"},
		{name: "no spec flag", args: []string{}, exit: 2, code: "spec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, _ := standaloneIn(t, "iso", tc.mutate)
			if tc.files != nil {
				tc.files(in)
			}
			reg := shopRegistry(t)
			if tc.reg != nil {
				tc.reg(reg)
			}
			out := t.TempDir()
			var code int
			var log progressLog
			if tc.args != nil {
				var stderr bytes.Buffer
				code = RunAssemble(context.Background(), tc.args, strings.NewReader(""), &stderr, Deps{Registry: reg})
				var p standalone.Progress
				json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &p)
				log = progressLog{p}
			} else {
				code, log = runAssembleTest(t, in, out, tc.stdin, reg)
			}
			last := log[len(log)-1]
			if code != tc.exit || last.Stage != "error" || last.Code != tc.code {
				t.Fatalf("exit %d, last %+v; want %d %s", code, last, tc.exit, tc.code)
			}
			if strings.Contains(last.Message, "not json") {
				t.Fatal("stdin echoed")
			}
			if entries, _ := os.ReadDir(out); len(entries) != 0 {
				t.Fatalf("out holds %v", entries)
			}
		})
	}
}

// Assembly refuses to run on the output mount, and without --scratch-dir it
// uses the temporary directory (never the environment of the dashboard
// worker) and removes what it made there.
func TestStandaloneAssembleScratchNeverOnOutput(t *testing.T) {
	out := t.TempDir()
	in, spec := standaloneIn(t, "iso", nil)
	var stderr bytes.Buffer
	code := RunAssemble(context.Background(), []string{"--spec", filepath.Join(in, "build.json"), "--out", out, "--scratch-dir", filepath.Join(out, "tmp")}, strings.NewReader(""), &stderr, Deps{Registry: shopRegistry(t)})
	if code != 1 || !strings.Contains(stderr.String(), "overlaps the output") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatalf("out holds %v", entries)
	}
	// The output inside the scratch directory is refused too.
	scratch := t.TempDir()
	os.Mkdir(filepath.Join(scratch, "out"), 0o755)
	stderr.Reset()
	code = RunAssemble(context.Background(), []string{"--spec", filepath.Join(in, "build.json"), "--out", filepath.Join(scratch, "out"), "--scratch-dir", scratch}, strings.NewReader(""), &stderr, Deps{Registry: shopRegistry(t)})
	if code != 1 || !strings.Contains(stderr.String(), "overlaps the output") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}

	t.Setenv("SHIPWRIGHT_SCRATCH_DIR", "/nonexistent-scratch") // no longer read
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	stderr.Reset()
	code = RunAssemble(context.Background(), []string{"--spec", filepath.Join(in, "build.json"), "--out", out}, strings.NewReader(""), &stderr, Deps{Registry: shopRegistry(t)})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(out, spec.Output)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Fatalf("TMPDIR not cleaned: %v", left)
	}
}

func TestStandaloneAssemblePreflight(t *testing.T) {
	in, _ := standaloneIn(t, "iso", nil)
	out := t.TempDir()
	code, log := runAssembleTestDeps(t, in, out, "", Deps{Registry: shopRegistry(t), Preflight: func() (string, error) { return "", errors.New("mkfs.btrfs too old") }})
	last := log[len(log)-1]
	if code != 1 || last.Stage != "error" || last.Code != "assemble" || !strings.Contains(last.Message, "image tools: mkfs.btrfs too old") {
		t.Fatalf("exit %d, last %+v", code, last)
	}
	code, log = runAssembleTestDeps(t, in, out, "", Deps{Registry: shopRegistry(t), Preflight: func() (string, error) { return "xorriso 1.5", nil }})
	if code != 0 {
		t.Fatalf("exit %d: %+v", code, log)
	}
	found := false
	for _, p := range log {
		found = found || p.Message == "image tools: xorriso 1.5"
	}
	if !found {
		t.Fatalf("tools not reported: %+v", log)
	}
}

// RunAssemble parses its own flags: unknown flags and stray arguments are a
// usage error, not a build.
func TestRunAssembleUsage(t *testing.T) {
	for _, args := range [][]string{{"--spec", "x", "extra"}, {"--bogus"}, {"--spec"}, nil} {
		var stderr bytes.Buffer
		code := RunAssemble(context.Background(), args, strings.NewReader(""), &stderr, Deps{})
		var p standalone.Progress
		if code != 2 || json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &p) != nil || p.Code != "spec" || !strings.Contains(p.Message, "usage: assemble") {
			t.Errorf("%v: exit %d %q", args, code, stderr.String())
		}
	}
}
