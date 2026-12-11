package media

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// FakeRegistry serves in-memory images by reference (tag) and by digest.
type fakeRegistry struct {
	mu      sync.Mutex
	images  map[string]v1.Image // ref as written in the set -> image
	digests map[string]v1.Image // sha256:... -> image
	pulls   map[string]int      // digest -> Image calls
	auth    map[string]authn.Authenticator
}

func newFakeRegistry(t *testing.T, refs map[string]string) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{images: map[string]v1.Image{}, digests: map[string]v1.Image{}, pulls: map[string]int{}, auth: map[string]authn.Authenticator{}}
	byKey := map[string]v1.Image{}
	keys := make([]string, 0, len(refs))
	for ref := range refs {
		keys = append(keys, ref)
	}
	sort.Strings(keys)
	for _, ref := range keys {
		key := refs[ref]
		img, ok := byKey[key]
		if !ok {
			var err error
			if img, err = random.Image(1024, 2); err != nil {
				t.Fatal(err)
			}
			byKey[key] = img
		}
		f.images[ref] = img
		d, _ := img.Digest()
		f.digests[d.String()] = img
	}
	return f
}

func (f *fakeRegistry) Digest(_ context.Context, ref, arch string, auth authn.Authenticator) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	img, ok := f.images[ref]
	if !ok {
		return "", fmt.Errorf("%s: not found", ref)
	}
	r, _ := name.ParseReference(ref)
	f.auth[r.Context().RegistryStr()] = auth
	d, _ := img.Digest()
	return d.String(), nil
}

func (f *fakeRegistry) Image(_ context.Context, ref, arch string, _ authn.Authenticator) (v1.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, err := name.NewDigest(ref)
	if err != nil {
		return nil, fmt.Errorf("fake registry pulls by digest only: %w", err)
	}
	img, ok := f.digests[d.DigestStr()]
	if !ok {
		return nil, errors.New("unknown digest")
	}
	f.pulls[d.DigestStr()]++
	return img, nil
}

func digestOf(t *testing.T, img v1.Image) string {
	t.Helper()
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

// tarManifest reads manifest.json of a docker-save archive.
func tarManifest(t *testing.T, path string) []struct {
	Config   string
	RepoTags []string
	Layers   []string
} {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("no manifest.json in %s: %v", path, err)
		}
		if h.Name == "manifest.json" {
			var m []struct {
				Config   string
				RepoTags []string
				Layers   []string
			}
			data, _ := io.ReadAll(tr)
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
}

func testSeed(images ...string) *desired.Seed {
	set := &container.ServiceSet{}
	for i, img := range images {
		set.Services = append(set.Services, container.Service{Name: fmt.Sprintf("svc%d", i), Image: img})
	}
	return &desired.Seed{Version: desired.SeedVersion, Compose: "services: {}\n", Bundle: desired.Bundle{Source: desired.SourceSeed, Services: set}}
}

func TestArchiveName(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for ref, want := range map[string]string{
		"nginx:1.27":                     "nginx_1.27-arm64-sha256-" + hex + ".tar",
		"ghcr.io/acme/app:v2":            "ghcr.io_acme_app_v2-arm64-sha256-" + hex + ".tar",
		"registry:5000/team/db":          "registry_5000_team_db-arm64-sha256-" + hex + ".tar",
		"ghcr.io/acme/app@sha256:" + hex: "ghcr.io_acme_app@sha256_" + hex + "-arm64-sha256-" + hex + ".tar",
	} {
		if got := ArchiveName(ref, "arm64", "sha256:"+hex); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
	for ref, want := range map[string]string{"nginx": "nginx:latest", "nginx:1": "nginx:1", "ghcr.io/a/b@sha256:" + hex: "ghcr.io/a/b:latest", "r:5000/a:t@sha256:" + hex: "r:5000/a:t"} {
		if got := saveTag(ref); got != want {
			t.Errorf("saveTag(%s) = %s, want %s", ref, got, want)
		}
	}
}

// Two references to the same digest give one archive holding both tags;
// every distinct digest is fetched exactly once; seed entries keep set order.
func TestPullSeedDedupesByDigest(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{
		"nginx:1.27":           "A",
		"docker.io/nginx:1.27": "A", // same digest, different spelling
		"ghcr.io/acme/api:v1":  "B",
		"ghcr.io/acme/web:v1":  "C",
	})
	images := []string{"ghcr.io/acme/api:v1", "nginx:1.27", "ghcr.io/acme/api:v1", "docker.io/nginx:1.27", "ghcr.io/acme/web:v1"}
	dir := t.TempDir()
	var progress []int
	archives, paths, err := PullSeed(context.Background(), SeedPull{Images: images, Arch: "arm64", Dir: dir, Registry: reg, Progress: func(done, total int, _ string) { progress = append(progress, done*10+total) }})
	if err != nil {
		t.Fatal(err)
	}
	dA, dB, dC := digestOf(t, reg.images["nginx:1.27"]), digestOf(t, reg.images["ghcr.io/acme/api:v1"]), digestOf(t, reg.images["ghcr.io/acme/web:v1"])
	want := []desired.SeedArchive{
		{File: ArchiveName("ghcr.io/acme/api:v1", "arm64", dB), Digest: dB, Refs: []string{"ghcr.io/acme/api:v1"}},
		{File: ArchiveName("nginx:1.27", "arm64", dA), Digest: dA, Refs: []string{"nginx:1.27", "docker.io/nginx:1.27"}},
		{File: ArchiveName("ghcr.io/acme/web:v1", "arm64", dC), Digest: dC, Refs: []string{"ghcr.io/acme/web:v1"}},
	}
	gotJSON, _ := json.Marshal(archives)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("archives\n%s\nwant\n%s", gotJSON, wantJSON)
	}
	for d, n := range reg.pulls {
		if n != 1 {
			t.Errorf("%s fetched %d times", d, n)
		}
	}
	if len(reg.pulls) != 3 || len(paths) != 3 || fmt.Sprint(progress) != "[13 23 33]" {
		t.Fatalf("pulls %v paths %v progress %v", reg.pulls, paths, progress)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Fatalf("dir holds %v (temp files left?)", entries)
	}
	for i, p := range paths {
		if filepath.Base(p) != want[i].File {
			t.Fatalf("path %s", p)
		}
		m := tarManifest(t, p)
		if len(m) != 1 {
			t.Fatalf("%s: %d images", p, len(m))
		}
		var tags []string
		for _, r := range want[i].Refs {
			tags = append(tags, saveTag(r))
		}
		sort.Strings(tags)
		got := append([]string(nil), m[0].RepoTags...)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(tags, ",") {
			t.Errorf("%s RepoTags %v, want %v", p, got, tags)
		}
	}
	// The filled seed passes validation.
	s := testSeed(images...)
	s.Archives = archives
	if _, err := seedJSON(s, paths); err != nil {
		t.Fatal(err)
	}
}

func TestPullSeedFailures(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"nginx:1": "A"})
	for name, p := range map[string]SeedPull{
		"unknown image": {Images: []string{"nginx:1", "missing:1"}, Arch: "amd64"},
		"bad ref":       {Images: []string{"UPPER/case:x"}, Arch: "amd64"},
		"no images":     {Images: nil, Arch: "amd64"},
		"bad arch":      {Images: []string{"nginx:1"}, Arch: "riscv64"},
	} {
		t.Run(name, func(t *testing.T) {
			p.Dir, p.Registry = t.TempDir(), reg
			if _, _, err := PullSeed(context.Background(), p); err == nil {
				t.Fatal("accepted")
			}
			if left, _ := os.ReadDir(p.Dir); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
}

func TestRegistryKeychainPerHost(t *testing.T) {
	kc := RegistryKeychain(standalone.RegistryAuth{Auths: map[string]standalone.AuthEntry{
		"https://index.docker.io/v1/": {Username: "hub", Password: "hp"},
		"ghcr.io":                     {Username: "gh", Password: "gp"},
		"registry.local:5000":         {IdentityToken: "id"},
		"empty.example":               {},
	}})
	check := func(host, user, pass, idt string) {
		t.Helper()
		a := kc(host)
		if user == "" && idt == "" {
			if a != nil {
				t.Fatalf("%s: unexpected auth", host)
			}
			return
		}
		cfg, err := a.Authorization()
		if err != nil || cfg.Username != user || cfg.Password != pass || cfg.IdentityToken != idt {
			t.Fatalf("%s: %+v %v", host, cfg, err)
		}
	}
	check(name.DefaultRegistry, "hub", "hp", "")
	check("docker.io", "hub", "hp", "")
	check("GHCR.IO", "gh", "gp", "")
	check("registry.local:5000", "", "", "id")
	check("empty.example", "", "", "")
	check("quay.io", "", "", "")
	// PullSeed hands each image its host's authenticator (anonymous otherwise).
	reg := newFakeRegistry(t, map[string]string{"nginx:1": "A", "ghcr.io/a/b:1": "B", "quay.io/c/d:1": "C"})
	if _, _, err := PullSeed(context.Background(), SeedPull{Images: []string{"nginx:1", "ghcr.io/a/b:1", "quay.io/c/d:1"}, Arch: "amd64", Dir: t.TempDir(), Registry: reg, Auth: kc}); err != nil {
		t.Fatal(err)
	}
	if reg.auth["quay.io"] != authn.Anonymous {
		t.Fatalf("quay.io auth %v", reg.auth["quay.io"])
	}
	if c, _ := reg.auth["ghcr.io"].Authorization(); c.Username != "gh" {
		t.Fatalf("ghcr.io auth %+v", c)
	}
	if c, _ := reg.auth[name.DefaultRegistry].Authorization(); c.Username != "hub" {
		t.Fatalf("hub auth %+v", c)
	}
}

// A cloud ECR credential without keys never falls back to the ambient AWS
// identity: the pull is anonymous.
func TestAuthForNeverAmbientAWS(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAAMBIENT")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient")
	ref, _ := name.ParseReference("123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1")
	if a := AuthFor(context.Background(), ref, &container.AuthConfig{AWS: &container.AWSAuthConfig{Region: "eu-west-1"}}); a != nil {
		t.Fatalf("ambient credentials used: %v", a)
	}
	if a := AuthFor(context.Background(), ref, nil); a != nil {
		t.Fatal("auth without config")
	}
	hub, _ := name.ParseReference("nginx:1")
	c, _ := AuthFor(context.Background(), hub, &container.AuthConfig{RegistryToken: "tok"}).Authorization()
	if c.Username != "<token>" || c.Password != "tok" {
		t.Fatalf("token auth %+v", c)
	}
}

func TestPullTarCachesByDigest(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"ghcr.io/acme/app:v1": "A"})
	dir := t.TempDir()
	var cached []string
	r := PullRequest{Ref: "ghcr.io/acme/app:v1", Arch: "arm64", CacheDir: dir, Registry: reg, Cached: func(p string) error { cached = append(cached, p); return nil }}
	p1, err := PullTar(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := PullTar(context.Background(), r)
	if err != nil || p1 != p2 {
		t.Fatalf("%s %s %v", p1, p2, err)
	}
	d := digestOf(t, reg.images["ghcr.io/acme/app:v1"])
	if filepath.Base(p1) != ArchiveName("ghcr.io/acme/app:v1", "arm64", d) || reg.pulls[d] != 1 || len(cached) != 2 {
		t.Fatalf("%s pulls %v cached %v", p1, reg.pulls, cached)
	}
	if m := tarManifest(t, p1); m[0].RepoTags[0] != "ghcr.io/acme/app:v1" {
		t.Fatalf("tags %v", m[0].RepoTags)
	}
}

func TestJobRefusals(t *testing.T) {
	hex := strings.Repeat("0", 64)
	okSeed := func() *desired.Seed {
		s := testSeed("nginx:1")
		s.Archives = []desired.SeedArchive{{File: ArchiveName("nginx:1", "amd64", "sha256:"+hex), Digest: "sha256:" + hex, Refs: []string{"nginx:1"}}}
		return s
	}
	tarFor := func(s *desired.Seed) []string {
		var out []string
		for _, a := range s.Archives {
			out = append(out, "/x/"+a.File)
		}
		return out
	}
	base := Job{Format: "img", Base: "/x/base.img", Scratch: "/x", Agent: "/x/agent"}
	for name, tc := range map[string]struct {
		mutate func(*Job)
		want   string
	}{
		"workload and seed": {func(j *Job) {
			j.Workload = &container.Configuration{Image: "nginx:1"}
			j.Seed = okSeed()
			j.SeedTars = tarFor(j.Seed)
		}, "never both"},
		"seed without archives": {func(j *Job) { j.Seed = testSeed("nginx:1") }, "has no archive"},
		"seed fails Validate after archives": {func(j *Job) {
			j.Seed = okSeed()
			j.Seed.Bundle.Source = "backend"
			j.SeedTars = tarFor(j.Seed)
		}, "invalid seed"},
		"seed with a secret file": {func(j *Job) {
			j.Seed = okSeed()
			j.Seed.Bundle.Services.SecretFiles = []container.SecretFile{{Path: "/x"}}
			j.SeedTars = tarFor(j.Seed)
		}, "secret"},
		"seed archive file mismatch": {func(j *Job) { j.Seed = okSeed(); j.SeedTars = []string{"/x/other.tar"} }, "is not"},
		"seed archive count":         {func(j *Job) { j.Seed = okSeed() }, "archives"},
		"seed archive bad digest": {func(j *Job) {
			j.Seed = okSeed()
			j.Seed.Archives[0].Digest = "sha256:xyz"
			j.SeedTars = tarFor(j.Seed)
		}, "digest"},
		"tars without seed":             {func(j *Job) { j.SeedTars = []string{"/x/a.tar"} }, "without a seed"},
		"tar without workload":          {func(j *Job) { j.WorkloadTar = "/x/a.tar" }, "without a workload"},
		"bad format":                    {func(j *Job) { j.Format = "vhd" }, "format"},
		"bad policy":                    {func(j *Job) { j.InstallPolicy = json.RawMessage(`[]`) }, "install policy"},
		"no base":                       {func(j *Job) { j.Base = "" }, "base"},
		"reserved extra file":           {func(j *Job) { j.Files = map[string][]byte{"admrl-token": nil} }, "file name"},
		"agent-like extra file":         {func(j *Job) { j.Files = map[string][]byte{"admrl-amd64-v1": nil} }, "file name"},
		"device key file as extra file": {func(j *Job) { j.Files = map[string][]byte{DeviceKeyRequestFileName: nil} }, "file name"},
		"device key on an iso":          {func(j *Job) { j.ProvisionDeviceKey, j.Format = true, "iso" }, "device key"},
		"device key in installer mode":  {func(j *Job) { j.ProvisionDeviceKey, j.InstallerMode = true, true }, "device key"},
		"device key with a workload": {func(j *Job) {
			j.ProvisionDeviceKey = true
			j.Workload = &container.Configuration{Image: "nginx:1"}
		}, "device key"},
		"device key with a seed": {func(j *Job) {
			j.ProvisionDeviceKey = true
			j.Seed = okSeed()
			j.SeedTars = tarFor(j.Seed)
		}, "device key"},
		"preload files without seed": {func(j *Job) { j.PreloadFiles = map[string][]byte{"local-root.json": nil} }, "without a seed"},
		"preload file shadows seed.json": {func(j *Job) {
			j.Seed = okSeed()
			j.SeedTars = tarFor(j.Seed)
			j.PreloadFiles = map[string][]byte{desired.SeedFileName: nil}
		}, "preload file name"},
		"preload file looks like an archive": {func(j *Job) {
			j.Seed = okSeed()
			j.SeedTars = tarFor(j.Seed)
			j.PreloadFiles = map[string][]byte{"x.tar": nil}
		}, "preload file name"},
		"preload file path": {func(j *Job) {
			j.Seed = okSeed()
			j.SeedTars = tarFor(j.Seed)
			j.PreloadFiles = map[string][]byte{"../x.json": nil}
		}, "preload file name"},
	} {
		t.Run(name, func(t *testing.T) {
			j := base
			tc.mutate(&j)
			_, err := Assemble(context.Background(), j, Hooks{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	// The seed is checked before anything is touched: the base still exists.
	dir := t.TempDir()
	img := filepath.Join(dir, "base.img")
	os.WriteFile(img, []byte("base"), 0600)
	j := base
	j.Base, j.Scratch, j.Seed = img, dir, testSeed("nginx:1")
	if _, err := Assemble(context.Background(), j, Hooks{}); err == nil {
		t.Fatal("accepted")
	}
	if _, err := os.Stat(img); err != nil {
		t.Fatal("base consumed by a refused job")
	}
}

// ---- tool-based placement tests ----

// realBase is a GPT base like the BSP's: efi, FAT boot slots, ext4 DATA with
// a baked agent, an old agent and an unrelated file, empty btrfs MAIN.
func realBase(t *testing.T) testImage {
	t.Helper()
	requireTools(t, "mkfs.vfat", "mkfs.ext4", "mkfs.btrfs", "btrfs", "debugfs", "e2fsck", "mdir", "mcopy", "mtype")
	ti := newTestImage(t, "efi=16", "bootA=40", "bootB=40", "DATA=16", "MAIN=120")
	ti.format(t, "efi", "mkfs.vfat", "-F", "16")
	ti.format(t, "bootA", "mkfs.vfat", "-F", "32")
	ti.format(t, "bootB", "mkfs.vfat", "-F", "32")
	ti.format(t, "DATA", "mkfs.ext4", "-q", "-F", "-L", "ADMRL-DATA")
	for n, c := range map[string]string{"admrl-0000-installer": "BAKED", "admrl-amd64-v00041": "OLD", "preserved.txt": "keep"} {
		ti.ext4Put(t, "DATA", n, c)
	}
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "boot_slot.txt"), []byte("boot_slot=A\n"), 0644)
	ti.format(t, "MAIN", "mkfs.btrfs", "-q", "-f", "-L", "ADMRL-MAIN", "--rootdir", root)
	return ti
}

func dataFiles(t *testing.T, p Partition) map[string]string {
	t.Helper()
	ctx := context.Background()
	entries, err := Ext4List(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for n, mode := range entries {
		if mode&0170000 != 0100000 {
			continue
		}
		b, err := Ext4Read(ctx, p, n, 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = string(b)
	}
	run(t, "e2fsck", "-fn", p.Spec())
	return files
}

// seedFixture pulls a two-service, one-shared-image seed from the fake registry.
func seedFixture(t *testing.T, dir string) (*desired.Seed, []string) {
	t.Helper()
	images := []string{"ghcr.io/acme/api:v1", "nginx:1.27", "docker.io/library/nginx:1.27"}
	reg := newFakeRegistry(t, map[string]string{"ghcr.io/acme/api:v1": "A", "nginx:1.27": "B", "docker.io/library/nginx:1.27": "B"})
	s := testSeed(images...)
	archives, paths, err := PullSeed(context.Background(), SeedPull{Images: desired.ImagesOf(s.Bundle.Services), Arch: "amd64", Dir: dir, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	s.Archives = archives
	return s, paths
}

func TestToolsIMGSeedPlacement(t *testing.T) {
	ti := realBase(t)
	scratch := t.TempDir()
	cache := t.TempDir()
	seed, tars := seedFixture(t, cache)
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	base := filepath.Join(scratch, "base.img")
	data, _ := os.ReadFile(ti.path)
	os.WriteFile(base, data, 0600)
	var hookOrder []string
	out, err := Assemble(context.Background(), Job{
		Format: "img", Base: base, Scratch: scratch, Agent: agent,
		InstallPolicy: json.RawMessage(`{ "version": 1, "fleet_id": "" }`),
		Seed:          seed, SeedTars: tars,
	}, Hooks{
		BootSlots: func(context.Context, string, Table) error { hookOrder = append(hookOrder, "boot"); return nil },
		AfterData: func(context.Context, string, Table, Partition) error {
			hookOrder = append(hookOrder, "data")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(hookOrder) != "[boot data]" {
		t.Fatalf("hooks %v", hookOrder)
	}
	o := readTestImage(t, out)
	files := dataFiles(t, o.parts["DATA"])
	want := map[string]string{"admrl-0000-installer": "NEW-AGENT", "install-policy.json": "{\"version\":1,\"fleet_id\":\"\"}\n", "preserved.txt": "keep"}
	if len(files) != len(want) {
		t.Fatalf("DATA %v", files)
	}
	for n, c := range want {
		if files[n] != c {
			t.Fatalf("DATA %s = %q", n, files[n])
		}
	}
	var total int64
	for _, p := range tars {
		info, _ := os.Stat(p)
		total += info.Size()
	}
	if o.parts["MAIN"].Size < total+200<<20 {
		t.Fatalf("MAIN %d bytes for %d of archives", o.parts["MAIN"].Size, total)
	}
	part := extractPart(t, o.parts["MAIN"])
	run(t, "btrfs", "check", "--readonly", part)
	restore := t.TempDir()
	run(t, "btrfs", "restore", part, restore)
	assertPreload(t, filepath.Join(restore, "preload"), seed, tars)
	if got, _ := os.ReadFile(filepath.Join(restore, "boot_slot.txt")); string(got) != "boot_slot=A\n" {
		t.Fatalf("boot_slot.txt %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(scratch, "*-*")); len(left) != 1 || left[0] != out {
		t.Fatalf("scratch %v", left)
	}
}

// PreloadFiles land next to seed.json on both formats (IMG MAIN /preload,
// ISO /assets/preload), byte for byte, and nowhere else.
func TestToolsPreloadFilesPlacement(t *testing.T) {
	extra := map[string][]byte{"local-root.json": []byte(`{"version":1}`)}
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	t.Run("img", func(t *testing.T) {
		ti := realBase(t)
		scratch := t.TempDir()
		seed, tars := seedFixture(t, t.TempDir())
		base := filepath.Join(scratch, "base.img")
		data, _ := os.ReadFile(ti.path)
		os.WriteFile(base, data, 0600)
		out, err := Assemble(context.Background(), Job{Format: "img", Base: base, Scratch: scratch, Agent: agent,
			InstallPolicy: json.RawMessage(`{"version":1}`), Seed: seed, SeedTars: tars, PreloadFiles: extra}, Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		o := readTestImage(t, out)
		if _, ok := dataFiles(t, o.parts["DATA"])["local-root.json"]; ok {
			t.Fatal("preload file on DATA")
		}
		restore := t.TempDir()
		run(t, "btrfs", "restore", extractPart(t, o.parts["MAIN"]), restore)
		assertPreloadExtra(t, filepath.Join(restore, "preload"), seed, tars, extra)
	})
	t.Run("iso", func(t *testing.T) {
		base := fixtureISO(t)
		seed, tars := seedFixture(t, t.TempDir())
		out, err := Assemble(context.Background(), Job{Format: "iso", Base: base, Scratch: t.TempDir(), Agent: agent,
			InstallPolicy: json.RawMessage(`{"version":1}`), Seed: seed, SeedTars: tars, PreloadFiles: extra}, Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		assets := extractISO(t, out, "/assets")
		MakeTreeWritable(assets)
		if _, err := os.Stat(filepath.Join(assets, "local-root.json")); !os.IsNotExist(err) {
			t.Fatal("preload file in /assets")
		}
		assertPreloadExtra(t, filepath.Join(assets, "preload"), seed, tars, extra)
	})
}

func assertPreloadExtra(t *testing.T, dir string, seed *desired.Seed, tars []string, extra map[string][]byte) {
	t.Helper()
	for name, want := range extra {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s = %q, %v", name, got, err)
		}
		os.Remove(filepath.Join(dir, name))
	}
	assertPreload(t, dir, seed, tars)
}

// assertPreload checks a preload dir: seed.json (valid, archives filled), one
// archive per distinct digest, byte-identical, no workload.json.
func assertPreload(t *testing.T, dir string, seed *desired.Seed, tars []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, desired.SeedFileName))
	if err != nil {
		t.Fatal(err)
	}
	got, err := desired.ParseSeed(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Archives) != 2 || len(got.Archives[1].Refs) != 2 {
		t.Fatalf("archives %+v", got.Archives)
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	wantNames := []string{desired.SeedFileName}
	for _, a := range seed.Archives {
		wantNames = append(wantNames, a.File)
	}
	sort.Strings(wantNames)
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("preload %v, want %v", names, wantNames)
	}
	for _, p := range tars {
		want, _ := os.ReadFile(p)
		have, _ := os.ReadFile(filepath.Join(dir, filepath.Base(p)))
		if string(want) != string(have) {
			t.Fatalf("%s differs", filepath.Base(p))
		}
	}
}

// fixtureISO builds a small ISO with the installer layout the rebuild
// expects (isolinux/isolinux.bin, boot/grub/efiboot.img, assets/ with a baked
// agent).
func fixtureISO(t *testing.T) string {
	t.Helper()
	requireTools(t, "xorriso", "mkfs.vfat")
	root := t.TempDir()
	for _, d := range []string{"isolinux", "boot/grub", "assets"} {
		os.MkdirAll(filepath.Join(root, d), 0755)
	}
	os.WriteFile(filepath.Join(root, "isolinux", "isolinux.bin"), make([]byte, 2048), 0644)
	efi := filepath.Join(root, "boot", "grub", "efiboot.img")
	os.WriteFile(efi, nil, 0644)
	os.Truncate(efi, 2<<20)
	run(t, "mkfs.vfat", efi)
	os.WriteFile(filepath.Join(root, "assets", "admrl-0000-installer"), []byte("BAKED"), 0755)
	os.WriteFile(filepath.Join(root, "assets", "admrl-amd64-v00041"), []byte("OLD"), 0755)
	os.WriteFile(filepath.Join(root, "assets", "README"), []byte("keep"), 0644)
	iso := filepath.Join(t.TempDir(), "base.iso")
	run(t, "xorriso", "-as", "mkisofs", "-r", "-J", "-volid", "ADMIRAL_ISO", "-o", iso, root)
	return iso
}

func extractISO(t *testing.T, iso, path string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "x")
	run(t, "xorriso", "-osirrox", "on", "-indev", iso, "-extract", path, out)
	return out
}

func TestToolsISOSeedPlacement(t *testing.T) {
	base := fixtureISO(t)
	scratch := t.TempDir()
	seed, tars := seedFixture(t, t.TempDir())
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	cfg, _ := EndpointConfig("https://api.test/v1/device-auth/v2", "https://pair.test/p")
	out, err := Assemble(context.Background(), Job{
		Format: "iso", Base: base, Scratch: scratch, Agent: agent, InstallerMode: true,
		InstallPolicy: json.RawMessage(`{"version":1}`), Endpoints: cfg,
		Seed: seed, SeedTars: tars,
	}, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	assets := extractISO(t, out, "/assets")
	MakeTreeWritable(assets)
	entries, _ := os.ReadDir(assets)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "README,admrl-0000-installer,config.json,install-policy.json,install_mode,preload" {
		t.Fatalf("assets %v", names)
	}
	if b, _ := os.ReadFile(filepath.Join(assets, "admrl-0000-installer")); string(b) != "NEW-AGENT" {
		t.Fatalf("agent %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(assets, "config.json")); string(b) != string(cfg) {
		t.Fatalf("config %q", b)
	}
	assertPreload(t, filepath.Join(assets, "preload"), seed, tars)
	if left, _ := filepath.Glob(filepath.Join(scratch, "*-*")); len(left) != 1 || left[0] != out {
		t.Fatalf("scratch %v", left)
	}
	if _, err := os.Stat(base); err != nil {
		t.Fatal("ISO base consumed")
	}
	// Boot records survive the rebuild.
	report := run(t, "xorriso", "-indev", out, "-report_el_torito", "plain")
	if !strings.Contains(report, "BIOS") || !strings.Contains(report, "UEFI") {
		t.Fatalf("el torito: %s", report)
	}
}

// The cloud workload path on an ISO: workload.json + its archive, token.
func TestToolsISOWorkloadPlacement(t *testing.T) {
	base := fixtureISO(t)
	tar := filepath.Join(t.TempDir(), "nginx_1-amd64-sha256-"+strings.Repeat("a", 64)+".tar")
	os.WriteFile(tar, []byte("TAR"), 0644)
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	out, err := Assemble(context.Background(), Job{Format: "iso", Base: base, Scratch: t.TempDir(), Agent: agent, Token: "tok",
		Workload: &container.Configuration{Image: "nginx:1", Auth: &container.AuthConfig{Password: "secret"}}, WorkloadTar: tar}, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	assets := extractISO(t, out, "/assets")
	MakeTreeWritable(assets)
	if b, _ := os.ReadFile(filepath.Join(assets, TokenFileName)); string(b) != "tok" {
		t.Fatalf("token %q", b)
	}
	w, _ := os.ReadFile(filepath.Join(assets, "preload", "workload.json"))
	if !strings.Contains(string(w), "nginx:1") || strings.Contains(string(w), "secret") {
		t.Fatalf("workload.json %s", w)
	}
	if b, _ := os.ReadFile(filepath.Join(assets, "preload", filepath.Base(tar))); string(b) != "TAR" {
		t.Fatal("tar")
	}
	if _, err := os.Stat(filepath.Join(assets, "preload", desired.SeedFileName)); !os.IsNotExist(err) {
		t.Fatal("seed.json on a workload build")
	}
}

func TestToolsIMGFailureLeavesNoOutput(t *testing.T) {
	ti := realBase(t)
	scratch := t.TempDir()
	base := filepath.Join(scratch, "base.img")
	data, _ := os.ReadFile(ti.path)
	os.WriteFile(base, data, 0600)
	_, err := Assemble(context.Background(), Job{Format: "img", Base: base, Scratch: scratch, Agent: filepath.Join(scratch, "missing")}, Hooks{})
	if err == nil {
		t.Fatal("missing agent accepted")
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch %v", left)
	}
}

// The device key request is a file of its own on DATA, written only on request.
func TestStageDeviceKeyRequest(t *testing.T) {
	for _, want := range []bool{false, true} {
		dir := t.TempDir()
		j := Job{Format: "img", ProvisionDeviceKey: want}
		if err := j.stage(dir, Hooks{}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, DeviceKeyRequestFileName))
		if want && (err != nil || string(got) != "requested\n") {
			t.Fatalf("request file %q, %v", got, err)
		}
		if !want && !os.IsNotExist(err) {
			t.Fatalf("request file written without a request: %v", err)
		}
	}
}
