//go:build unix

package assembler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

const (
	vectorV2 = "../board/testdata/board-artifact-v2.json"
	// devA is a device id of a dev board artifact.
	devA = "0b1c2d3e-4f50-4a6b-8c7d-000000000001"
)

// standaloneBoardFixture is a signed v2 board artifact with its dispatch
// tuple, the DTB and boot signature as /in files, and the two selector files
// served over TLS at the tuple's URLs.
type standaloneBoardFixture struct {
	artifact      updates.BoardArtifact
	dtb, sig      []byte
	selector, ssg []byte
	srv           *httptest.Server
	keys          string
	hits          atomic.Int32
}

func newStandaloneBoardFixture(t *testing.T, edit func(*updates.BoardArtifact)) *standaloneBoardFixture {
	t.Helper()
	v := boardsdktest.LoadVector(t, vectorV2)
	f := &standaloneBoardFixture{keys: v.KeyConfig()}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		switch r.URL.Path {
		case "/selector":
			w.Write(f.selector)
		case "/selector-sig":
			w.Write(f.ssg)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	b := v.Artifact
	b.BaseRelease = boardsdktest.BaseRelease
	f.dtb, f.sig = boardsdktest.BoardFDT(&b), []byte("TEST ONLY detached DTB signature bytes")
	f.selector, _ = board.SelectorBytes(updates.BoardFile)
	f.ssg = []byte("TEST ONLY selector signature bytes")
	b.SHA256, b.Size = boardsdktest.SHAHex(f.dtb), int64(len(f.dtb))
	b.BootSignature = &updates.BoardBootSignature{URL: "https://r2.invalid/sig", SHA256: boardsdktest.SHAHex(f.sig), Size: int64(len(f.sig))}
	if edit != nil {
		edit(&b)
	}
	b.Signature = ed25519.Sign(v.Priv(t), b.Statement())
	tuple := boardsdktest.DispatchTuple(t, v, &b, f.selector, f.ssg)
	tuple.Selector.URL, tuple.SelectorSignature.URL = f.srv.URL+"/selector", f.srv.URL+"/selector-sig"
	tuple.Signature = ed25519.Sign(v.Priv(t), tuple.Statement())
	b.Dispatch = &tuple
	f.artifact = b
	return f
}

func (f *standaloneBoardFixture) deps(reg *memRegistry) Deps {
	return Deps{Registry: reg, BoardClient: f.srv.Client(), BoardKeys: func(bool) string { return f.keys }}
}

// standaloneBoardIn is an arm64 IMG build dir for the fixture's board: the
// base's boot slots carry the BSP producer receipt (none when receipt is "").
func standaloneBoardIn(t *testing.T, f *standaloneBoardFixture, receipt string, mutate func(*standalone.BuildSpec)) (string, *standalone.BuildSpec) {
	t.Helper()
	in, spec := standaloneIn(t, "img", func(s *standalone.BuildSpec) {
		s.Board, s.Target, s.Architecture = f.artifact.BoardID, f.artifact.BaseTarget, "arm64"
		raw, _ := json.Marshal(f.artifact)
		s.BoardFiles = &standalone.BoardFiles{Artifact: raw,
			DTB:           standalone.File{Name: "board.dtb", SHA256: boardsdktest.SHAHex(f.dtb)},
			BootSignature: &standalone.File{Name: "board.dtb.sig", SHA256: boardsdktest.SHAHex(f.sig)}}
		if mutate != nil {
			mutate(s)
		}
	})
	os.WriteFile(filepath.Join(in, "board.dtb"), f.dtb, 0o644)
	os.WriteFile(filepath.Join(in, "board.dtb.sig"), f.sig, 0o644)
	if receipt != "" {
		base := filepath.Join(in, spec.BaseMedia.Name)
		ti := boardsdktest.ReadImage(t, base)
		src := filepath.Join(t.TempDir(), board.ProducerFile)
		os.WriteFile(src, []byte(receipt), 0o644)
		for _, slot := range []string{"bootA", "bootB"} {
			boardsdktest.Run(t, "mcopy", "-i", ti.Parts[slot].Mtools(), src, "::/"+board.ProducerFile)
		}
		spec.BaseMedia.SHA256 = fileSHA256(t, base)
		data, _ := json.Marshal(spec)
		os.WriteFile(filepath.Join(in, "build.json"), data, 0o644)
	}
	return in, spec
}

func producerReceipt(target, release string) string {
	return `{"schema":"admiral.board-producer/v2","target":"` + target + `","version":"1.2.3","base_release":"` + release + `","files":{}}`
}

func testLocalRoot() *localmode.Root {
	ed, ml := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 1952)
	return &localmode.Root{Version: localmode.RootVersion, KID: localmode.KIDOf(ed, ml), Ed25519: ed, MLDSA65: ml, DiscBuild: bytes.Repeat([]byte{1}, 16)}
}

// referenceBoardSet is what the dashboard build writes for the same verified
// inputs (board.SlotFiles), the reference for the standalone IMG.
func referenceBoardSet(t *testing.T, b *updates.BoardArtifact, f *standaloneBoardFixture) *board.SlotSet {
	t.Helper()
	dir := t.TempDir()
	record, err := board.ArtifactRecordJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	slot := board.VerifiedDispatchSlot{Tuple: *b.Dispatch, Selector: boardsdktest.PutFile(t, filepath.Join(dir, "sel"), f.selector), Signature: boardsdktest.PutFile(t, filepath.Join(dir, "ssg"), f.ssg)}
	set, err := board.SlotFiles(b, board.Inputs{DTB: boardsdktest.PutFile(t, filepath.Join(dir, "dtb"), f.dtb), Signature: boardsdktest.PutFile(t, filepath.Join(dir, "sig"), f.sig),
		Record: record, Dispatch: &board.VerifiedDispatch{A: slot, B: slot}})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// A standalone IMG with board files carries exactly the dashboard board
// layout (six files per slot, board.json on DATA), and local-root.json next
// to seed.json on MAIN.
func TestStandaloneAssembleBoardAndLocalRoot(t *testing.T) {
	f := newStandaloneBoardFixture(t, nil)
	root := testLocalRoot()
	in, spec := standaloneBoardIn(t, f, producerReceipt("nvidia-tegra234", boardsdktest.BaseRelease), func(s *standalone.BuildSpec) { s.LocalRoot = root })
	out := t.TempDir()
	reg := shopRegistry(t)
	code, log := runAssembleTestDeps(t, in, out, "", f.deps(reg))
	if code != 0 {
		t.Fatalf("exit %d: %+v", code, log)
	}
	o := boardsdktest.ReadImage(t, filepath.Join(out, spec.Output))
	// The slot set is board.SlotFiles' (the dashboard path) for these bytes.
	b := f.artifact
	set := referenceBoardSet(t, &b, f)
	ctx := context.Background()
	for part, files := range map[string][]board.SlotFile{"bootA": set.A, "bootB": set.B} {
		slot := o.Slot(part)
		names, err := slot.Entries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != len(files)+1 { // + the base's board-producer.json
			t.Errorf("%s holds %v", part, names)
		}
		for _, file := range files {
			got, err := slot.Read(ctx, file.Name, int64(len(file.Data)))
			if err != nil || !bytes.Equal(got, file.Data) {
				t.Errorf("%s %s readback %v", part, file.Name, err)
			}
		}
	}
	files := o.Data(t)
	assignment, _ := board.AssignmentJSON(&b)
	if files["board.json"] != string(assignment) {
		t.Fatalf("board.json %q", files["board.json"])
	}
	if _, ok := files[localmode.RootFileName]; ok {
		t.Fatal("local root on DATA")
	}
	restore := t.TempDir()
	part := boardsdktest.ExtractPart(t, o.Parts["MAIN"])
	boardsdktest.Run(t, "btrfs", "check", "--readonly", part)
	boardsdktest.Run(t, "btrfs", "restore", part, restore)
	got, err := os.ReadFile(filepath.Join(restore, "preload", localmode.RootFileName))
	if err != nil {
		t.Fatal(err)
	}
	var back localmode.Root
	if err := json.Unmarshal(got, &back); err != nil || back.Validate() != nil || back.KID != root.KID {
		t.Fatalf("local-root.json %s: %v", got, err)
	}
	os.Remove(filepath.Join(restore, "preload", localmode.RootFileName))
	raw, err := os.ReadFile(filepath.Join(restore, "preload", desired.SeedFileName))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := desired.ParseSeed(raw)
	if err != nil || len(seed.Archives) != 2 {
		t.Fatalf("seed %v %+v", err, seed)
	}
	for _, a := range seed.Archives {
		if !strings.Contains(a.File, "-arm64-") {
			t.Fatalf("archive %s is not arm64", a.File)
		}
		if _, err := os.Stat(filepath.Join(restore, "preload", a.File)); err != nil {
			t.Fatal(err)
		}
	}
	if files["admrl-0000-installer"] != boardsdktest.NewAgent || files["admrl-token"] != "" {
		t.Fatal("agent or token")
	}
	if n := f.hits.Load(); n != 4 { // the shared verifier fetches the signed pair per slot (A, B)
		t.Fatalf("selector fetches %d", n)
	}
}

// An ISO carries local-root.json in /assets/preload next to seed.json.
func TestStandaloneAssembleISOLocalRoot(t *testing.T) {
	root := testLocalRoot()
	in, spec := standaloneIn(t, "iso", func(s *standalone.BuildSpec) { s.LocalRoot = root })
	out := t.TempDir()
	reg := shopRegistry(t)
	code, log := runAssembleTest(t, in, out, "", reg)
	if code != 0 {
		t.Fatalf("exit %d: %+v", code, log)
	}
	assets := filepath.Join(t.TempDir(), "assets")
	boardsdktest.Run(t, "xorriso", "-osirrox", "on", "-indev", filepath.Join(out, spec.Output), "-extract", "/assets", assets)
	media.MakeTreeWritable(assets)
	want, _ := json.Marshal(root)
	got, err := os.ReadFile(filepath.Join(assets, "preload", localmode.RootFileName))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("local-root.json %q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(assets, localmode.RootFileName)); !os.IsNotExist(err) {
		t.Fatal("local root outside preload")
	}
}

func TestStandaloneAssembleBoardRefusals(t *testing.T) {
	boardsdktest.RequireTools(t, "mkfs.vfat", "mkfs.ext4", "mkfs.btrfs", "mcopy")
	good := producerReceipt("nvidia-tegra234", boardsdktest.BaseRelease)
	for _, tc := range []struct {
		name    string
		edit    func(*updates.BoardArtifact)
		receipt string
		mutate  func(*standalone.BuildSpec)
		files   func(f *standaloneBoardFixture, in string)
		keys    string
		exit    int
		code    string
		msg     string
	}{
		{name: "unknown key", keys: "other=" + strings.Repeat("A", 43) + "=", exit: 1, code: "media", msg: "unknown board signing key"},
		{name: "tampered artifact", mutate: func(s *standalone.BuildSpec) {
			s.BoardFiles.Artifact = bytes.Replace(s.BoardFiles.Artifact, []byte(`"revision":1`), []byte(`"revision":2`), 1)
		}, exit: 1, code: "media", msg: "invalid board signature"},
		{name: "dev artifact", edit: func(b *updates.BoardArtifact) {
			b.Dev = &updates.BoardDev{Devices: []string{devA}, Expires: 4102444800}
		}, exit: 1, code: "media", msg: "dev board artifact"},
		{name: "other base release", receipt: producerReceipt("nvidia-tegra234", "base-other"), exit: 1, code: "media", msg: "base_release"},
		{name: "other target", receipt: producerReceipt("x86", boardsdktest.BaseRelease), exit: 1, code: "media", msg: "target"},
		{name: "no producer receipt", receipt: "-", exit: 1, code: "media", msg: "board-producer.json"},
		{name: "dtb is not the artifact's", files: func(f *standaloneBoardFixture, in string) {
			os.WriteFile(filepath.Join(in, "board.dtb"), append(f.dtb, 0), 0o644)
		}, mutate: func(s *standalone.BuildSpec) {}, exit: 1, code: "media", msg: "sha256"},
		{name: "spec sha differs from artifact", mutate: func(s *standalone.BuildSpec) { s.BoardFiles.DTB.SHA256 = strings.Repeat("e", 64) }, exit: 1, code: "media", msg: "not the ones the artifact names"},
		{name: "no boot signature file", mutate: func(s *standalone.BuildSpec) { s.BoardFiles.BootSignature = nil }, exit: 1, code: "media", msg: "boot signature"},
		{name: "selector tampered", files: func(f *standaloneBoardFixture, in string) { f.selector = []byte("admiral-dtb-path/v1\nevil.dtb\n") }, exit: 1, code: "media", msg: "board"},
		{name: "artifact not JSON", mutate: func(s *standalone.BuildSpec) { s.BoardFiles.Artifact = json.RawMessage(`{"board_id":"x","nope":1}`) }, exit: 2, code: "spec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStandaloneBoardFixture(t, tc.edit)
			receipt := good
			if tc.receipt == "-" {
				receipt = ""
			} else if tc.receipt != "" {
				receipt = tc.receipt
			}
			in, _ := standaloneBoardIn(t, f, receipt, tc.mutate)
			if tc.files != nil {
				tc.files(f, in)
			}
			deps := f.deps(shopRegistry(t))
			if tc.keys != "" {
				deps.BoardKeys = func(bool) string { return tc.keys }
			}
			out := t.TempDir()
			code, log := runAssembleTestDeps(t, in, out, "", deps)
			last := log[len(log)-1]
			if code != tc.exit || last.Stage != "error" || last.Code != tc.code || !strings.Contains(last.Message, tc.msg) {
				t.Fatalf("exit %d, last %+v; want %d %s %q", code, last, tc.exit, tc.code, tc.msg)
			}
			if entries, _ := os.ReadDir(out); len(entries) != 0 {
				t.Fatalf("out holds %v", entries)
			}
			for _, p := range log {
				if p.Stage == "pull" {
					t.Fatal("a board refusal happened after the image pull")
				}
			}
		})
	}
}

// Production media (no endpoints) verify with the production board keys,
// any other build with the staging list; neither list holds the other's keys.
func TestStandaloneBoardKeysPerEnvironment(t *testing.T) {
	prod, err := board.ParseKeys(boardKeys(true))
	if err != nil || len(prod) != 1 || prod["gh-prod-v1"] == nil {
		t.Fatalf("production keys %v %v", prod, err)
	}
	stg, err := board.ParseKeys(boardKeys(false))
	if err != nil || len(stg) != 2 || stg["gh-staging-v1"] == nil || stg["board-custom-staging-v1"] == nil {
		t.Fatalf("staging keys %v %v", stg, err)
	}
	for kid := range prod {
		if stg[kid] != nil {
			t.Fatalf("%s in both lists", kid)
		}
	}
}

// A triple-signed artifact passes the standalone strict decoder; unknown
// members and trailing data do not.
func TestDecodeArtifactStrict(t *testing.T) {
	f := newStandaloneBoardFixture(t, nil)
	raw, _ := json.Marshal(f.artifact)
	if _, err := decodeArtifact(raw); err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	json.Unmarshal(raw, &m)
	m["signatures"] = json.RawMessage(`[{"alg":"Ed25519","kid":"` + f.artifact.KeyID + `","sig":"` + "AAAA" + `"}]`)
	withList, _ := json.Marshal(m)
	if _, err := decodeArtifact(withList); err != nil {
		t.Fatalf("tagged list refused: %v", err)
	}
	m["unknown"] = json.RawMessage(`1`)
	unknown, _ := json.Marshal(m)
	for name, bad := range map[string][]byte{"unknown member": unknown, "trailing data": append(append([]byte(nil), raw...), []byte(` {}`)...), "not JSON": []byte(`nope`)} {
		if _, err := decodeArtifact(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
