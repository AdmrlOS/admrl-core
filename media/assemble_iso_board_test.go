package media

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// arm64ISOBase builds the arm64 installer layout of design 3.1 as a plain
// ISO9660 volume (no El Torito, no system area), like build-installer-arm64.sh.
func arm64ISOBase(t *testing.T, extra map[string]string) string {
	t.Helper()
	requireTools(t, "xorriso")
	root := t.TempDir()
	files := map[string]string{
		"admiral_installer_media":      "",
		"Image":                        "KERNEL",
		"rootfs.cpio":                  "CPIO",
		"EFI/BOOT/BOOTAA64.EFI":        "GRUB",
		"assets/partition-layout.json": `{"boot":1073741824}`,
		"assets/admrl-0000-installer":  "BAKED",
		"assets/README":                "keep",
	}
	for k, v := range extra {
		files[k] = v
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0755)
		os.WriteFile(p, []byte(content), 0644)
	}
	iso := filepath.Join(t.TempDir(), "admiral-nvidia-tegra234.iso")
	run(t, "xorriso", "-as", "mkisofs", "-r", "-J", "-volid", "ADMIRAL_ISO", "-o", iso, root)
	if ok, err := isoBootless(iso); err != nil || !ok {
		t.Fatalf("fixture is not boot-record free: %v %v", ok, err)
	}
	return iso
}

func testBoardFiles() map[string][]byte {
	out := map[string][]byte{}
	for _, n := range BoardFileNames {
		out[n] = []byte("TEST " + n)
	}
	return out
}

// isoTree lists every regular file of an ISO (path -> content).
func isoTree(t *testing.T, iso string) map[string]string {
	t.Helper()
	dir := extractISO(t, iso, "/")
	MakeTreeWritable(dir)
	out := map[string]string{}
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			b, _ := os.ReadFile(p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

func TestToolsISOBootlessBoardAssembly(t *testing.T) {
	base := arm64ISOBase(t, nil)
	scratch := t.TempDir()
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	board := testBoardFiles()
	out, err := Assemble(context.Background(), Job{
		Format: "iso", Base: base, Scratch: scratch, Agent: agent, Token: "tok", InstallerMode: true,
		InstallPolicy: json.RawMessage(`{"version":1}`),
		Files:         map[string][]byte{"board.json": []byte(`{"board_id":"x"}`)},
		BoardFiles:    board,
	}, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	got := isoTree(t, out)
	want := map[string]string{
		"admiral_installer_media":      "",
		"Image":                        "KERNEL",
		"rootfs.cpio":                  "CPIO",
		"EFI/BOOT/BOOTAA64.EFI":        "GRUB",
		"assets/partition-layout.json": `{"boot":1073741824}`,
		"assets/README":                "keep",
		"assets/admrl-0000-installer":  "NEW-AGENT",
		"assets/admrl-token":           "tok",
		"assets/install_mode":          "enabled",
		"assets/install-policy.json":   "{\"version\":1}\n",
		"assets/board.json":            `{"board_id":"x"}`,
	}
	for n, b := range board {
		want["assets/"+n] = string(b)
	}
	var gotNames, wantNames []string
	for n := range got {
		gotNames = append(gotNames, n)
	}
	for n := range want {
		wantNames = append(wantNames, n)
	}
	sort.Strings(gotNames)
	sort.Strings(wantNames)
	if strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("tree %v\nwant %v", gotNames, wantNames)
	}
	for n, c := range want {
		if got[n] != c {
			t.Errorf("%s = %q, want %q", n, got[n], c)
		}
	}
	// Still a plain data volume: no boot records were invented.
	if ok, err := isoBootless(out); err != nil || !ok {
		t.Fatalf("output has boot records: %v %v", ok, err)
	}
	if !strings.Contains(run(t, "xorriso", "-indev", out, "-pvd_info"), "ADMIRAL_ISO") {
		t.Fatal("volume id")
	}
	if left, _ := filepath.Glob(filepath.Join(scratch, "*-*")); len(left) != 1 || left[0] != out {
		t.Fatalf("scratch %v", left)
	}
}

// A boot-record-free ISO without board files repacks plain too.
func TestToolsISOBootlessNoBoard(t *testing.T) {
	base := arm64ISOBase(t, nil)
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	// Without BoardFiles (not an arm64 board job) a base lacking
	// isolinux.bin keeps the old behaviour: the hybrid rebuild fails, it is
	// never silently repacked as a plain unbootable ISO.
	scratch := t.TempDir()
	out, err := Assemble(context.Background(), Job{Format: "iso", Base: base, Scratch: scratch, Agent: agent}, Hooks{})
	if err == nil || out != "" {
		t.Fatalf("non-board bootless base assembled: %q %v", out, err)
	}
	if m, _ := filepath.Glob(filepath.Join(scratch, "*.iso")); len(m) != 0 {
		t.Fatalf("output left behind: %v", m)
	}
}

func TestISOBoardRefusals(t *testing.T) {
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("NEW-AGENT"), 0755)
	// Job-level refusals: checked before anything is extracted, on a base
	// that would otherwise assemble.
	base := arm64ISOBase(t, nil)
	for name, tc := range map[string]struct {
		mutate func(*Job)
		msg    string
	}{
		"img format":        {func(j *Job) { j.Format = "img" }, "ISO only"},
		"missing file":      {func(j *Job) { delete(j.BoardFiles, "board-dispatch-v1.json") }, "exactly"},
		"empty file":        {func(j *Job) { j.BoardFiles["admrl-dtb.path"] = nil }, "missing or empty"},
		"extra file":        {func(j *Job) { j.BoardFiles["other.dtb"] = []byte("x") }, "exactly"},
		"renamed file":      {func(j *Job) { delete(j.BoardFiles, "board.dtb"); j.BoardFiles["board.DTB"] = []byte("x") }, "missing or empty"},
		"provisioning .dtb": {func(j *Job) { j.Files = map[string][]byte{"evil.dtb": []byte("x")} }, "is a board file"},
	} {
		t.Run(name, func(t *testing.T) {
			scratch := t.TempDir()
			j := Job{Format: "iso", Base: base, Scratch: scratch, Agent: agent, BoardFiles: testBoardFiles()}
			tc.mutate(&j)
			if _, err := Assemble(context.Background(), j, Hooks{}); err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("err %v, want %q", err, tc.msg)
			}
			if left, _ := os.ReadDir(scratch); len(left) != 0 {
				t.Fatalf("scratch touched: %v", left)
			}
		})
	}
	// Base-level refusals: no output is produced.
	t.Run("hybrid base", func(t *testing.T) {
		scratch := t.TempDir()
		_, err := Assemble(context.Background(), Job{Format: "iso", Base: fixtureISO(t), Scratch: scratch, Agent: agent, BoardFiles: testBoardFiles()}, Hooks{})
		if err == nil || !strings.Contains(err.Error(), "without boot records") {
			t.Fatalf("err %v", err)
		}
		if left, _ := os.ReadDir(scratch); len(left) != 0 {
			t.Fatalf("scratch %v", left)
		}
	})
	t.Run("base already holds a board file", func(t *testing.T) {
		scratch := t.TempDir()
		base := arm64ISOBase(t, map[string]string{"assets/Board.dtb": "OLD"})
		_, err := Assemble(context.Background(), Job{Format: "iso", Base: base, Scratch: scratch, Agent: agent, BoardFiles: testBoardFiles()}, Hooks{})
		if err == nil || !strings.Contains(err.Error(), "already holds") {
			t.Fatalf("err %v", err)
		}
		if left, _ := os.ReadDir(scratch); len(left) != 0 {
			t.Fatalf("scratch %v", left)
		}
	})
}

// The hybrid path is chosen by isolinux/isolinux.bin (fixtureISO itself has
// no boot records); isoBootless only decides for bases without it.
func TestISOBootlessDetection(t *testing.T) {
	requireTools(t, "xorriso", "mkfs.vfat")
	// fixtureISO rebuilt by the x86 path carries El Torito: not bootless.
	agent := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(agent, []byte("A"), 0755)
	x86, err := Assemble(context.Background(), Job{Format: "iso", Base: fixtureISO(t), Scratch: t.TempDir(), Agent: agent}, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := isoBootless(x86); err != nil || ok {
		t.Fatalf("x86 hybrid ISO reported bootless: %v %v", ok, err)
	}
	dir := t.TempDir()
	// El Torito alone (no system area).
	et := filepath.Join(dir, "et")
	os.MkdirAll(filepath.Join(et, "isolinux"), 0755)
	os.WriteFile(filepath.Join(et, "isolinux", "isolinux.bin"), make([]byte, 2048), 0644)
	etISO := filepath.Join(dir, "et.iso")
	run(t, "xorriso", "-as", "mkisofs", "-r", "-J", "-eltorito-boot", "isolinux/isolinux.bin", "-no-emul-boot", "-o", etISO, et)
	if ok, err := isoBootless(etISO); err != nil || ok {
		t.Fatalf("El Torito ISO reported bootless: %v %v", ok, err)
	}
	// A system area alone (GPT appended partition, no El Torito) is a boot record.
	plain := filepath.Join(dir, "p")
	os.MkdirAll(plain, 0755)
	os.WriteFile(filepath.Join(plain, "x"), []byte("x"), 0644)
	efi := filepath.Join(dir, "efi.img")
	os.WriteFile(efi, nil, 0644)
	os.Truncate(efi, 2<<20)
	run(t, "mkfs.vfat", efi)
	sys := filepath.Join(dir, "sys.iso")
	run(t, "xorriso", "-as", "mkisofs", "-r", "-J", "-append_partition", "2", "0xef", efi, "-appended_part_as_gpt", "-o", sys, plain)
	if ok, err := isoBootless(sys); err != nil || ok {
		t.Fatalf("system-area ISO reported bootless: %v %v", ok, err)
	}
	// Not an ISO at all.
	junk := filepath.Join(dir, "junk")
	os.WriteFile(junk, bytes.Repeat([]byte{0}, 40000), 0644)
	if ok, _ := isoBootless(junk); ok {
		t.Fatal("zeros reported bootless")
	}
	if _, err := isoBootless(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file")
	}
}
