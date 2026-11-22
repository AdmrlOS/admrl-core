package media

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Tool tests run the real userspace filesystem tools against small images the
// test generates itself. They need no root, loop device or mount and are
// skipped only when a tool is not installed (run them in the Shipwright test
// image or a Debian trixie container with the Dockerfile's pinned packages).
func requireTools(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range append([]string{"sfdisk"}, names...) {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s not installed", name)
		}
	}
	t.Setenv("MTOOLS_SKIP_CHECK", "1")
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// testImage is a GPT image with named partitions of the given MiB sizes.
type testImage struct {
	path  string
	parts map[string]Partition
	num   map[string]int
}

func newTestImage(t *testing.T, layout ...string) testImage {
	t.Helper()
	img := filepath.Join(t.TempDir(), "base.img")
	script, total := "label: gpt\n", 2
	for _, l := range layout {
		name, mib, _ := strings.Cut(l, "=")
		script += fmt.Sprintf("size=%sMiB, name=%s\n", mib, name)
		var n int
		fmt.Sscan(mib, &n)
		total += n
	}
	if err := os.WriteFile(img, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, int64(total)<<20); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sfdisk", "-q", img)
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sfdisk: %v %s", err, out)
	}
	return readTestImage(t, img)
}

func readTestImage(t *testing.T, img string) testImage {
	t.Helper()
	ti := testImage{path: img, parts: map[string]Partition{}, num: map[string]int{}}
	var sf Table
	if err := json.Unmarshal([]byte(run(t, "sfdisk", "-J", img)), &sf); err != nil {
		t.Fatal(err)
	}
	for i, p := range sf.PartitionTable.Partitions {
		ti.parts[p.Name] = Partition{Image: img, Offset: p.Start * 512, Size: p.Size * 512}
		ti.num[p.Name] = i + 1
	}
	return ti
}

// format makes a filesystem in a separate file and copies it into the partition.
func (ti testImage) format(t *testing.T, name, mkfs string, args ...string) {
	t.Helper()
	p := ti.parts[name]
	fs := filepath.Join(t.TempDir(), "fs")
	if err := os.WriteFile(fs, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(fs, p.Size); err != nil {
		t.Fatal(err)
	}
	run(t, mkfs, append(args, fs)...)
	data, err := os.ReadFile(fs)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p.Image, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(data, p.Offset); err != nil {
		t.Fatal(err)
	}
}

func (ti testImage) ext4Put(t *testing.T, name, file, content string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	run(t, "debugfs", "-w", "-R", "write "+src+" "+file, ti.parts[name].Spec())
}

func stageDir(t *testing.T, files map[string]string, modes map[string]os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		mode := os.FileMode(0644)
		if m, ok := modes[name]; ok {
			mode = m
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestToolsExt4WriteDirReplacesAndReadsBack(t *testing.T) {
	requireTools(t, "mkfs.ext4", "debugfs", "e2fsck")
	ti := newTestImage(t, "data=16")
	ti.format(t, "data", "mkfs.ext4", "-q", "-F", "-L", "ADMRL-DATA")
	ti.ext4Put(t, "data", "admrl-0000-installer", "BSP-AGENT")
	ti.ext4Put(t, "data", "admrl-arm64-v00041", "OLD")
	ti.ext4Put(t, "data", "keep.txt", "keep")
	p := ti.parts["data"]
	stage := stageDir(t, map[string]string{"admrl-0000-installer": "NEW-AGENT", "config.json": "{}", "admrl-token": "tok"}, map[string]os.FileMode{"admrl-0000-installer": 0755, "config.json": 0600})
	ctx := context.Background()
	if err := Ext4WriteDir(ctx, p, stage, []string{"admrl-arm64-v00041"}); err != nil {
		t.Fatal(err)
	}
	entries, err := Ext4List(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{"admrl-0000-installer": 0100755, "config.json": 0100600, "admrl-token": 0100644, "keep.txt": 0100600, "lost+found": 040700}
	for name, mode := range want {
		if entries[name] != mode {
			t.Errorf("%s mode %o, want %o (all %v)", name, entries[name], mode, entries)
		}
	}
	if _, ok := entries["admrl-arm64-v00041"]; ok || len(entries) != len(want) {
		t.Errorf("entries %v", entries)
	}
	for name, content := range map[string]string{"admrl-0000-installer": "NEW-AGENT", "config.json": "{}", "keep.txt": "keep"} {
		got, err := Ext4Read(ctx, p, name, 64)
		if err != nil || string(got) != content {
			t.Errorf("%s = %q %v", name, got, err)
		}
	}
	if _, err := Ext4Read(ctx, p, "missing", 64); err == nil {
		t.Error("missing file read without error")
	}
	run(t, "e2fsck", "-fn", p.Spec())
}

// debugfs exits 0 when its commands fail; the writer must not trust that.
func TestToolsExt4WriteDirFailuresAreErrors(t *testing.T) {
	requireTools(t, "mkfs.ext4", "debugfs", "e2fsck")
	ctx := context.Background()
	t.Run("ENOSPC", func(t *testing.T) {
		ti := newTestImage(t, "data=4")
		ti.format(t, "data", "mkfs.ext4", "-q", "-F")
		stage := stageDir(t, map[string]string{"big": strings.Repeat("x", 6<<20)}, nil)
		if err := Ext4WriteDir(ctx, ti.parts["data"], stage, nil); err == nil {
			t.Fatal("ENOSPC accepted")
		}
	})
	t.Run("target is a directory", func(t *testing.T) {
		ti := newTestImage(t, "data=8")
		ti.format(t, "data", "mkfs.ext4", "-q", "-F")
		run(t, "debugfs", "-w", "-R", "mkdir install-policy.json", ti.parts["data"].Spec())
		stage := stageDir(t, map[string]string{"install-policy.json": "{}"}, nil)
		if err := Ext4WriteDir(ctx, ti.parts["data"], stage, nil); err == nil || !strings.Contains(err.Error(), "install-policy.json") {
			t.Fatalf("directory target: %v", err)
		}
	})
	t.Run("not ext4", func(t *testing.T) {
		ti := newTestImage(t, "data=8")
		ti.format(t, "data", "mkfs.vfat")
		if err := Ext4WriteDir(ctx, ti.parts["data"], stageDir(t, map[string]string{"a": "b"}, nil), nil); err == nil || !strings.Contains(err.Error(), "ext4") {
			t.Fatalf("FAT DATA: %v", err)
		}
	})
	t.Run("filesystem larger than partition", func(t *testing.T) {
		ti := newTestImage(t, "data=8", "main=8")
		ti.format(t, "data", "mkfs.ext4", "-q", "-F")
		short := ti.parts["data"]
		short.Size = 4 << 20
		if err := Ext4WriteDir(ctx, short, stageDir(t, map[string]string{"a": "b"}, nil), nil); err == nil || !strings.Contains(err.Error(), "partition") {
			t.Fatalf("oversized filesystem: %v", err)
		}
	})
}

func TestToolsFATSlotCreateListRead(t *testing.T) {
	requireTools(t, "mkfs.vfat", "mdir", "mcopy", "mtype", "mmd")
	ti := newTestImage(t, "bootA=40")
	ti.format(t, "bootA", "mkfs.vfat", "-F", "32", "-n", "BOOT")
	p := ti.parts["bootA"]
	run(t, "mmd", "-i", p.Mtools(), "::/EFI")
	slot := FATSlot{p, t.TempDir()}
	ctx := context.Background()
	data := bytes.Repeat([]byte{0, 1, 2, 0xff}, 50000)
	for _, name := range []string{"board.dtb", "board-artifact-v2.json"} {
		if err := slot.Create(ctx, name, data); err != nil {
			t.Fatal(err)
		}
		got, err := slot.Read(ctx, name, int64(len(data)))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s readback %d bytes, %v", name, len(got), err)
		}
	}
	if err := slot.Create(ctx, "board.dtb", []byte("again")); err == nil {
		t.Fatal("existing file overwritten")
	}
	if _, err := slot.Read(ctx, "board.dtb", 10); err == nil {
		t.Fatal("read past limit accepted")
	}
	names, err := slot.Entries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "EFI/,board.dtb,board-artifact-v2.json" {
		t.Fatalf("entries %q", names)
	}
	full := newTestImage(t, "bootA=40")
	full.format(t, "bootA", "mkfs.vfat", "-F", "32")
	if err := (FATSlot{full.parts["bootA"], t.TempDir()}).Create(ctx, "big", make([]byte, 45<<20)); err == nil {
		t.Fatal("disk full accepted")
	}
}

func TestToolsMainRecreatedWithPreload(t *testing.T) {
	requireTools(t, "mkfs.ext4", "mkfs.btrfs", "btrfs")
	ti := newTestImage(t, "data=8", "main=120")
	ti.format(t, "data", "mkfs.ext4", "-q", "-F")
	ti.format(t, "main", "mkfs.btrfs", "-q", "-f", "-L", "ADMRL-MAIN")
	base := ti.parts["main"]
	fsid, label, err := btrfsIdentity(base)
	if err != nil || label != "ADMRL-MAIN" || len(fsid) != 36 {
		t.Fatalf("identity %q %q %v", fsid, label, err)
	}
	dataBefore := sha256File(t, ti.path, ti.parts["data"])
	tar := filepath.Join(t.TempDir(), "nginx-amd64-sha256-x.tar")
	tarData := bytes.Repeat([]byte("layer"), 30<<20/5)
	if err := os.WriteFile(tar, tarData, 0644); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	ctx := context.Background()
	if err := writeMain(ctx, ti.path, ti.num["main"], map[string][]byte{"workload.json": []byte(`{"image":"nginx"}`)}, []string{tar}, scratch); err != nil {
		t.Fatal(err)
	}
	run(t, "sfdisk", "-V", ti.path)
	after := readTestImage(t, ti.path)
	grown := after.parts["main"]
	if grown.Offset != base.Offset || grown.Size < int64(len(tarData))+200<<20 {
		t.Fatalf("main %+v, base %+v", grown, base)
	}
	if got, gotLabel, _ := btrfsIdentity(grown); got != fsid || gotLabel != label {
		t.Fatalf("identity %s %s, want %s %s", got, gotLabel, fsid, label)
	}
	if sha256File(t, ti.path, ti.parts["data"]) != dataBefore {
		t.Fatal("DATA changed")
	}
	part := extractPart(t, grown)
	run(t, "btrfs", "check", "--readonly", part)
	out := t.TempDir()
	run(t, "btrfs", "restore", part, out)
	if got, _ := os.ReadFile(filepath.Join(out, "preload", "workload.json")); string(got) != `{"image":"nginx"}` {
		t.Fatalf("workload.json %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "preload", filepath.Base(tar))); !bytes.Equal(got, tarData) {
		t.Fatal("tar differs")
	}
	if _, err := os.Stat(tar); err != nil {
		t.Fatal("tar consumed although not owned")
	}
	if left, _ := os.ReadDir(scratch); len(left) != 0 {
		t.Fatalf("scratch holds %v", left)
	}
}

func TestToolsMainRefusesBaseWithContent(t *testing.T) {
	requireTools(t, "mkfs.btrfs", "btrfs")
	for name, content := range map[string]map[string]string{
		"user data":       {"data.bin": "x"},
		"preloaded image": {"preload/old.tar": "x"},
		"wrong boot slot": {"boot_slot.txt": "boot_slot=B\n"},
	} {
		t.Run(name, func(t *testing.T) {
			ti := newTestImage(t, "main=120")
			root := t.TempDir()
			for f, c := range content {
				os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0755)
				os.WriteFile(filepath.Join(root, f), []byte(c), 0644)
			}
			ti.format(t, "main", "mkfs.btrfs", "-q", "-f", "--rootdir", root)
			before := sha256File(t, ti.path, Partition{Image: ti.path, Size: 1 << 40})
			err := writeMain(context.Background(), ti.path, ti.num["main"], map[string][]byte{"workload.json": []byte(`{}`)}, nil, t.TempDir())
			if CodeOf(err, "") != CodeBaseMainNotEmpty {
				t.Fatalf("code %q: %v", CodeOf(err, ""), err)
			}
			if sha256File(t, ti.path, Partition{Image: ti.path, Size: 1 << 40}) != before {
				t.Fatal("image changed before the refusal")
			}
		})
	}
	t.Run("boot slot hint is carried", func(t *testing.T) {
		ti := newTestImage(t, "main=120")
		root := t.TempDir()
		os.WriteFile(filepath.Join(root, "boot_slot.txt"), []byte("boot_slot=A\n"), 0644)
		os.Mkdir(filepath.Join(root, "images"), 0755)
		ti.format(t, "main", "mkfs.btrfs", "-q", "-f", "--rootdir", root)
		if err := writeMain(context.Background(), ti.path, ti.num["main"], map[string][]byte{"workload.json": []byte(`{}`)}, nil, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()
		run(t, "btrfs", "restore", extractPart(t, readTestImage(t, ti.path).parts["main"]), out)
		if got, _ := os.ReadFile(filepath.Join(out, "boot_slot.txt")); string(got) != "boot_slot=A\n" {
			t.Fatalf("boot_slot.txt %q", got)
		}
		for _, d := range []string{"images", "preload"} {
			if info, err := os.Stat(filepath.Join(out, d)); err != nil || !info.IsDir() {
				t.Fatalf("%s: %v", d, err)
			}
		}
	})
}

func sha256File(t *testing.T, path string, p Partition) [32]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	end := p.Offset + p.Size
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	return sha256.Sum256(data[p.Offset:end])
}

func extractPart(t *testing.T, p Partition) string {
	t.Helper()
	data, err := os.ReadFile(p.Image)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "part")
	if err := os.WriteFile(out, data[p.Offset:p.Offset+p.Size], 0600); err != nil {
		t.Fatal(err)
	}
	return out
}

// btrfs-progs 7 prints "Restoring <target>//<path>" where 6.x printed one slash.
func TestBtrfsRestoreNamesBothFormats(t *testing.T) {
	for _, out := range []string{
		"Restoring /nonexistent-restore-target/images\nRestoring /nonexistent-restore-target/boot_slot.txt\nDone searching\n",
		"This is a dry-run, no files are going to be restored\nRestoring /nonexistent-restore-target//boot_slot.txt\nRestoring /nonexistent-restore-target//images\n",
	} {
		if got := strings.Join(btrfsRestoreNames(out), ","); got != "boot_slot.txt,images" {
			t.Fatalf("names %q from %q", got, out)
		}
	}
}
