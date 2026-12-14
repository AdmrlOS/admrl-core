package boardsdktest

// GPT test images built with the real userspace filesystem tools (no root,
// loop device or mount): the base media of the board, assembler and slot
// tests. Every helper skips when a tool is not installed.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/media"
)

// RequireTools skips unless sfdisk and every named tool is installed, and
// lets mtools run on images that are not DOS-aligned.
func RequireTools(t testing.TB, names ...string) {
	t.Helper()
	for _, name := range append([]string{"sfdisk"}, names...) {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s not installed", name)
		}
	}
	t.Setenv("MTOOLS_SKIP_CHECK", "1")
}

// Run runs a tool and returns its combined output; a failure ends the test.
func Run(t testing.TB, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// Image is a GPT image with named partitions.
type Image struct {
	Path  string
	Parts map[string]media.Partition
	Num   map[string]int
}

// NewImage makes a GPT image with partitions "name=MiB".
func NewImage(t testing.TB, layout ...string) Image {
	t.Helper()
	RequireTools(t)
	img := filepath.Join(t.TempDir(), "base.img")
	script, total := "label: gpt\n", 2
	for _, l := range layout {
		name, mib, _ := strings.Cut(l, "=")
		script += fmt.Sprintf("size=%sMiB, name=%s\n", mib, name)
		var n int
		fmt.Sscan(mib, &n)
		total += n
	}
	if err := os.WriteFile(img, nil, 0o600); err != nil {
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
	return ReadImage(t, img)
}

// ReadImage reads the partition table of img (MAIN may have grown).
func ReadImage(t testing.TB, img string) Image {
	t.Helper()
	ti := Image{Path: img, Parts: map[string]media.Partition{}, Num: map[string]int{}}
	var sf media.Table
	if err := json.Unmarshal([]byte(Run(t, "sfdisk", "-J", img)), &sf); err != nil {
		t.Fatal(err)
	}
	for i, p := range sf.PartitionTable.Partitions {
		ti.Parts[p.Name] = media.Partition{Image: img, Offset: p.Start * 512, Size: p.Size * 512}
		ti.Num[p.Name] = i + 1
	}
	return ti
}

// Format makes a filesystem in a separate file and copies it into the partition.
func (ti Image) Format(t testing.TB, name, mkfs string, args ...string) {
	t.Helper()
	p := ti.Parts[name]
	fs := filepath.Join(t.TempDir(), "fs")
	if err := os.WriteFile(fs, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(fs, p.Size); err != nil {
		t.Fatal(err)
	}
	Run(t, mkfs, append(args, fs)...)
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

// Ext4Put writes one file into an ext4 partition.
func (ti Image) Ext4Put(t testing.TB, name, file, content string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	Run(t, "debugfs", "-w", "-R", "write "+src+" "+file, ti.Parts[name].Spec())
}

// BakedData is what a real ADMRL-DATA partition holds before assembly: the
// agent baked into the BSP, an older agent and an unrelated file.
var BakedData = map[string]string{
	"admrl-0000-installer": "BSP-BAKED-AGENT",
	"admrl-arm64-v00041":   "OLD-AGENT",
	"preserved.txt":        "keep",
}

// NewAgent is the agent binary the tests inject.
const NewAgent = "INJECTED-AGENT-BYTES"

// RealBase is a GPT base image like the BSP's: FAT boot slots, ext4 DATA with
// a baked agent, an old agent and an unrelated file, and an empty btrfs MAIN.
func RealBase(t testing.TB, layout ...string) Image {
	t.Helper()
	RequireTools(t, "mkfs.vfat", "mkfs.ext4", "mkfs.btrfs", "btrfs", "debugfs", "e2fsck", "mdir", "mcopy", "mtype", "mmd")
	if len(layout) == 0 {
		layout = []string{"bootA=40", "bootB=40", "DATA=16", "MAIN=120"}
	}
	ti := NewImage(t, layout...)
	for name := range ti.Parts {
		switch {
		case strings.HasPrefix(name, "boot"):
			ti.Format(t, name, "mkfs.vfat", "-F", "32")
		case name == "DATA":
			ti.Format(t, name, "mkfs.ext4", "-q", "-F", "-L", "ADMRL-DATA")
			for n, c := range BakedData {
				ti.Ext4Put(t, name, n, c)
			}
		case name == "MAIN":
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "boot_slot.txt"), []byte("boot_slot=A\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ti.Format(t, name, "mkfs.btrfs", "-q", "-f", "-L", "ADMRL-MAIN", "--rootdir", root)
		}
	}
	return ti
}

// Take copies the base, as the private download that assembly consumes.
func (ti Image) Take(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(ti.Path)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "download.img")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// At re-reads the partition table of an output image.
func (ti Image) At(t testing.TB, img string) Image {
	t.Helper()
	out := ReadImage(t, img)
	out.Num = ti.Num
	return out
}

// Data lists the regular files of DATA and checks the filesystem.
func (ti Image) Data(t testing.TB) map[string]string {
	t.Helper()
	ctx := context.Background()
	entries, err := media.Ext4List(ctx, ti.Parts["DATA"])
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for name, mode := range entries {
		if mode&0o170000 != 0o100000 {
			continue
		}
		b, err := media.Ext4Read(ctx, ti.Parts["DATA"], name, 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(b)
	}
	Run(t, "e2fsck", "-fn", ti.Parts["DATA"].Spec())
	return files
}

// Slot is the named partition as a boot slot.
func (ti Image) Slot(name string) media.FATSlot {
	return media.FATSlot{P: ti.Parts[name], Scratch: os.TempDir()}
}

// SHA256File is the sha256 of partition p's bytes of the file at path.
func SHA256File(t testing.TB, path string, p media.Partition) [32]byte {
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

// ExtractPart copies partition p into a file of its own.
func ExtractPart(t testing.TB, p media.Partition) string {
	t.Helper()
	data, err := os.ReadFile(p.Image)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "part")
	if err := os.WriteFile(out, data[p.Offset:p.Offset+p.Size], 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// PutFAT creates files (and their directories) in a FAT partition.
func PutFAT(t testing.TB, p media.Partition, files map[string]string) {
	t.Helper()
	ctx := context.Background()
	slot := media.FATSlot{P: p, Scratch: t.TempDir()}
	dirs := map[string]bool{}
	for name := range files {
		for d := path.Dir(name); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	sorted := make([]string, 0, len(dirs))
	for d := range dirs {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted) // a parent path sorts before its children
	for _, d := range sorted {
		if _, _, err := media.Tool(ctx, nil, "mmd", "-i", p.Mtools(), "::/"+d); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		if err := slot.Create(ctx, name, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
}

// LoaderESPFiles is a finalized ESP (admiral-boot wave 2 first boot): the
// loader at the removable name and under EFI/admiral-boot, two record copies,
// the GRUB loader kept next to them and one more GRUB-era file.
var LoaderESPFiles = map[string]string{
	"EFI/BOOT/BOOTX64.EFI":              "loader",
	"EFI/admiral-boot/admiral-boot.efi": "loader",
	"EFI/admiral-boot/r0/record":        "record",
	"EFI/admiral-boot/r1/record":        strings.Repeat("\x00", 512),
	"EFI/admiral-boot/grub/BOOTX64.EFI": "grub",
	"EFI/grub/grub.cfg":                 "cfg",
}

// LoaderSlotFiles is a boot slot of a base that carries its own statement.
var LoaderSlotFiles = map[string]string{
	"bzImage":     "kernel",
	"rootfs.cpio": "initrd",
	"boot.stmt":   "statement",
	"boot.sigs":   "signatures",
}

// LoaderBoardBase is a finalized loader ESP with slots holding kernel and
// initrd only: the shared image publishes no slot statement of its own.
func LoaderBoardBase(t testing.TB) Image {
	t.Helper()
	ti := RealBase(t, "efi=40", "bootA=40", "bootB=40", "DATA=16", "MAIN=120")
	ti.Format(t, "efi", "mkfs.vfat", "-F", "32")
	PutFAT(t, ti.Parts["efi"], LoaderESPFiles)
	for _, p := range []string{"bootA", "bootB"} {
		PutFAT(t, ti.Parts[p], map[string]string{"Image": "kernel", "rootfs.cpio": "initrd"})
	}
	return ti
}

// GRUBBoardBase is the same layout holding only GRUB-era files on the ESP.
func GRUBBoardBase(t testing.TB) Image {
	t.Helper()
	ti := RealBase(t, "efi=40", "bootA=40", "bootB=40", "DATA=16", "MAIN=120")
	ti.Format(t, "efi", "mkfs.vfat", "-F", "32")
	PutFAT(t, ti.Parts["efi"], map[string]string{"EFI/BOOT/BOOTAA64.EFI": "grub", "EFI/grub/grub.cfg": "cfg"})
	for _, p := range []string{"bootA", "bootB"} {
		PutFAT(t, ti.Parts[p], map[string]string{"Image": "kernel", "rootfs.cpio": "initrd"})
	}
	return ti
}

// StatementBase is a GPT base whose slots carry a statement of their own,
// plus DATA and MAIN, like the BSP's loader image.
func StatementBase(t testing.TB) Image {
	t.Helper()
	ti := RealBase(t, "efi=40", "bootA=40", "bootB=40", "DATA=16", "MAIN=120")
	ti.Format(t, "efi", "mkfs.vfat", "-F", "32")
	PutFAT(t, ti.Parts["efi"], LoaderESPFiles)
	PutFAT(t, ti.Parts["bootA"], LoaderSlotFiles)
	PutFAT(t, ti.Parts["bootB"], LoaderSlotFiles)
	return ti
}
