package onboard

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/kit.json")

func fixtureKit() Kit {
	return Kit{
		Version:    KitVersion,
		CaptureID:  "edge-07-20261105-1a2b3c",
		Hostname:   "edge-07",
		OSRelease:  "Ubuntu 24.04.1 LTS",
		Arch:       "amd64",
		Kernel:     "6.8.0-45-generic",
		CapturedAt: time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC),
		ImageRef:   "admrl.local/pre-admiral:edge-07-20261105",
		Disk: Disk{
			Model: "QEMU HARDDISK", Serial: "drive-scsi0", Bytes: 64424509440, Table: "gpt",
			DiskGUID: "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f", SectorSize: 512,
			Partitions: []Partition{
				{Index: 1, Start: 1048576, Size: 1127219200, TypeGUID: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", PartGUID: "0b6f7a3e-2c1d-4e5f-8a9b-1c2d3e4f5a6b"},
				{Index: 2, Start: 1128267776, Size: 2147483648, TypeGUID: "0fc63daf-8483-4772-8e79-3d69d8477de4", PartGUID: "1c7a8b4f-3d2e-4f6a-9bac-2d3e4f5a6b7c"},
				{Index: 3, Start: 3275751424, Size: 61148758016, TypeGUID: "0fc63daf-8483-4772-8e79-3d69d8477de4", PartGUID: "2d8b9c5a-4e3f-4a7b-acbd-3e4f5a6b7c8d", Name: "root"},
			},
		},
		Filesystems: []Filesystem{
			{Partition: 1, Type: FSVFAT, UUID: "A1B2-C3D4", Mount: "/boot/efi", Captured: true},
			{Partition: 2, Type: FSExt4, UUID: "8f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f", Mount: "/boot", Captured: true,
				Ext4Features: []string{"has_journal", "ext_attr", "resize_inode", "dir_index", "filetype", "extent", "64bit", "flex_bg", "sparse_super", "large_file", "huge_file", "dir_nlink", "extra_isize", "metadata_csum"}, InodeSize: 256, BlockSize: 4096},
			{Partition: 3, Type: FSExt4, UUID: "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d", Label: "cloudimg-rootfs", Mount: "/", Captured: true,
				Ext4Features: []string{"has_journal", "ext_attr", "resize_inode", "dir_index", "filetype", "extent", "64bit", "flex_bg", "sparse_super", "large_file", "huge_file", "dir_nlink", "extra_isize", "metadata_csum"}, InodeSize: 256, BlockSize: 4096},
		},
		ESP:         1,
		BootEntries: []BootEntry{{Num: 1, Data: []byte{1, 0, 0, 0, 0x5e, 0}}},
		BootOrder:   []uint16{1, 0},
		BootCurrent: 1,
		Adjustments: []Adjustment{
			{Path: "/etc/fstab", Kind: AdjustMoved, Original: "originals/etc/fstab"},
			{Path: "/etc/systemd/system/systemd-udevd.service", Kind: AdjustMasked},
			{Path: "/etc/resolv.conf", Kind: AdjustReplaced, Original: "originals/etc/resolv.conf"},
		},
		Excluded: []string{"/srv/scratch"},
		Systemd:  true,
	}
}

func TestKitGolden(t *testing.T) {
	got, err := json.MarshalIndent(fixtureKit(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile("testdata/kit.json", got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/kit.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("kit.json drifted; rerun with -update and review the diff")
	}
	var back Kit
	if err := json.Unmarshal(want, &back); err != nil {
		t.Fatal(err)
	}
	again, _ := json.MarshalIndent(back, "", "  ")
	if !bytes.Equal(append(again, '\n'), want) {
		t.Fatal("kit.json does not round-trip")
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("fixture invalid: %v", err)
	}
	if r, ok := back.Root(); !ok || r.Partition != 3 {
		t.Fatalf("Root() = %+v %v", r, ok)
	}
}

func TestKitValidateRejects(t *testing.T) {
	cases := map[string]func(*Kit){
		"version":        func(k *Kit) { k.Version = 2 },
		"capture id":     func(k *Kit) { k.CaptureID = "Bad ID" },
		"image ref":      func(k *Kit) { k.ImageRef = "docker.io/library/ubuntu:24.04" },
		"arch":           func(k *Kit) { k.Arch = "riscv64" },
		"mbr":            func(k *Kit) { k.Disk.Table = "mbr" },
		"sector":         func(k *Kit) { k.Disk.SectorSize = 520 },
		"overlap":        func(k *Kit) { k.Disk.Partitions[1].Start = k.Disk.Partitions[0].Start },
		"beyond disk":    func(k *Kit) { k.Disk.Partitions[2].Size += 1 << 30 },
		"unaligned":      func(k *Kit) { k.Disk.Partitions[2].Start += 1 },
		"guid":           func(k *Kit) { k.Disk.Partitions[0].TypeGUID = "nope" },
		"fs partition":   func(k *Kit) { k.Filesystems[0].Partition = 9 },
		"fs twice":       func(k *Kit) { k.Filesystems[1].Partition = 1 },
		"fs type":        func(k *Kit) { k.Filesystems[2].Type = "btrfs" },
		"mount":          func(k *Kit) { k.Filesystems[2].Mount = "root" },
		"esp":            func(k *Kit) { k.ESP = 7 },
		"adjust kind":    func(k *Kit) { k.Adjustments[0].Kind = "edited" },
		"adjust escape":  func(k *Kit) { k.Adjustments[0].Original = "originals/../../etc/shadow" },
		"adjust outside": func(k *Kit) { k.Adjustments[0].Original = "/etc/shadow" },
		"fw platform": func(k *Kit) {
			k.Arch = "arm64"
			k.Firmware = &Firmware{Platform: "tegra194", L4TRelease: "39.2.1", ESRTVersion: 0x270201}
		},
		"fw on amd64": func(k *Kit) {
			k.Firmware = &Firmware{Platform: PlatformTegra234, L4TRelease: "39.2.1", ESRTVersion: 0x270201}
		},
		"fw mismatch": func(k *Kit) {
			k.Arch = "arm64"
			k.Firmware = &Firmware{Platform: PlatformTegra234, L4TRelease: "36.4.0", ESRTVersion: 0x270201}
		},
		"fw zero": func(k *Kit) {
			k.Arch = "arm64"
			k.Firmware = &Firmware{Platform: PlatformTegra234, L4TRelease: "0.0.0"}
		},
	}
	for name, mut := range cases {
		k := fixtureKit()
		mut(&k)
		if err := k.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIsLocalImage(t *testing.T) {
	for ref, want := range map[string]bool{
		"admrl.local/pre-admiral:edge-07-20261105": true,
		"ADMRL.LOCAL/pre-admiral:x":                true,
		"admrl.local:5000/x:y":                     true,
		"admrl.local":                              false,
		"docker.io/admrl.local/x":                  false,
		"admrl.localhost/x":                        false,
		"ubuntu:24.04":                             false,
		"/x":                                       false,
	} {
		if got := IsLocalImage(ref); got != want {
			t.Errorf("IsLocalImage(%q) = %v", ref, got)
		}
	}
	if !strings.HasPrefix(fixtureKit().ImageRef, LocalImageHost+"/") {
		t.Fatal("fixture image ref")
	}
}
