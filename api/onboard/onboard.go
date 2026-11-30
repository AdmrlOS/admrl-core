// Package onboard defines the shared on-disk contract of device onboard: the
// restore kit written by the CLI on the machine being onboarded and read by
// the agent (first-boot ingest, restore), and the reserved local image host.
// Spec: specs/device-onboard-contract.md sections 1.4 and 2.2.
//
// Kit is JSON only (kit.json inside the kit tar), camelCase keys. The CLI
// reimplements these types and must round-trip testdata/kit.json byte for
// byte with json.MarshalIndent(v, "", "  ").
package onboard

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// KitVersion is the current Kit.Version.
const KitVersion = 1

// LocalImageHost is the reserved registry host of images that exist only on
// the device (the captured pre-admiral image). They are never pulled.
const LocalImageHost = "admrl.local"

// IsLocalImage reports whether ref names an image under LocalImageHost. The
// host is the part before the first "/" only when it contains a "." or ":"
// or is "localhost" (docker reference rules); a bare "admrl.local" prefix
// without a path is not an image reference.
func IsLocalImage(ref string) bool {
	i := strings.IndexByte(ref, '/')
	if i <= 0 {
		return false
	}
	host := ref[:i]
	if j := strings.IndexByte(host, ':'); j >= 0 { // port
		host = host[:j]
	}
	return strings.EqualFold(host, LocalImageHost)
}

// Filesystem types a kit may record (D4).
const (
	FSExt4 = "ext4"
	FSXFS  = "xfs"
	FSVFAT = "vfat"
	FSSwap = "swap"
)

// Adjustment kinds.
const (
	AdjustMoved    = "moved"    // file moved aside in the image (fstab, crypttab)
	AdjustMasked   = "masked"   // systemd unit masked in the image
	AdjustReplaced = "replaced" // file replaced in the image (resolv.conf)
	AdjustRemoved  = "removed"  // file removed from the image (NVIDIA userspace)
)

// Partition is one GPT entry of the original disk. Offsets and sizes in bytes.
type Partition struct {
	Index      int    `json:"index"` // 1-based GPT entry index
	Start      int64  `json:"start"`
	Size       int64  `json:"size"`
	TypeGUID   string `json:"typeGuid"`
	PartGUID   string `json:"partGuid"`
	Name       string `json:"name,omitempty"`
	Attributes uint64 `json:"attributes,omitempty"`
}

// Disk is the original disk and its partition table.
type Disk struct {
	Model      string      `json:"model,omitempty"`
	Serial     string      `json:"serial,omitempty"`
	Bytes      int64       `json:"bytes"`
	Table      string      `json:"table"` // "gpt"
	DiskGUID   string      `json:"diskGuid"`
	SectorSize int         `json:"sectorSize"`
	Partitions []Partition `json:"partitions"`
}

// Filesystem is one filesystem of the original disk, with what its mkfs
// needs to recreate the same identity.
type Filesystem struct {
	Partition    int      `json:"partition"` // Partition.Index
	Type         string   `json:"type"`      // FS*
	UUID         string   `json:"uuid,omitempty"`
	Label        string   `json:"label,omitempty"`
	Mount        string   `json:"mount,omitempty"` // mount point on the original OS; "" for swap/ESP-less
	Captured     bool     `json:"captured"`        // contents are in the image (or esp.tar for the ESP)
	Ext4Features []string `json:"ext4Features,omitempty"`
	InodeSize    int      `json:"inodeSize,omitempty"`
	BlockSize    int      `json:"blockSize,omitempty"`
	XFSOptions   []string `json:"xfsOptions,omitempty"` // mkfs.xfs -m/-i options, e.g. "crc=1", "reflink=1"
}

// BootEntry is one firmware Boot#### variable.
type BootEntry struct {
	Num  uint16 `json:"num"`
	Data []byte `json:"data"` // EFI_LOAD_OPTION bytes (efivarfs payload without the 4-byte attributes)
}

// Adjustment records one change the capture made to the image.
type Adjustment struct {
	Path     string `json:"path"`               // absolute path in the captured OS
	Kind     string `json:"kind"`               // Adjust*
	Original string `json:"original,omitempty"` // path of the original copy inside the kit (originals/...)
}

// Kit is kit.json.
type Kit struct {
	Version     int          `json:"version"`
	CaptureID   string       `json:"captureId"`
	Hostname    string       `json:"hostname"`
	OSRelease   string       `json:"osRelease"` // PRETTY_NAME
	Arch        string       `json:"arch"`      // amd64, arm64
	Kernel      string       `json:"kernel"`    // uname -r at capture
	CapturedAt  time.Time    `json:"capturedAt"`
	ImageRef    string       `json:"imageRef"`
	Disk        Disk         `json:"disk"`
	Filesystems []Filesystem `json:"filesystems"`
	ESP         int          `json:"esp,omitempty"` // Partition.Index of the ESP; 0 = none
	BootEntries []BootEntry  `json:"bootEntries,omitempty"`
	BootOrder   []uint16     `json:"bootOrder,omitempty"`
	BootCurrent uint16       `json:"bootCurrent,omitempty"`
	Adjustments []Adjustment `json:"adjustments,omitempty"`
	Excluded    []string     `json:"excluded,omitempty"` // paths left out of the capture by request
	Systemd     bool         `json:"systemd"`
	// Firmware is set on Jetson captures only (nil elsewhere, so x86 kits
	// stay byte-identical). Restore refuses when the running firmware's L4T
	// major or minor differs.
	Firmware *Firmware `json:"firmware,omitempty"`
}

// PlatformTegra234 is Firmware.Platform for Jetson Orin (Tegra234) boards.
const PlatformTegra234 = "tegra234"

// Firmware records the boot firmware the captured OS ran on.
type Firmware struct {
	Platform    string `json:"platform"`    // PlatformTegra234
	L4TRelease  string `json:"l4tRelease"`  // "39.2.1", from ESRTVersion
	ESRTVersion uint32 `json:"esrtVersion"` // ESRT entry fw_version, e.g. 0x270201
}

// L4TFromESRT decodes a Jetson ESRT fw_version (0xMMmmpp) into the L4T
// release: 0x270201 is 39.2.1.
func L4TFromESRT(v uint32) (major, minor, patch int) {
	return int(v>>16) & 0xff, int(v>>8) & 0xff, int(v) & 0xff
}

// L4TString formats L4TFromESRT(v) as "major.minor.patch".
func L4TString(v uint32) string {
	a, b, c := L4TFromESRT(v)
	return fmt.Sprintf("%d.%d.%d", a, b, c)
}

// L4TCompatible reports whether firmware ESRT version v may boot an image
// built for L4T release rel ("39.2.1" or "39.2"): major and minor must match.
func L4TCompatible(v uint32, rel string) bool {
	a, b, _ := L4TFromESRT(v)
	var ra, rb int
	if n, err := fmt.Sscanf(rel, "%d.%d", &ra, &rb); err != nil || n != 2 {
		return false
	}
	return a == ra && b == rb
}

var (
	captureIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	guidRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Validate checks a kit before the agent stores or restores it.
func (k Kit) Validate() error {
	if k.Version != KitVersion {
		return fmt.Errorf("version: %d not supported (want %d)", k.Version, KitVersion)
	}
	if !captureIDRe.MatchString(k.CaptureID) {
		return fmt.Errorf("captureId: %q invalid", k.CaptureID)
	}
	if !IsLocalImage(k.ImageRef) {
		return fmt.Errorf("imageRef: %q is not under %s", k.ImageRef, LocalImageHost)
	}
	switch k.Arch {
	case "amd64", "arm64":
	default:
		return fmt.Errorf("arch: %q (amd64 or arm64)", k.Arch)
	}
	d := k.Disk
	if d.Table != "gpt" {
		return fmt.Errorf("disk.table: %q (only gpt)", d.Table)
	}
	if d.SectorSize != 512 && d.SectorSize != 4096 {
		return fmt.Errorf("disk.sectorSize: %d", d.SectorSize)
	}
	if d.Bytes <= 0 || !guidRe.MatchString(d.DiskGUID) {
		return errors.New("disk: bytes and diskGuid are required")
	}
	byIndex := map[int]Partition{}
	var prevEnd int64
	for i, p := range d.Partitions {
		if p.Index < 1 || p.Index > 128 {
			return fmt.Errorf("disk.partitions[%d]: index %d", i, p.Index)
		}
		if _, dup := byIndex[p.Index]; dup {
			return fmt.Errorf("disk.partitions[%d]: index %d twice", i, p.Index)
		}
		if p.Start <= 0 || p.Size <= 0 || p.Start%int64(d.SectorSize) != 0 || p.Size%int64(d.SectorSize) != 0 {
			return fmt.Errorf("disk.partitions[%d]: start/size must be positive sector multiples", i)
		}
		if p.Start < prevEnd || p.Start+p.Size > d.Bytes {
			return fmt.Errorf("disk.partitions[%d]: overlaps or exceeds the disk (partitions must be sorted by start)", i)
		}
		if !guidRe.MatchString(p.TypeGUID) || !guidRe.MatchString(p.PartGUID) {
			return fmt.Errorf("disk.partitions[%d]: typeGuid and partGuid must be GUIDs", i)
		}
		prevEnd = p.Start + p.Size
		byIndex[p.Index] = p
	}
	seen := map[int]bool{}
	for i, f := range k.Filesystems {
		if _, ok := byIndex[f.Partition]; !ok {
			return fmt.Errorf("filesystems[%d]: partition %d not in the table", i, f.Partition)
		}
		if seen[f.Partition] {
			return fmt.Errorf("filesystems[%d]: partition %d twice", i, f.Partition)
		}
		seen[f.Partition] = true
		switch f.Type {
		case FSExt4, FSXFS, FSVFAT, FSSwap:
		default:
			return fmt.Errorf("filesystems[%d]: type %q not supported", i, f.Type)
		}
		if f.Mount != "" && !strings.HasPrefix(f.Mount, "/") {
			return fmt.Errorf("filesystems[%d]: mount %q must be absolute", i, f.Mount)
		}
	}
	if k.ESP != 0 {
		if _, ok := byIndex[k.ESP]; !ok {
			return fmt.Errorf("esp: partition %d not in the table", k.ESP)
		}
	}
	if f := k.Firmware; f != nil {
		if f.Platform != PlatformTegra234 || k.Arch != "arm64" {
			return fmt.Errorf("firmware: platform %q on %s not supported", f.Platform, k.Arch)
		}
		if f.ESRTVersion == 0 || f.L4TRelease != L4TString(f.ESRTVersion) {
			return fmt.Errorf("firmware: l4tRelease %q does not match esrtVersion %#x", f.L4TRelease, f.ESRTVersion)
		}
	}
	for i, a := range k.Adjustments {
		switch a.Kind {
		case AdjustMoved, AdjustMasked, AdjustReplaced, AdjustRemoved:
		default:
			return fmt.Errorf("adjustments[%d]: kind %q", i, a.Kind)
		}
		if !strings.HasPrefix(a.Path, "/") {
			return fmt.Errorf("adjustments[%d]: path must be absolute", i)
		}
		if a.Original != "" && (strings.HasPrefix(a.Original, "/") || strings.Contains(a.Original, "..") || !strings.HasPrefix(a.Original, "originals/")) {
			return fmt.Errorf("adjustments[%d]: original %q must be under originals/", i, a.Original)
		}
	}
	return nil
}

// Root returns the filesystem mounted at "/" in the original OS.
func (k Kit) Root() (Filesystem, bool) {
	for _, f := range k.Filesystems {
		if f.Mount == "/" {
			return f, true
		}
	}
	return Filesystem{}, false
}
