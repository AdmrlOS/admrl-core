package media

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTools puts version-printing doubles of every required tool on PATH.
func fakeTools(t *testing.T, versions map[string]string, skip ...string) {
	t.Helper()
	dir := t.TempDir()
	out := map[string]string{
		"mtools": "mtools (GNU mtools) 4.0.48",
		"mdir":   "", "mcopy": "", "mtype": "", "mdel": "",
		"debugfs":    "debugfs 1.47.2 (1-Jan-2025)",
		"e2fsck":     "e2fsck 1.47.2 (1-Jan-2025)",
		"mkfs.btrfs": "mkfs.btrfs, part of btrfs-progs v6.14",
		"btrfs":      "btrfs-progs v6.14",
		"xorriso":    "xorriso 1.5.6 : RockRidge filesystem manipulator",
		"sfdisk":     "sfdisk from util-linux 2.41.5",
		"gzip":       "gzip 1.13",
	}
	for k, v := range versions {
		out[k] = v
	}
	for name, version := range out {
		if containsStr(skip, name) {
			continue
		}
		script := "#!/bin/sh\n"
		if name == "mkfs.btrfs" {
			script += `case "$1" in --help) echo "  -r|--rootdir DIR"; exit 0;; esac` + "\n"
		}
		script += "echo '" + version + "'\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestToolPreflight(t *testing.T) {
	fakeTools(t, nil)
	got, err := PreflightTools()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "e2fsprogs 1.47.2") || !strings.Contains(got, "btrfs-progs 6.14") || !strings.Contains(got, "mtools 4.0.48") {
		t.Fatalf("summary %q", got)
	}
	for name, tc := range map[string]struct {
		versions map[string]string
		skip     []string
		want     string
	}{
		"missing mcopy":      {skip: []string{"mcopy"}, want: "mcopy"},
		"missing gzip":       {skip: []string{"gzip"}, want: "gzip"},
		"old e2fsprogs":      {versions: map[string]string{"debugfs": "debugfs 1.46.5 (30-Dec-2021)"}, want: "e2fsprogs 1.46.5"},
		"old btrfs-progs":    {versions: map[string]string{"mkfs.btrfs": "mkfs.btrfs, part of btrfs-progs v6.2"}, want: "btrfs-progs 6.2"},
		"unparsable version": {versions: map[string]string{"xorriso": "xorriso"}, want: "xorriso"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeTools(t, tc.versions, tc.skip...)
			if _, err := PreflightTools(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	t.Run("mkfs.btrfs without --rootdir", func(t *testing.T) {
		fakeTools(t, nil)
		os.WriteFile(filepath.Join(os.Getenv("PATH"), "mkfs.btrfs"), []byte("#!/bin/sh\necho 'mkfs.btrfs, part of btrfs-progs v6.14'\n"), 0755)
		if _, err := PreflightTools(); err == nil || !strings.Contains(err.Error(), "rootdir") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		have, min string
		ok        bool
	}{{"1.47.2", "1.47", true}, {"1.47", "1.47.0", true}, {"1.46.9", "1.47", false}, {"6.14", "6.6", true}, {"4.0.48", "4.0.48", true}, {"4.0.9", "4.0.48", false}} {
		if got := VersionAtLeast(tc.have, tc.min); got != tc.ok {
			t.Errorf("%s >= %s = %v", tc.have, tc.min, got)
		}
	}
}

// Against the real tools (the runtime image); skipped where they are absent.
func TestToolPreflightRealTools(t *testing.T) {
	requireTools(t, "debugfs", "e2fsck", "mkfs.btrfs", "btrfs", "mtools", "mdir", "mcopy", "mtype", "xorriso", "gzip")
	got, err := PreflightTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(got)
}
