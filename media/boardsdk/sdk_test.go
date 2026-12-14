package boardsdk

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func gzipTar(t *testing.T, hdrs ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, h := range hdrs {
		h := h
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func TestUnpackSDKRefusesEscapes(t *testing.T) {
	for name, hdr := range map[string]tar.Header{
		"dotdot":         {Name: "board-sdk/../x", Typeflag: tar.TypeReg},
		"absolute":       {Name: "/etc/x", Typeflag: tar.TypeReg},
		"symlink escape": {Name: "board-sdk/l", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd"},
		"device":         {Name: "board-sdk/d", Typeflag: tar.TypeChar},
	} {
		dest := filepath.Join(t.TempDir(), "sdk")
		if err := unpackSDK(bytes.NewReader(gzipTar(t, hdr)), dest); err == nil {
			t.Errorf("%s: unpacked", name)
		}
	}
	if err := unpackSDK(strings.NewReader("not gzip"), filepath.Join(t.TempDir(), "sdk")); err == nil {
		t.Error("a non-gzip SDK unpacked")
	}
}

func TestUnpackSDKHardLinks(t *testing.T) {
	file := tar.Header{Name: "board-sdk/bin/a", Typeflag: tar.TypeReg, Mode: 0o755, Size: 0}
	for name, tc := range map[string]struct {
		link string
		ok   bool
	}{
		"to an earlier file": {"board-sdk/bin/a", true},
		"outside board-sdk":  {"other/a", false},
		"to a later file":    {"board-sdk/bin/zz", false},
		"through dotdot":     {"board-sdk/../etc/passwd", false},
		"to a directory":     {"board-sdk/bin", false},
		"absolute":           {"/etc/passwd", false},
	} {
		dest := filepath.Join(t.TempDir(), "sdk")
		err := unpackSDK(bytes.NewReader(gzipTar(t,
			tar.Header{Name: "board-sdk/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
			file,
			tar.Header{Name: "board-sdk/bin/b", Typeflag: tar.TypeLink, Linkname: tc.link})), dest)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v, want ok=%v", name, err, tc.ok)
		}
	}
}

// Every entry must sit under the SDK's top directory board-sdk/.
func TestInstallRequiresTopDirectory(t *testing.T) {
	data := gzipTar(t, tar.Header{Name: "other/x", Typeflag: tar.TypeReg, Mode: 0o644})
	cache, err := NewCache(filepath.Join(t.TempDir(), "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Install(boardsdktest.SHAHex(data), bytes.NewReader(data), MaxBytes); err == nil {
		t.Fatal("installed an SDK outside board-sdk/")
	}
}

// A PUT of an SDK is sha-checked and idempotent: the wrong sha is ErrHash and
// leaves nothing, the first install unpacks, a repeat reads nothing.
func TestCacheInstallIsShaCheckedAndIdempotent(t *testing.T) {
	sdk, sha := boardsdktest.SDK(t)
	cache, err := NewCache(filepath.Join(t.TempDir(), "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Install(strings.Repeat("0", 64), bytes.NewReader(sdk), MaxBytes); err != ErrHash {
		t.Fatalf("wrong sha: %v", err)
	}
	if cache.Dir(sha) != "" {
		t.Fatal("cached before install")
	}
	if created, err := cache.Install(sha, bytes.NewReader(sdk), MaxBytes); err != nil || !created {
		t.Fatalf("first install: %v %v", created, err)
	}
	dir := cache.Dir(sha)
	if dir == "" {
		t.Fatal("not cached after install")
	}
	for _, f := range sdkRequired {
		if fi, err := os.Lstat(filepath.Join(dir, f)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("%s: %v", f, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "bin/dtc")); err != nil || fi.Mode()&0o111 == 0 {
		t.Errorf("bin/dtc not executable: %v", err)
	}
	if created, err := cache.Install(sha, strings.NewReader("never read"), 1); err != nil || created {
		t.Fatalf("repeat install: %v %v", created, err)
	}
	for _, bad := range []string{"../../etc", "ABC", strings.Repeat("g", 64), ""} {
		if cache.Dir(bad) != "" {
			t.Errorf("Dir(%q) found something", bad)
		}
		if _, err := cache.Install(bad, bytes.NewReader(sdk), MaxBytes); err == nil {
			t.Errorf("Install(%q) accepted", bad)
		}
	}
}

func TestCacheInstallBoundsAndLayout(t *testing.T) {
	cache, err := NewCache(filepath.Join(t.TempDir(), "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	// Over the limit.
	big := bytes.Repeat([]byte("x"), 100)
	if _, err := cache.Install(boardsdktest.SHAHex(big), bytes.NewReader(big), 99); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("oversize: %v", err)
	}
	// A tarball without the SDK's required files.
	partial := boardsdktest.TarGz(t, map[string]string{"bin/cpp": "x"}, map[string]int64{"bin/cpp": 0o755})
	if _, err := cache.Install(boardsdktest.SHAHex(partial), bytes.NewReader(partial), MaxBytes); err == nil || !strings.Contains(err.Error(), "sdk lacks") {
		t.Errorf("partial SDK: %v", err)
	}
	entries, _ := os.ReadDir(cache.root)
	if len(entries) != 0 {
		t.Errorf("failed installs left %v", entries)
	}
}

// A crash leaves a dot-named half-written entry; the next open drops it.
func TestNewCacheDropsHalfWrittenEntries(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, ".stage123", "x"), 0o700)
	os.WriteFile(filepath.Join(root, ".incoming-1"), []byte("x"), 0o600)
	if _, err := NewCache(root); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}

// The cache keeps the newest two SDKs.
func TestCacheEvictsOldest(t *testing.T) {
	cache, err := NewCache(filepath.Join(t.TempDir(), "sdk"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"bin/cpp": "", "bin/dtc": "", "bin/fdtput": "", "bin/fdtget": "", "dtc-flags": "{}", "board_validate.py": "", "board_finalize.py": ""}
	var shas []string
	for i := 0; i < 3; i++ {
		files["dtc-flags"] = strings.Repeat(" ", i) + "{}"
		data := boardsdktest.TarGz(t, files, nil)
		sha := boardsdktest.SHAHex(data)
		if _, err := cache.Install(sha, bytes.NewReader(data), MaxBytes); err != nil {
			t.Fatal(err)
		}
		shas = append(shas, sha)
		// Distinct modification times order the entries.
		mod := time.Unix(1_700_000_000+int64(i)*100, 0)
		os.Chtimes(cache.Dir(sha), mod, mod)
	}
	if cache.Dir(shas[0]) != "" || cache.Dir(shas[1]) == "" || cache.Dir(shas[2]) == "" {
		t.Fatalf("cache holds %q %q %q", cache.Dir(shas[0]), cache.Dir(shas[1]), cache.Dir(shas[2]))
	}
}

// S7: the SDK caps fit the 2 Gi emptyDir (BSP MAX_SDK is 128 MiB): one SDK
// download plus two cached unpacked SDKs.
func TestSDKCapsFitTheScratchVolume(t *testing.T) {
	if MaxBytes != 128<<20 || maxSDKUnpacked != 512<<20 || sdkCacheKeep != 2 {
		t.Fatalf("caps %d %d %d", MaxBytes, maxSDKUnpacked, sdkCacheKeep)
	}
	if MaxBytes+sdkCacheKeep*maxSDKUnpacked > 2<<30 {
		t.Fatal("caps exceed the 2 Gi scratch emptyDir")
	}
}

func TestCleanArchivePathAndRealParent(t *testing.T) {
	for in, want := range map[string]string{"a/b": "a/b", "./a/b/": "a/b", "board-sdk/": "board-sdk"} {
		if got, ok := CleanArchivePath(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "/a", "a//b", "a/./b", "a/../b", "..", "a\\b", "a\x00b", strings.Repeat("a", 1025)} {
		if _, ok := CleanArchivePath(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "real"), 0o700)
	os.Symlink(root, filepath.Join(root, "link"))
	os.WriteFile(filepath.Join(root, "file"), nil, 0o600)
	if err := RealParent(root, "real/x"); err != nil {
		t.Error(err)
	}
	for _, rel := range []string{"link/x", "file/x", "missing/x"} {
		if err := RealParent(root, rel); err == nil {
			t.Errorf("%s: parent accepted", rel)
		}
	}
}
