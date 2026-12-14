package boardsdk

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	hdr  tar.Header
	body string
}

func sourceTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func TestExtractSourceRefusesHostileSources(t *testing.T) {
	ok := tarEntry{tar.Header{Name: "board.dts"}, "/dts-v1/;\n/ { };\n"}
	cases := map[string][]byte{
		"dotdot path":    sourceTar(t, ok, tarEntry{tar.Header{Name: "../evil.dtsi"}, "x"}),
		"nested dotdot":  sourceTar(t, ok, tarEntry{tar.Header{Name: "a/../../evil.dtsi"}, "x"}),
		"absolute path":  sourceTar(t, ok, tarEntry{tar.Header{Name: "/etc/evil.dtsi"}, "x"}),
		"symlink":        sourceTar(t, ok, tarEntry{tar.Header{Name: "inc.dtsi", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, ""}),
		"hard link":      sourceTar(t, ok, tarEntry{tar.Header{Name: "inc.dtsi", Typeflag: tar.TypeLink, Linkname: "board.dts"}, ""}),
		"char device":    sourceTar(t, ok, tarEntry{tar.Header{Name: "tty", Typeflag: tar.TypeChar, Devmajor: 5}, ""}),
		"fifo":           sourceTar(t, ok, tarEntry{tar.Header{Name: "p", Typeflag: tar.TypeFifo}, ""}),
		"binary":         sourceTar(t, ok, tarEntry{tar.Header{Name: "x.dtsi"}, "a\x00b"}),
		"not UTF-8":      sourceTar(t, ok, tarEntry{tar.Header{Name: "x.dtsi"}, "a\xffb"}),
		"oversize file":  sourceTar(t, tarEntry{tar.Header{Name: "board.dts"}, strings.Repeat("/", MaxSourceFile+1)}),
		"odd characters": sourceTar(t, ok, tarEntry{tar.Header{Name: "a b.dtsi"}, "x"}),
		"not a tar":      []byte(strings.Repeat("x", 2048)),
	}
	many := []tarEntry{ok}
	for i := 0; i < MaxSourceFiles; i++ {
		many = append(many, tarEntry{tar.Header{Name: "f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".dtsi"}, "x"})
	}
	cases["too many files"] = sourceTar(t, many...)
	var big []tarEntry
	for i := 0; i < 5; i++ {
		big = append(big, tarEntry{tar.Header{Name: "big" + string(rune('a'+i)) + ".dtsi"}, strings.Repeat("/", MaxSourceFile)})
	}
	cases["over the total"] = sourceTar(t, big...)
	for name, src := range cases {
		dest := t.TempDir()
		if files, err := ExtractSource(src, dest); err == nil {
			t.Errorf("%s: extracted %v", name, files)
		}
	}
	if _, err := os.Lstat("/etc/evil.dtsi"); err == nil {
		t.Fatal("wrote outside the work dir")
	}
	// A source tar over the tar limit.
	if _, err := ExtractSource(bytes.Repeat([]byte{0}, MaxSourceTar+1), t.TempDir()); err == nil || !strings.Contains(err.Error(), "the limit is") {
		t.Fatalf("oversize tar: %v", err)
	}
}

func TestExtractSourceAcceptsDirectoriesAndNestedFiles(t *testing.T) {
	src := sourceTar(t,
		tarEntry{tar.Header{Name: "./", Typeflag: tar.TypeDir}, ""},
		tarEntry{tar.Header{Name: "inc/", Typeflag: tar.TypeDir}, ""},
		tarEntry{tar.Header{Name: "inc/a.dtsi"}, "/ { };\n"},
		tarEntry{tar.Header{Name: "./board.dts"}, "/dts-v1/;\n#include \"inc/a.dtsi\"\n"})
	dest := t.TempDir()
	files, err := ExtractSource(src, dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || !files["inc/a.dtsi"] || !files["board.dts"] {
		t.Fatalf("%v", files)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "inc", "a.dtsi")); err != nil || string(got) != "/ { };\n" {
		t.Fatalf("%q %v", got, err)
	}
	// A file below a path that is a file is no directory.
	if _, err := ExtractSource(sourceTar(t, tarEntry{tar.Header{Name: "a"}, "x"}, tarEntry{tar.Header{Name: "a/b"}, "x"}), t.TempDir()); err == nil {
		t.Fatal("file below a file accepted")
	}
}

// hostileHashLines are root-node lines that reach dtc's /incbin/ through a '#'
// line: GNU cpp (assembler-with-cpp) copies it to column 0 of its output,
// where released SDK validators do not look. path is the file to read; E is
// an empty function-like macro.
func hostileHashLines(path string) map[string]string {
	return map[string]string{
		// Review F1 form 1: the "/*" and "*/" strings hide the line from the static scan.
		"string-hidden": "\thide-a = \"/*\";\n#y = /incbin/(\"" + path + "\");\n\thide-b = \"*/\";\n",
		// Review F1 form 2: the source never spells /incbin/.
		"macro-built": "#x = /E()incbin/(\"" + path + "\", 3, 6);\n",
		// cpp ends a line at a lone CR too.
		"lone CR": "\ta = \"b\";\r#x = /E()incbin/(\"" + path + "\", 3, 6);\n",
	}
}

func TestExtractSourceRefusesStrayHashLines(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "canary")
	if err := os.WriteFile(canary, []byte("TOPSECRET-canary"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, lines := range hostileHashLines(canary) {
		src := sourceTar(t, tarEntry{tar.Header{Name: "board.dts"}, "/dts-v1/;\n/ {\n" + lines + "};\n"})
		dest := t.TempDir()
		if _, err := ExtractSource(src, dest); err == nil || !strings.Contains(err.Error(), "starts with '#'") {
			t.Errorf("%s: %v", name, err)
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Errorf("%s: the refused file was written: %v", name, entries)
		}
	}
}

// The forms were measured with GNU cpp 14.2 and dtc: every refused one puts a
// '#' line the validator skips into cpp's output, every accepted one does not.
func TestStrayHashLine(t *testing.T) {
	for src, want := range map[string]int{
		"/dts-v1/;\n/ {\n\t#address-cells = <1>;\n};\n": 0,
		"#include \"a.dtsi\"\n#include<b.h>\n#  define X 1\n#if X\n#elif Y\n#else\n#endif\n#ifdef X\n#endif\n#ifndef X\n#undef X\n#error no\n#endif\n": 0,
		"\ufeff#define X 1\r\n#\r\n# \n#":       0, // BOM, CRLF, bare '#'
		"/* c */#y = 1;\n a = \"b\"; #y = 1;\n": 0, // cpp indents these, the SDK sees them
		"a = 1;\f#y = 1;\n":                     1, // cpp 14 prints a space for FF and VT; refused in case another does not
		"#y = 1;\n":                             1,
		"/ {\n#address-cells = <1>;\n":          2,
		"\ufeff#y = 1;\n":                       1,
		"\n\n# y = 1;\n":                        3,
		"a = 1;\r#y = 1;\n":                     1, // lone CR
		"a = 1;\r\n#y = 1;\n":                   2,
		"a = 1;\u2028#y = 1;\n":                 1, // str.splitlines boundaries
		"a = 1;\u0085#y = 1;\n":                 1,
		"a = 1;\x1c#y = 1;\n":                   1,
		"a = 1;\\\n#y = 1;\n":                   2, // after a continuation
		"#\\\ny = 1;\n":                         1, // cpp joins it to #y
		"# \\\ny = 1;\n":                        1,
		"#definex = 1;\n":                       1,
		"#D X\n":                                1, // cpp expands D
		"#pragma once\n":                        1,
		"#line 3 \"x\"\n":                       1,
		"# 3 \"x\"\n":                           1,
		"#embed \"x\"\n":                        1,
		"#/**/define X\n":                       1,
	} {
		if got := StrayHashLine([]byte(src)); got != want {
			t.Errorf("%q: line %d, want %d", src, got, want)
		}
	}
}

func TestValidSourcePath(t *testing.T) {
	for _, p := range []string{"board.dts", "a/b.dtsi", "A_b-c.1/x", "0"} {
		if !ValidSourcePath(p) {
			t.Errorf("%q refused", p)
		}
	}
	for _, p := range []string{"", ".hidden", "-x", "/a", "a/", "a//b", "a/./b", "a/../b", "a b", "a\\b", "é", strings.Repeat("a", 256)} {
		if ValidSourcePath(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

// TarSourceDir packs what ExtractSource accepts, skips dot entries, and
// refuses links and oversize trees.
func TestTarSourceDir(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "inc"), 0o755)
	os.Mkdir(filepath.Join(root, ".git"), 0o755)
	os.WriteFile(filepath.Join(root, "board.dts"), []byte("/dts-v1/;\n"), 0o644)
	os.WriteFile(filepath.Join(root, "inc", "a.dtsi"), []byte("/ { };\n"), 0o644)
	os.WriteFile(filepath.Join(root, ".hidden"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, ".git", "config"), []byte("x"), 0o644)
	data, err := TarSourceDir(root)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	files, err := ExtractSource(data, dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || !files["board.dts"] || !files["inc/a.dtsi"] {
		t.Fatalf("%v", files)
	}
	if _, err := os.Stat(filepath.Join(dest, ".git")); err == nil {
		t.Fatal("dot directory packed")
	}

	link := t.TempDir()
	os.WriteFile(filepath.Join(link, "board.dts"), []byte("x"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(link, "inc.dtsi"))
	if _, err := TarSourceDir(link); err == nil || !strings.Contains(err.Error(), "links and devices are refused") {
		t.Errorf("symlink: %v", err)
	}
	over := t.TempDir()
	os.WriteFile(filepath.Join(over, "board.dts"), bytes.Repeat([]byte("/"), MaxSourceFile+1), 0o644)
	if _, err := TarSourceDir(over); err == nil || !strings.Contains(err.Error(), "upload limits") {
		t.Errorf("oversize file: %v", err)
	}
	if _, err := TarSourceDir(filepath.Join(root, "board.dts")); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("file as root: %v", err)
	}
	if _, err := TarSourceDir(filepath.Join(root, "missing")); err == nil {
		t.Error("missing root")
	}
}
