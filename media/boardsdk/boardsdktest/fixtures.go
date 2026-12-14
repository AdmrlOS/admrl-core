// Package boardsdktest holds the board fixtures the board, boardsdk and
// assembler tests share with Shipwright's board-compiler and board-signer
// tests: the published Orin Nano devkit DTB and its source, a test FDT
// encoder, and an SDK tarball in the real layout whose scripts stand in for
// the BSP's board_validate.py and board_finalize.py on the host tools.
package boardsdktest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/media/board"
)

//go:embed testdata/*.gz
var testdata embed.FS

func gunzipFile(t testing.TB, name string) []byte {
	t.Helper()
	f, err := testdata.Open(path.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// NanoReference is the published Orin Nano devkit DTB (tegra234-p3768-0000+p3767-0005-nv.dtb).
func NanoReference(t testing.TB) []byte { return gunzipFile(t, "nano-devkit-nv.dtb.gz") }

// NanoDTS is that DTB decompiled (dtc round-trips it byte-identically).
func NanoDTS(t testing.TB) []byte { return gunzipFile(t, "nano-devkit.dts.gz") }

// DTSpec structure block tokens and header magic (the encoder's constants).
const (
	fdtMagic     = 0xd00dfeed
	fdtBeginNode = 1
	fdtEndNode   = 2
	fdtProp      = 3
	fdtEnd       = 9
)

// EncodeFDT writes a tree back to a version 17 FDT.
func EncodeFDT(t *board.FDT) []byte {
	var st, strs bytes.Buffer
	offs := map[string]uint32{}
	be := binary.BigEndian
	u32 := func(v uint32) { _ = binary.Write(&st, be, v) }
	pad := func() {
		for st.Len()%4 != 0 {
			st.WriteByte(0)
		}
	}
	var walk func(*board.FDTNode)
	walk = func(n *board.FDTNode) {
		u32(fdtBeginNode)
		st.WriteString(n.Name)
		st.WriteByte(0)
		pad()
		for _, p := range n.Props {
			off, ok := offs[p.Name]
			if !ok {
				off = uint32(strs.Len())
				offs[p.Name] = off
				strs.WriteString(p.Name)
				strs.WriteByte(0)
			}
			u32(fdtProp)
			u32(uint32(len(p.Value)))
			u32(off)
			st.Write(p.Value)
			pad()
		}
		for _, c := range n.Children {
			walk(c)
		}
		u32(fdtEndNode)
	}
	walk(t.Root)
	u32(fdtEnd)
	var rsv bytes.Buffer
	for _, r := range t.MemReserve {
		_ = binary.Write(&rsv, be, r[0])
		_ = binary.Write(&rsv, be, r[1])
	}
	rsv.Write(make([]byte, 16))
	offRsv := uint32(40)
	offStruct := offRsv + uint32(rsv.Len())
	offStrings := offStruct + uint32(st.Len())
	total := offStrings + uint32(strs.Len())
	var out bytes.Buffer
	for _, v := range []uint32{fdtMagic, total, offStruct, offStrings, offRsv, 17, 16, 0, uint32(strs.Len()), uint32(st.Len())} {
		_ = binary.Write(&out, be, v)
	}
	out.Write(rsv.Bytes())
	out.Write(st.Bytes())
	out.Write(strs.Bytes())
	return out.Bytes()
}

// SetRootString sets (or adds) a string property of the root node.
func SetRootString(t *board.FDT, name, value string) {
	v := append([]byte(value), 0)
	for i, p := range t.Root.Props {
		if p.Name == name {
			t.Root.Props[i].Value = v
			return
		}
	}
	t.Root.Props = append(t.Root.Props, board.FDTProperty{Name: name, Value: v})
}

// The fixture board identities.
const (
	BoardID     = "c-0b1c2d3e-4f50-4a6b-8c7d-8e9fa0b1c2d3"
	RefBoard    = "nvidia-orin-nano-devkit"
	BaseRelease = "base-1.2.0-20261116000000-c4e136e"
)

// FinalizedReference is the reference as the platform publishes it: the
// devkit DTB with its admiral identity properties.
func FinalizedReference(t testing.TB) []byte {
	tr, err := board.ParseFDT(NanoReference(t))
	if err != nil {
		t.Fatal(err)
	}
	SetRootString(tr, "admiral,board-id", RefBoard)
	SetRootString(tr, "admiral,base-release", BaseRelease)
	return EncodeFDT(tr)
}

// TarGz packs files under the SDK's top directory board-sdk/.
func TarGz(t testing.TB, files map[string]string, modes map[string]int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, dir := range []string{"board-sdk/bin/"} {
		_ = tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755})
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := files[name]
		mode := int64(0o644)
		if m, ok := modes[name]; ok {
			mode = m
		}
		if err := tw.WriteHeader(&tar.Header{Name: "board-sdk/" + name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

// SHAHex is the lower-hex sha256 of b.
func SHAHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Tools finds the host tools the fixture SDK wraps, or skips.
func Tools(t testing.TB) map[string]string {
	t.Helper()
	tools := map[string]string{}
	for _, name := range []string{"dtc", "fdtput", "fdtget", "python3", "gpg", "gpgv"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("fixture SDK needs %s on PATH", name)
		}
		tools[name] = p
	}
	return tools
}

// Validator stands in for the SDK's board_validate.py with its CLI
// (validate and check) and report shape: validate preprocesses and compiles
// with bin/cpp and bin/dtc as dtc-flags says, both fail V4 on an admiral,
// property and V8 on a "FAIL-V8" marker. --out is written only on success.
const Validator = `import argparse, json, os, subprocess, sys
p = argparse.ArgumentParser()
sub = p.add_subparsers(dest='command', required=True)
v = sub.add_parser('validate')
for name in ('sdk', 'source', 'top-level', 'reference'):
    v.add_argument('--' + name, required=True)
for name in ('out', 'work', 'extra-modules', 'module-compatible'):
    v.add_argument('--' + name)
c = sub.add_parser('check')
c.add_argument('--dtb', required=True)
c.add_argument('--reference', required=True)
c.add_argument('--sdk')
c.add_argument('--module-compatible')
a = p.parse_args()
checks = []
def report(dtb):
    checks.extend(dict(rule=r, status='pass', message='ok') for r in ('V3', 'V5', 'V6', 'V7', 'V10'))
    checks.append(dict(rule='V4', status='fail' if b'admiral,' in dtb else 'pass', message='admiral properties'))
    if b'FAIL-V8' in dtb:
        checks.append(dict(rule='V8', status='fail', message='fixture failure', node='/', file='board.dts', line=3))
    failed = any(c['status'] == 'fail' for c in checks)
    print(json.dumps(dict(compiled_at='2026-11-16T00:00:00Z', compiler='fixture', checks=checks, drivers=[],
                          dtb_size_bytes=len(dtb), headroom_bytes=65536, max_dtb_bytes=4194304)))
    sys.exit(1 if failed else 0)
if a.command == 'check':
    report(open(a.dtb, 'rb').read())
flags = json.load(open(os.path.join(a.sdk, 'dtc-flags')))
top = os.path.join(a.source, a.top_level)
x = lambda args: [s.replace('{sdk}', a.sdk).replace('{srcdir}', os.path.dirname(top)) for s in args]
os.makedirs(a.work, exist_ok=True)
pre = subprocess.run([os.path.join(a.sdk, 'bin/cpp')] + x(flags['cpp']) + [top], capture_output=True)
if pre.returncode:
    checks.append(dict(rule='V1', status='fail', message='preprocessing failed: ' + pre.stderr.decode()[-200:]))
    report(b'')
i = os.path.join(a.work, 'in.i')
open(i, 'wb').write(pre.stdout)
out = os.path.join(a.work, 'out.dtb')
cc = subprocess.run([os.path.join(a.sdk, 'bin/dtc')] + x(flags['dtc']) + ['-o', out, i], capture_output=True)
if cc.returncode:
    checks.append(dict(rule='V2', status='fail', message='dtc: ' + cc.stderr.decode()[-200:]))
    report(b'')
checks.extend(dict(rule=r, status='pass', message='ok') for r in ('V1', 'V2', 'V9', 'V11'))
dtb = open(out, 'rb').read()
if a.out and b'admiral,' not in dtb and b'FAIL-V8' not in dtb:
    open(a.out, 'wb').write(dtb)
report(dtb)
`

// Finalize stands in for the SDK's board_finalize.py with its CLI:
// fdtput identity and profile, dtc -p 65536, GPG detached signatures from
// GNUPGHOME by the --key fingerprint, the selector and board.json with the
// BSP field set. Stdlib-minimal only.
const Finalize = `import argparse, hashlib, json, os, subprocess, sys
p = argparse.ArgumentParser()
for name in ('dtb', 'out', 'board-id', 'revision', 'base-target', 'base-version', 'base-build-id', 'base-release', 'source-dtb', 'key'):
    p.add_argument('--' + name, required=True)
for name in ('profile', 'overlay', 'bindir', 'dtc'):
    p.add_argument('--' + name)
p.add_argument('--extra-modules', default='')
a = p.parse_args()
def run(*cmd):
    subprocess.run(cmd, check=True, capture_output=True)
fdtput, dtc = os.path.join(a.bindir, 'fdtput'), os.path.join(a.bindir, 'dtc')
os.makedirs(a.out)
work = os.path.join(a.out, 'work.dtb')
open(work, 'wb').write(open(a.dtb, 'rb').read())
run(fdtput, '-t', 's', work, '/', 'admiral,board-id', a.board_id)
run(fdtput, '-t', 'u', work, '/', 'admiral,board-revision', a.revision)
run(fdtput, '-t', 's', work, '/', 'admiral,base-release', a.base_release)
if a.profile:
    run(fdtput, '-t', 's', work, '/', 'admiral,profile', a.profile)
    if a.extra_modules.split():
        run(fdtput, '-t', 's', work, '/', 'admiral,extra-modules', *a.extra_modules.split())
dtb = os.path.join(a.out, 'board.dtb')
run(dtc, '-q', '-I', 'dtb', '-O', 'dtb', '-p', '65536', '-o', dtb, work)
os.remove(work)
home = os.environ['GNUPGHOME']
info = subprocess.run(['@GPG@', '--homedir', home, '--batch', '--with-colons', '--import-options', 'show-only', '--import', a.key],
                      check=True, capture_output=True).stdout.decode().splitlines()
fpr = [l.split(':')[9] for l in info if l.startswith('fpr:')][0]
def sign(path):
    run('@GPG@', '--homedir', home, '--batch', '--yes', '--local-user', fpr + '!', '--digest-algo', 'SHA256', '--output', path + '.sig', '--detach-sign', path)
sign(dtb)
sel = os.path.join(a.out, 'admrl-dtb.path')
open(sel, 'wb').write(b'admiral-dtb-path/v1\nboard.dtb\n')
sign(sel)
data = open(dtb, 'rb').read()
meta = dict(board_id=a.board_id, revision=int(a.revision), base_target=a.base_target, base_version=a.base_version,
            base_build_id=a.base_build_id, base_release=a.base_release, dtb_sha256=hashlib.sha256(data).hexdigest(), dtb_size=len(data),
            source_dtb=a.source_dtb, extra_modules=a.extra_modules.split())
open(os.path.join(a.out, 'board.json'), 'w').write(json.dumps(meta, indent=2, sort_keys=True) + '\n')
`

// cpp resolves relative #include "x" inside the upload and writes the
// result to stdout (bin/cpp <flags> TOP), ignoring the flags.
const cpp = `import os, re, sys
src = sys.argv[-1]
root = os.path.dirname(src)
def expand(path, depth=0):
    if depth > 8:
        sys.exit('include depth')
    text = []
    for line in open(path):
        m = re.match(r'\s*#\s*include\s*"([^"]+)"', line)
        text.append(expand(os.path.join(root, m.group(1)), depth + 1) if m else line)
    return ''.join(text)
sys.stdout.write(expand(src))
`

// SplitNanoSource splits the devkit DTS (290 KB, over the 256 KiB per-file
// limit) into board.dts and nano-rest.dtsi at a root child boundary. dtc
// merges the two root nodes back into the same tree.
func SplitNanoSource(t testing.TB) (string, string) {
	t.Helper()
	dts := string(NanoDTS(t))
	cut := strings.Index(dts, "\n\tcpus {")
	if cut < 0 || !strings.HasSuffix(strings.TrimSpace(dts), "};") {
		t.Fatal("unexpected devkit DTS layout")
	}
	top := dts[:cut] + "\n};\n\n#include \"nano-rest.dtsi\"\n"
	rest := "/ {" + dts[cut:]
	return top, rest
}

// SDK builds an SDK tarball in the real layout (board-sdk/, JSON
// dtc-flags, bin/ wrappers) from the host tools and returns it with its
// sha256.
func SDK(t testing.TB) ([]byte, string) {
	t.Helper()
	return SDKWith(t, Finalize)
}

// SDKWith is SDK with another board_finalize.py.
func SDKWith(t testing.TB, finalize string) ([]byte, string) {
	t.Helper()
	tools := Tools(t)
	wrap := func(tool string) string { return "#!/bin/sh\nexec " + tools[tool] + " \"$@\"\n" }
	files := map[string]string{
		"bin/cpp":           "#!" + tools["python3"] + "\n" + cpp,
		"bin/dtc":           wrap("dtc"),
		"bin/fdtput":        wrap("fdtput"),
		"bin/fdtget":        wrap("fdtget"),
		"dtc-flags":         `{"cpp": ["-nostdinc", "-I{sdk}/include"], "dtc": ["-q", "-I", "dts", "-O", "dtb", "-i{srcdir}"]}`,
		"board_validate.py": Validator,
		"board_finalize.py": strings.ReplaceAll(finalize, "@GPG@", tools["gpg"]),
	}
	tgz := TarGz(t, files, map[string]int64{"bin/cpp": 0o755, "bin/dtc": 0o755, "bin/fdtput": 0o755, "bin/fdtget": 0o755})
	return tgz, SHAHex(tgz)
}

// GPGKey makes a throwaway RSA signing key and returns it armored.
func GPGKey(t testing.TB) string {
	t.Helper()
	Tools(t)
	home := ShortTempDir(t)
	gpg := func(args ...string) []byte {
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("gpg %v: %v\n%s", args, err, out)
		}
		return out
	}
	gpg("--quick-gen-key", "Board Test <board-test@admrl.invalid>", "rsa2048", "sign", "never")
	cmd := exec.Command("gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--armor", "--export-secret-keys")
	out, err := cmd.Output()
	if err != nil || !bytes.Contains(out, []byte("PRIVATE KEY BLOCK")) {
		t.Fatalf("export: %v", err)
	}
	return string(out)
}

// ShortTempDir is under /tmp: gpg-agent sockets need short paths on macOS.
func ShortTempDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "sw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", d, "--kill", "all").Run()
		_ = os.RemoveAll(d)
	})
	return d
}
