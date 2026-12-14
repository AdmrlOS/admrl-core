//go:build unix

package assembler

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func reportRules(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var r boardsdk.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("report: %v (%s)", err, raw)
	}
	out := map[string]string{}
	for _, c := range r.Checks {
		out[c.Rule] = c.Status
	}
	return out
}

// boardCheckFixture is an SDK tarball, a read-only DTS source dir (the
// devkit split into a top-level file and an include) and the base board's
// published reference DTB.
type boardCheckFixture struct {
	sdk, sha, src, ref string
}

func newBoardCheckFixture(t *testing.T, editTop func(string) string) boardCheckFixture {
	t.Helper()
	dir := boardsdktest.ShortTempDir(t)
	sdk, sha := boardsdktest.SDK(t)
	f := boardCheckFixture{sdk: filepath.Join(dir, "sdk.tar.gz"), sha: sha, src: filepath.Join(dir, "src"), ref: filepath.Join(dir, "ref.dtb")}
	top, rest := boardsdktest.SplitNanoSource(t)
	if editTop != nil {
		top = editTop(top)
	}
	os.Mkdir(f.src, 0o755)
	os.WriteFile(filepath.Join(f.src, "board.dts"), []byte(top), 0o444)
	os.WriteFile(filepath.Join(f.src, "nano-rest.dtsi"), []byte(rest), 0o444)
	os.Chmod(f.src, 0o555)
	t.Cleanup(func() { os.Chmod(f.src, 0o755) })
	os.WriteFile(f.sdk, sdk, 0o444)
	os.WriteFile(f.ref, boardsdktest.FinalizedReference(t), 0o444)
	return f
}

func (f boardCheckFixture) args(extra ...string) []string {
	return append([]string{"--sdk", f.sdk, "--sdk-sha", f.sha, "--src", f.src, "--top", "board.dts", "--base", boardsdktest.RefBoard, "--reference", f.ref}, extra...)
}

func runBoardCheckTest(t *testing.T, work string, args []string) (int, map[string]string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if work != "" {
		args = append(args, "--work", work)
	}
	code := RunBoardCheck(context.Background(), args, &stdout, &stderr, CheckDeps{Python: boardsdk.LookPython, Limits: boardsdk.CompileLimits, TempDir: os.TempDir})
	out := bytes.TrimSpace(stdout.Bytes())
	if bytes.Count(out, []byte("\n")) != 0 || !json.Valid(out) {
		t.Fatalf("stdout is not one JSON report: %q (stderr %q)", out, stderr.String())
	}
	return code, reportRules(t, out), string(out)
}

func skipIfRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("board-check refuses uid 0; covered by TestBoardCheckRefusesRoot")
	}
}

// The devkit DTS passes with the fixture SDK; the read-only source is
// untouched and the work dir is removed.
func TestBoardCheckPassesDevkit(t *testing.T) {
	skipIfRoot(t)
	f := newBoardCheckFixture(t, nil)
	work := boardsdktest.ShortTempDir(t)
	code, rules, raw := runBoardCheckTest(t, work, f.args())
	if code != 0 || rules["V4"] != "pass" {
		t.Fatalf("exit %d: %s", code, raw)
	}
	for _, r := range rules {
		if r == "fail" {
			t.Fatalf("failing rule in %s", raw)
		}
	}
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Fatalf("work dir not cleaned: %v", left)
	}
	if names, _ := os.ReadDir(f.src); len(names) != 2 {
		t.Fatalf("source dir changed: %v", names)
	}
}

func TestBoardCheckFailingReport(t *testing.T) {
	skipIfRoot(t)
	f := newBoardCheckFixture(t, func(top string) string {
		return strings.Replace(top, `model = "NVIDIA Jetson Orin Nano Developer Kit";`, `model = "FAIL-V8";`, 1)
	})
	code, rules, raw := runBoardCheckTest(t, "", f.args())
	if code != 1 || rules["V8"] != "fail" {
		t.Fatalf("exit %d: %s", code, raw)
	}
}

func TestBoardCheckRefusals(t *testing.T) {
	skipIfRoot(t)
	f := newBoardCheckFixture(t, nil)
	other := filepath.Join(boardsdktest.ShortTempDir(t), "other.dtb")
	tr, _ := board.ParseFDT(boardsdktest.FinalizedReference(t))
	boardsdktest.SetRootString(tr, "admiral,board-id", "nvidia-orin-nx-devkit")
	os.WriteFile(other, boardsdktest.EncodeFDT(tr), 0o444)
	link := filepath.Join(boardsdktest.ShortTempDir(t), "src")
	os.Mkdir(link, 0o755)
	os.Symlink("/etc/passwd", filepath.Join(link, "board.dts"))
	for name, tc := range map[string]struct {
		args []string
		rule string
	}{
		"no reference":     {[]string{"--sdk", f.sdk, "--sdk-sha", f.sha, "--src", f.src, "--top", "board.dts", "--base", boardsdktest.RefBoard}, "usage"},
		"bad sdk sha":      {f.args("--sdk-sha", strings.Repeat("0", 64)), "sdk"},
		"wrong base board": {f.args("--reference", other), "reference"},
		"custom base":      {f.args("--base", "c-0b1c2d3e-4f50-4a6b-8c7d-000000000001"), "identity"},
		"top outside src":  {f.args("--top", "../board.dts"), "V1"},
		"top missing":      {f.args("--top", "nope.dts"), "V1"},
		"symlinked source": {f.args("--src", link), "V1"},
		"bad module":       {f.args("--extra-modules", "ok ../evil"), "identity"},
	} {
		t.Run(name, func(t *testing.T) {
			code, rules, raw := runBoardCheckTest(t, "", tc.args)
			if code != 2 || rules[tc.rule] != "fail" {
				t.Fatalf("exit %d: %s", code, raw)
			}
		})
	}
}

func TestBoardCheckRefusesRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs uid 0")
	}
	f := newBoardCheckFixture(t, nil)
	code, rules, raw := runBoardCheckTest(t, "", f.args())
	if code != 2 || rules["internal"] != "fail" || !strings.Contains(raw, "non-root") {
		t.Fatalf("exit %d: %s", code, raw)
	}
}
