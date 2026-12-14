//go:build unix

package assembler

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/boardsdk"
)

// TestMain lets the test binary act as the sandbox child, as Main does in the
// real assembler binary: board check re-executes it with boardsdk.SandboxArg.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == boardsdk.SandboxArg {
		boardsdk.SandboxMain(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func mainRun(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Main(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

// `assemble` exits before any worker preflight (no SHIPWRIGHT_* environment)
// and reports a usage error as Progress JSON.
func TestMainAssembleNeedsNoWorkerEnv(t *testing.T) {
	code, stdout, stderr := mainRun("assemble")
	if code != 2 || stdout != "" {
		t.Fatalf("exit %d stdout %q: %s", code, stdout, stderr)
	}
	var p standalone.Progress
	if json.Unmarshal(bytes.TrimSpace([]byte(stderr)), &p) != nil || p.Stage != "error" || p.Code != "spec" {
		t.Fatalf("stderr %q", stderr)
	}
	if strings.Contains(stderr, "SHIPWRIGHT_") {
		t.Fatal("worker preflight ran")
	}
}

func TestMainUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"preflight", "bogus"}, {"preflight", "assemble", "board-check"}} {
		if code, stdout, stderr := mainRun(args...); code != 2 || stdout != "" || !strings.Contains(stderr, "usage") {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, stdout, stderr)
		}
	}
}

// board-check without arguments prints one failing report on stdout.
func TestMainBoardCheckUsage(t *testing.T) {
	code, stdout, stderr := mainRun("board-check")
	rules := reportRules(t, []byte(strings.TrimSpace(stdout)))
	if code != 2 || rules["usage"] != "fail" || !strings.Contains(stderr, "usage: board-check") {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

func TestMainPreflight(t *testing.T) {
	// assemble: exactly what media.PreflightTools says.
	want, err := media.PreflightTools()
	code, stdout, stderr := mainRun("preflight")
	if (code == 0) != (err == nil) || (err == nil && strings.TrimSpace(stdout) != want) || (err != nil && !strings.Contains(stderr, err.Error())) {
		t.Fatalf("exit %d stdout %q stderr %q; PreflightTools %q %v", code, stdout, stderr, want, err)
	}
	if code2, _, _ := mainRun("preflight", "assemble"); code2 != code {
		t.Fatalf("preflight assemble exit %d, preflight %d", code2, code)
	}
	// board-check: a non-root uid and python3.
	_, pyErr := boardsdk.LookPython()
	switch code, stdout, stderr := mainRun("preflight", "board-check"); {
	case os.Geteuid() == 0:
		if code != 1 || !strings.Contains(stderr, "non-root") {
			t.Fatalf("root: exit %d %q", code, stderr)
		}
	case pyErr != nil:
		if code != 1 {
			t.Fatalf("no python: exit %d", code)
		}
	default:
		if code != 0 || !strings.HasPrefix(stdout, "python3 /") {
			t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
		}
	}
}
