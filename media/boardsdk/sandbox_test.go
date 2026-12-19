//go:build unix

package boardsdk

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary act as the sandbox child, as the real binary does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == SandboxArg {
		SandboxMain(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func TestRunAppliesRlimits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("rlimits are Linux-only")
	}
	res, err := Run(t.Context(), CompileLimits, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, OutputLimit, "/bin/cat", "/proc/self/limits")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%v %d %s", err, res.ExitCode, res.Stderr)
	}
	for _, want := range []string{
		"Max cpu time              30                   30",
		"Max file size             67108864             67108864",
		"Max processes             1024                 1024",
		"Max address space         1073741824           1073741824",
		"Max core file size        0                    0",
	} {
		// qemu-user (amd64 images on Apple silicon) does not pass RLIMIT_AS
		// to the guest; native hosts, including the CI runners, do.
		if strings.HasPrefix(want, "Max address space") && underQEMU() {
			continue
		}
		if !strings.Contains(string(res.Stdout), want) {
			t.Errorf("missing %q in\n%s", want, res.Stdout)
		}
	}
}

// underQEMU: an amd64 binary on an arm64 kernel (qemu hides itself from
// /proc/self/maps, not from /proc/cpuinfo).
func underQEMU() bool {
	cpu, _ := os.ReadFile("/proc/cpuinfo")
	return runtime.GOARCH == "amd64" && strings.Contains(string(cpu), "CPU implementer")
}

// S3: the sandboxes run as uid 10001 (k8s securityContext), where the kernel
// enforces RLIMIT_NPROC: a tool cannot fork past the cap. uid 0 is exempt, so
// this runs in the test image as --user 10001.
func TestRunNprocBindsNonRoot(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() == 0 {
		t.Skip("needs Linux and a non-root uid (RLIMIT_NPROC does not bind uid 0)")
	}
	l := CompileLimits
	l.NProc = 4
	// Every thread of the uid counts (this test's own too); 40 sleeps exceed it.
	res, err := Run(t.Context(), l, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, OutputLimit, "/bin/sh", "-c",
		"i=0; while [ $i -lt 40 ]; do sleep 5 & i=$((i+1)); done 2>&1; echo forked")
	if err != nil {
		t.Fatal(err)
	}
	// dash says "Cannot fork"; under qemu-user the thread create fails first.
	if out := strings.ToLower(string(res.Stdout) + string(res.Stderr)); !strings.Contains(out, "cannot fork") && !strings.Contains(out, "resource temporarily unavailable") {
		t.Fatalf("nproc not enforced: exit %d\n%s\n%s", res.ExitCode, res.Stdout, res.Stderr)
	}
}

// The sandboxes refuse uid 0, where RLIMIT_NPROC would not bind.
func TestRequireNonRoot(t *testing.T) {
	if err := RequireNonRoot(); (err != nil) != (os.Geteuid() == 0) {
		t.Fatalf("euid %d: %v", os.Geteuid(), err)
	}
}

// The wall clock ends a run and the tool's process group goes with it; the
// environment is exactly the one given.
func TestRunWallClockAndEnv(t *testing.T) {
	l := CompileLimits
	l.Wall = time.Second
	start := time.Now()
	res, err := Run(t.Context(), l, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, OutputLimit, "/bin/sh", "-c", "sleep 30 & sleep 30")
	if err != nil || !res.TimedOut {
		t.Fatalf("%v timed out=%v exit %d", err, res.TimedOut, res.ExitCode)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatal("wall limit not applied")
	}

	res, err = Run(t.Context(), CompileLimits, t.TempDir(), []string{"ONLY=this"}, 10, "/usr/bin/env")
	if err != nil || res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("%v %+v", err, res)
	}
	if got := string(res.Stdout); got != "ONLY=this\n" {
		t.Fatalf("environment %q", got)
	}
	// A tool that cannot be started is the sandbox child's exit 127.
	res, err = Run(t.Context(), CompileLimits, t.TempDir(), nil, OutputLimit, "/nonexistent/tool")
	if err != nil || res.ExitCode != 127 || !strings.Contains(string(res.Stderr), "sandbox: exec") {
		t.Fatalf("%v exit %d %q", err, res.ExitCode, res.Stderr)
	}
}

// Run keeps at most stdoutLimit bytes of stdout (and OutputLimit of stderr),
// whatever the tool writes, and a non-zero exit is a result, not an error.
func TestRunBoundsOutput(t *testing.T) {
	res, err := Run(t.Context(), CompileLimits, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, 5, "/bin/sh", "-c", "echo 0123456789; echo oops >&2; exit 3")
	if err != nil || res.ExitCode != 3 || string(res.Stdout) != "01234" || !strings.Contains(string(res.Stderr), "oops") {
		t.Fatalf("%v exit %d stdout %q stderr %q", err, res.ExitCode, res.Stdout, res.Stderr)
	}
	res, err = Run(t.Context(), CompileLimits, t.TempDir(), []string{"PATH=/usr/bin:/bin"}, OutputLimit, "/bin/sh", "-c", "head -c 300000 /dev/zero >&2")
	if err != nil || len(res.Stderr) != OutputLimit {
		t.Fatalf("%v stderr %d bytes, want %d", err, len(res.Stderr), OutputLimit)
	}
}
