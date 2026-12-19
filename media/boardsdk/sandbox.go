//go:build unix

package boardsdk

// Every board compile step (cpp, dtc, the SDK validator) and the signer's
// finaliser run as a fresh process that re-executes the calling binary with
// SandboxArg: the child sets its rlimits and then execs the tool, so the
// limits hold for the tool and everything it forks. The parent gives it a
// minimal environment, its own process group, a wall clock and bounded output.
// A binary that calls Run must hand SandboxArg to SandboxMain first thing in
// main (and a test binary in TestMain).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// SandboxArg is argv[1] of the sandbox child.
const SandboxArg = "__board-sandbox"

// Limits bound one sandboxed tool run.
type Limits struct {
	CPUSeconds uint64
	ASBytes    uint64
	FSizeBytes uint64
	NProc      uint64
	Wall       time.Duration
}

// CompileLimits are the contract's compile limits (CPU 30 s, AS 1 GiB, file
// size 64 MiB, nproc 1024).
//
// RLIMIT_NPROC is not a per-tool count: the kernel compares it with every
// thread of the uid, whoever started it (the caller's own Go threads, the
// other sandbox on the node, a CI runner's parallel test binaries), so the
// tool tree gets whatever the others leave. The budget is the tool tree (python,
// cpp, dtc and what they fork, 16 at most), the sandbox child (about 10
// threads), the caller's own Go threads (100 at most for an idle HTTP server)
// and the rest for the uid's other tenants. At 128 about 120 other tasks of
// the uid (a CI runner's parallel test binaries) made the tool's fork fail
// with EAGAIN in the middle of a compile. 1024 still stops a fork bomb: it
// can hold 1024 tasks for at most Wall, and on the VM the unit's TasksMax=512
// binds first.
var CompileLimits = Limits{CPUSeconds: 30, ASBytes: 1 << 30, FSizeBytes: 64 << 20, NProc: 1024, Wall: 60 * time.Second}

// OutputLimit is the default stdout bound and the stderr bound of Run.
const OutputLimit = 64 << 10

// ValidatorOutputLimit bounds the SDK validator's JSON report on stdout.
const ValidatorOutputLimit = 1 << 20

// cappedBuffer keeps the first n bytes and drops the rest. The buffer is a
// field, not embedded: an embedded bytes.Buffer promotes ReadFrom, and
// io.Copy from the tool's pipe would use it and skip the bound.
type cappedBuffer struct {
	buf bytes.Buffer
	n   int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.n - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Bytes is what was kept.
func (c *cappedBuffer) Bytes() []byte { return c.buf.Bytes() }

// Result is one finished run: bounded stdout and stderr, the exit code (-1
// for a signal) and whether the wall clock ended it.
type Result struct {
	Stdout, Stderr []byte
	ExitCode       int
	TimedOut       bool
}

// Run runs prog with args in dir under limits l, keeping at most
// stdoutLimit bytes of stdout. env replaces the environment entirely. A
// non-zero exit is not an error; failing to start is.
func Run(ctx context.Context, l Limits, dir string, env []string, stdoutLimit int, prog string, args ...string) (Result, error) {
	self, err := os.Executable()
	if err != nil {
		return Result{}, err
	}
	argv := []string{SandboxArg, strconv.FormatUint(l.CPUSeconds, 10), strconv.FormatUint(l.ASBytes, 10),
		strconv.FormatUint(l.FSizeBytes, 10), strconv.FormatUint(l.NProc, 10), "--", prog}
	ctx, cancel := context.WithTimeout(ctx, l.Wall)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, append(argv, args...)...)
	cmd.Dir, cmd.Env = dir, env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	stdout, stderr := &cappedBuffer{n: stdoutLimit}, &cappedBuffer{n: OutputLimit}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	// Whatever the tool left behind in its group goes too.
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), TimedOut: ctx.Err() != nil}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
		if res.ExitCode == 0 {
			res.ExitCode = -1
		}
	default:
		return res, err
	}
	return res, nil
}

// SandboxMain is the child: args = os.Args[1:] = [SandboxArg, cpu, as, fsize, nproc, "--", prog, args...].
// It never returns.
func SandboxMain(args []string) {
	if len(args) < 7 || args[5] != "--" {
		fmt.Fprintln(os.Stderr, "sandbox: bad arguments")
		os.Exit(126)
	}
	var v [4]uint64
	for i := range v {
		n, err := strconv.ParseUint(args[1+i], 10, 64)
		if err != nil || n == 0 {
			fmt.Fprintln(os.Stderr, "sandbox: bad limit")
			os.Exit(126)
		}
		v[i] = n
	}
	quiesce()
	if err := applyRlimits(v[0], v[1], v[2], v[3]); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox:", err)
		os.Exit(126)
	}
	prog := args[6]
	if err := syscall.Exec(prog, args[6:], os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox: exec:", err)
		os.Exit(127)
	}
}

// quiesce runs before the limits go on. From the first setrlimit to the exec
// the child is a Go process under RLIMIT_AS and RLIMIT_NPROC (NPROC counts
// every thread of the uid, not only this one's), and the runtime must not need
// a new thread or a new heap arena in that window: a collector cycle or a
// background worker would, and "failed to create new OS thread" or "out of
// memory" would end the child with a runtime dump instead of the tool's
// output. One P, no collector and the main goroutine pinned to its thread
// leave only the setrlimit and exec system calls, both raw.
func quiesce() {
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(-1)
	runtime.LockOSThread()
}

func setRlimit(resource int, n uint64) error {
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: n, Max: n})
}

// RequireNonRoot: RLIMIT_NPROC does not bind uid 0 in the initial user
// namespace, so the board sandboxes refuse to run as root (amendment 5).
func RequireNonRoot() error {
	if os.Geteuid() == 0 {
		return errors.New("board sandboxes must run as a non-root uid (RLIMIT_NPROC does not bind uid 0)")
	}
	return nil
}

// ToolMessage keeps at most toolMessageBytes of stderr: the head (the line
// that says why a tool died, such as a Go runtime's "failed to create new OS
// thread" or a Python traceback's first frame) and the tail (its last line,
// the error), with toolMessageGap between them when the middle is dropped.
const (
	toolMessageHead  = 500
	toolMessageGap   = "\n...\n"
	toolMessageBytes = 2000
	toolMessageTail  = toolMessageBytes - toolMessageHead - len(toolMessageGap)
)

// ToolMessage is a failed run's message for a report: the time limit, else
// the start and the end of stderr (valid UTF-8, at most toolMessageBytes),
// else the exit status.
func ToolMessage(r Result) string {
	if r.TimedOut {
		return "time limit exceeded"
	}
	msg := strings.TrimSpace(string(r.Stderr))
	if len(msg) > toolMessageBytes {
		msg = msg[:toolMessageHead] + toolMessageGap + msg[len(msg)-toolMessageTail:]
	}
	if !utf8.ValidString(msg) {
		msg = strings.ToValidUTF8(msg, "?")
	}
	if msg == "" {
		msg = fmt.Sprintf("exit status %d", r.ExitCode)
	}
	return msg
}
