package boardsdk

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFailReportAndReportFails(t *testing.T) {
	raw := FailReport("admrl board check", "V1", "bad source")
	var r Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Compiler != "admrl board check" || len(r.Checks) != 1 || r.Checks[0] != (Check{Rule: "V1", Status: "fail", Message: "bad source"}) || r.Drivers == nil || r.HeadroomBytes != Headroom {
		t.Fatalf("%+v", r)
	}
	if !ReportFails(raw) {
		t.Fatal("a failing report passes")
	}
	for name, tc := range map[string]struct {
		report string
		fails  bool
	}{
		"pass and warn": {`{"checks":[{"rule":"V3","status":"pass"},{"rule":"V4","status":"warn"}]}`, false},
		"one failure":   {`{"checks":[{"rule":"V3","status":"pass"},{"rule":"V4","status":"fail"}]}`, true},
		"unknown":       {`{"checks":[{"rule":"V3","status":"skipped"}]}`, true},
		"no checks":     {`{"checks":[]}`, true},
		"empty":         {``, true},
		"not JSON":      {`nope`, true},
	} {
		if got := ReportFails(json.RawMessage(tc.report)); got != tc.fails {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestToolMessage(t *testing.T) {
	if got := ToolMessage(Result{TimedOut: true, Stderr: []byte("x")}); got != "time limit exceeded" {
		t.Error(got)
	}
	if got := ToolMessage(Result{Stderr: []byte("  boom\n")}); got != "boom" {
		t.Error(got)
	}
	if got := ToolMessage(Result{ExitCode: 7}); got != "exit status 7" {
		t.Error(got)
	}
	long := strings.Repeat("a", 3000) + "END"
	if got := ToolMessage(Result{Stderr: []byte(long)}); len(got) != 2000 || !strings.HasSuffix(got, "END") {
		t.Errorf("%d %q", len(got), got[len(got)-5:])
	}
	// A Go runtime dump says why it died on its first line: the message keeps the start as well as the end.
	const why = "runtime: failed to create new OS thread (have 2 already; errno=11)"
	dump := why + "\n" + strings.Repeat("goroutine 1 [running]:\n", 200) + "last"
	if got := ToolMessage(Result{Stderr: []byte(dump)}); len(got) > 2000 || !strings.HasPrefix(got, why) || !strings.HasSuffix(got, "last") {
		t.Errorf("%d bytes, start %q", len(got), got[:min(len(got), 80)])
	}
	if got := ToolMessage(Result{Stderr: []byte("a\xffb")}); !utf8.ValidString(got) || got != "a?b" {
		t.Errorf("%q", got)
	}
}

func TestLookPython(t *testing.T) {
	t.Setenv("BOARD_PYTHON", "")
	dir := t.TempDir()
	py := filepath.Join(dir, "python3")
	os.WriteFile(py, []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", dir)
	got, err := LookPython()
	if err != nil || got != py {
		t.Fatalf("%q %v", got, err)
	}
	t.Setenv("BOARD_PYTHON", "relative/python")
	if got, err := LookPython(); err != nil || !filepath.IsAbs(got) || !strings.HasSuffix(got, "relative/python") {
		t.Fatalf("%q %v", got, err)
	}
	t.Setenv("BOARD_PYTHON", "")
	t.Setenv("PATH", t.TempDir())
	if _, err := LookPython(); err == nil {
		t.Fatal("python3 found in an empty PATH")
	}
}
