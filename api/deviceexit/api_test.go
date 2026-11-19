package deviceexit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const goodSum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestImageValidate(t *testing.T) {
	ok := map[string]Image{
		"https":              {URL: "https://images.example.com/a/b.img.zst", SHA256: goodSum},
		"https with size":    {URL: "https://images.example.com/a.img", SHA256: goodSum, Size: 1 << 30},
		"https query+auth":   {URL: "https://u:p@images.example.com/a.img?sig=abc#f", SHA256: goodSum},
		"https port":         {URL: "https://images.example.com:8443/a.img", SHA256: goodSum},
		"http loopback v4":   {URL: "http://127.0.0.1:8000/a.img", SHA256: goodSum},
		"http loopback v4b":  {URL: "http://127.5.5.5/a.img", SHA256: goodSum},
		"http loopback v6":   {URL: "http://[::1]:8000/a.img", SHA256: goodSum},
		"http localhost":     {URL: "http://localhost/a.img", SHA256: goodSum},
		"http LOCALHOST":     {URL: "http://LOCALHOST/a.img", SHA256: goodSum},
		"http rfc1918 10":    {URL: "http://10.1.2.3/a.img", SHA256: goodSum},
		"http rfc1918 172":   {URL: "http://172.16.0.1/a.img", SHA256: goodSum},
		"http rfc1918 172b":  {URL: "http://172.31.255.254/a.img", SHA256: goodSum},
		"http rfc1918 192":   {URL: "http://192.168.1.50:8080/a.img", SHA256: goodSum},
		"https lab host too": {URL: "https://192.168.1.50/a.img", SHA256: goodSum},
	}
	for name, img := range ok {
		if err := img.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	bad := map[string]struct {
		img  Image
		want string
	}{
		"empty url":          {Image{SHA256: goodSum}, "url: required"},
		"unparsable url":     {Image{URL: "https://exa mple.com/\x7f", SHA256: goodSum}, "url: invalid"},
		"bad percent":        {Image{URL: "https://example.com/%zz", SHA256: goodSum}, "url: invalid"},
		"no host":            {Image{URL: "https:///a.img", SHA256: goodSum}, "host required"},
		"no scheme":          {Image{URL: "example.com/a.img", SHA256: goodSum}, "host required"},
		"ftp":                {Image{URL: "ftp://example.com/a.img", SHA256: goodSum}, "not allowed"},
		"file":               {Image{URL: "file:///a.img", SHA256: goodSum}, "host required"},
		"http public":        {Image{URL: "http://example.com/a.img", SHA256: goodSum}, "http is only allowed"},
		"http public ip":     {Image{URL: "http://8.8.8.8/a.img", SHA256: goodSum}, "http is only allowed"},
		"http 172.32":        {Image{URL: "http://172.32.0.1/a.img", SHA256: goodSum}, "http is only allowed"},
		"http 192.169":       {Image{URL: "http://192.169.0.1/a.img", SHA256: goodSum}, "http is only allowed"},
		"http link local":    {Image{URL: "http://169.254.1.1/a.img", SHA256: goodSum}, "http is only allowed"},
		"http v6 ula":        {Image{URL: "http://[fd00::1]/a.img", SHA256: goodSum}, "http is only allowed"},
		"http localhost sfx": {Image{URL: "http://localhost.example.com/a.img", SHA256: goodSum}, "http is only allowed"},
		"sha empty":          {Image{URL: "https://example.com/a.img"}, "sha256"},
		"sha short":          {Image{URL: "https://example.com/a.img", SHA256: goodSum[:63]}, "sha256"},
		"sha long":           {Image{URL: "https://example.com/a.img", SHA256: goodSum + "0"}, "sha256"},
		"sha upper":          {Image{URL: "https://example.com/a.img", SHA256: strings.ToUpper(goodSum)}, "sha256"},
		"sha non-hex":        {Image{URL: "https://example.com/a.img", SHA256: strings.Repeat("g", 64)}, "sha256"},
		"size negative":      {Image{URL: "https://example.com/a.img", SHA256: goodSum, Size: -1}, "size"},
	}
	for name, tc := range bad {
		err := tc.img.Validate()
		if err == nil {
			t.Errorf("%s: want error containing %q, got nil", name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", name, err, tc.want)
		}
	}
}

func TestImageValidateErrorDoesNotLeakURL(t *testing.T) {
	img := Image{URL: "https://user:secret@exa mple.com/a?sig=topsecret", SHA256: goodSum}
	err := img.Validate()
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks URL content: %q", err)
	}
	// A rejected http URL must not echo credentials either.
	img = Image{URL: "http://u:secret@example.com/a?sig=topsecret", SHA256: goodSum}
	if err := img.Validate(); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("http error leaks URL content: %v", err)
	}
}

func TestRedactURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://images.example.com/a/b.img", "https://images.example.com/a/b.img"},
		{"https://user:pw@images.example.com/a/b.img?X-Sig=abc&t=1#frag", "https://images.example.com/a/b.img"},
		{"http://10.0.0.5:8080/x.img.gz", "http://10.0.0.5:8080/x.img.gz"},
		{"HTTPS://Example.com/Path", "https://Example.com/Path"},
		{"https://example.com", "https://example.com"},
		{"https://example.com/a%20b/c", "https://example.com/a%20b/c"},
		{"https://example.com/?q=1", "https://example.com/"},
		{"http://[::1]:9000/a", "http://[::1]:9000/a"},
		{"", ""},
		{"not a url", ""},
		{"example.com/a", ""},
		{"/just/a/path", ""},
		{"https:///a", ""},
		{"mailto:someone@example.com", ""},
		{"https://exa mple.com/", ""},
		{"https://example.com/%zz", ""},
		{"://nope", ""},
	}
	for _, tc := range cases {
		if got := RedactURL(tc.in); got != tc.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRedactURLNeverLeaks(t *testing.T) {
	got := RedactURL("https://alice:hunter2@host.example/p?token=abc#frag")
	for _, s := range []string{"alice", "hunter2", "token", "abc", "frag", "?", "#", "@"} {
		if strings.Contains(got, s) {
			t.Fatalf("RedactURL leaked %q: %q", s, got)
		}
	}
}

func TestRequestValidate(t *testing.T) {
	img := &Image{URL: "https://images.example.com/a.img", SHA256: goodSum}
	ok := map[string]Request{
		"arm":              {Op: OpArm, Image: img},
		"arm auto confirm": {Op: OpArm, Image: img, AutoConfirm: true, RequestedBy: "a@b.c", RequestID: "r1"},
		"confirm":          {Op: OpConfirm},
		"abort":            {Op: OpAbort, RequestID: "r2"},
		"retry":            {Op: OpRetry},
		"status":           {Op: OpStatus},
	}
	for name, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	bad := map[string]struct {
		req  Request
		want string
	}{
		"empty op":           {Request{}, "op: required"},
		"unknown op":         {Request{Op: "wipe"}, "unknown value"},
		"op case":            {Request{Op: "ARM", Image: img}, "unknown value"},
		"arm no image":       {Request{Op: OpArm}, "image: required"},
		"arm bad image":      {Request{Op: OpArm, Image: &Image{URL: "http://example.com/a", SHA256: goodSum}}, "image:"},
		"arm bad sha":        {Request{Op: OpArm, Image: &Image{URL: "https://example.com/a"}}, "sha256"},
		"confirm with image": {Request{Op: OpConfirm, Image: img}, "image: not allowed for confirm"},
		"abort with image":   {Request{Op: OpAbort, Image: img}, "image: not allowed for abort"},
		"retry with image":   {Request{Op: OpRetry, Image: img}, "image: not allowed for retry"},
		"status with image":  {Request{Op: OpStatus, Image: img}, "image: not allowed for status"},
		"confirm auto":       {Request{Op: OpConfirm, AutoConfirm: true}, "autoConfirm: not allowed for confirm"},
		"status auto":        {Request{Op: OpStatus, AutoConfirm: true}, "autoConfirm: not allowed for status"},
	}
	for name, tc := range bad {
		err := tc.req.Validate()
		if err == nil {
			t.Errorf("%s: want error containing %q, got nil", name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", name, err, tc.want)
		}
	}
}

func TestValidOp(t *testing.T) {
	phases := []string{
		PhaseIdle, PhaseArmed, PhaseStaging, PhaseVerifyFailed, PhaseStaged,
		PhaseWriting, PhaseWritten, PhaseWriteFailed, PhaseAborted,
	}
	ops := []string{OpArm, OpConfirm, OpAbort, OpRetry, OpStatus}
	// want[op] is the set of phases where op is valid, straight from the
	// contract table.
	want := map[string][]string{
		OpArm:     {PhaseIdle, PhaseAborted},
		OpConfirm: {PhaseStaged},
		OpAbort:   {PhaseArmed, PhaseStaging, PhaseVerifyFailed, PhaseStaged},
		OpRetry:   {PhaseVerifyFailed},
		OpStatus:  phases,
	}
	for _, op := range ops {
		valid := map[string]bool{}
		for _, p := range want[op] {
			valid[p] = true
		}
		for _, p := range phases {
			if got := ValidOp(p, op); got != valid[p] {
				t.Errorf("ValidOp(%q, %q) = %v, want %v", p, op, got, valid[p])
			}
		}
	}

	// Empty phase is idle.
	if !ValidOp("", OpArm) || !ValidOp("", OpStatus) || ValidOp("", OpConfirm) || ValidOp("", OpAbort) || ValidOp("", OpRetry) {
		t.Error("empty phase must behave as idle")
	}
	// Unknown phase and unknown op are never valid, status included.
	if ValidOp("bogus", OpStatus) || ValidOp("bogus", OpArm) {
		t.Error("unknown phase must be invalid")
	}
	if ValidOp(PhaseIdle, "wipe") || ValidOp(PhaseIdle, "") {
		t.Error("unknown op must be invalid")
	}
}

func TestConstantsPinned(t *testing.T) {
	if fmt.Sprintf(SubjectFmtCommand, "d1") != "cmd.d1.exit" || fmt.Sprintf(SubjectFmtState, "d1") != "backend.d1.exit.state" {
		t.Fatal("subject formats changed")
	}
	if ProgressKind != "device_exit" || ConditionExit != "DeviceExit" || BootReasonExit != "device_exit" {
		t.Fatal("identifiers changed")
	}
	if ConditionWorkloadVolumeReformatted != "WorkloadVolumeReformatted" || ReasonExitAbort != "device_exit_abort" {
		t.Fatal("reformat condition identifiers changed")
	}
	if MaxAttempts != 3 || RAMHeadroomBytes != 512<<20 || StageAlignBytes != 1<<20 || MarkerVersion != 1 {
		t.Fatal("limits changed")
	}
	strs := map[string]string{
		OpArm: "arm", OpConfirm: "confirm", OpAbort: "abort", OpRetry: "retry", OpStatus: "status",
		PhaseIdle: "idle", PhaseArmed: "armed", PhaseStaging: "staging", PhaseVerifyFailed: "verify_failed",
		PhaseStaged: "staged", PhaseWriting: "writing", PhaseWritten: "written", PhaseWriteFailed: "write_failed",
		PhaseAborted:    "aborted",
		CodeUnsupported: "unsupported", CodeInvalid: "invalid", CodeBusy: "busy", CodeWrongPhase: "wrong_phase",
		CodeInsufficientMemory: "insufficient_memory", CodeImageUnreachable: "image_unreachable",
		CodeImageTooLarge: "image_too_large", CodeNotArmed: "not_armed", CodeInternal: "internal",
		CompressionRaw: "raw", CompressionGzip: "gzip", CompressionZstd: "zstd", CompressionXz: "xz",
	}
	for got, want := range strs {
		if got != want {
			t.Errorf("constant %q, want %q", got, want)
		}
	}
}

// cborKeys returns the integer-key set of the CBOR encoding of v.
func cborKeys(t *testing.T, v any) map[int]any {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCBORKeys(t *testing.T) {
	now := time.Date(2026, 11, 3, 1, 2, 3, 0, time.UTC)
	cases := []struct {
		name string
		v    any
		want []int
	}{
		{"Image", Image{URL: "u", SHA256: "s", Size: 3}, []int{1, 2, 3}},
		{"Request", Request{Op: "arm", Image: &Image{URL: "u"}, AutoConfirm: true, RequestedBy: "x", RequestID: "y"}, []int{1, 2, 3, 4, 5}},
		{"Reply", Reply{OK: true, Code: "c", Message: "m", State: &State{Phase: "idle"}}, []int{1, 2, 3, 4}},
		{"Preflight", Preflight{MemTotalBytes: 1, RequiredBytes: 1, SlotBytes: 1, DataUsedBytes: 1, DiskBytes: 1, TargetDisk: "d", ImageBytes: 1, ImageAcceptRanges: true, AbortRequiresReformat: true}, []int{1, 2, 3, 4, 5, 6, 7, 8, 9}},
		// Key 9 is optional: false is not encoded, so an old reader sees
		// exactly the eight keys it knows.
		{"Preflight without reformat", Preflight{MemTotalBytes: 1, RequiredBytes: 1, SlotBytes: 1, DataUsedBytes: 1, DiskBytes: 1, TargetDisk: "d", ImageBytes: 1, ImageAcceptRanges: true}, []int{1, 2, 3, 4, 5, 6, 7, 8}},
		{"State", State{
			Phase: "p", RequestID: "r", URLRedacted: "u", SHA256: "s", AutoConfirm: true, Attempts: 1, Compression: "c",
			TargetDisk: "d", DiskBytes: 1, StageOffset: 1, CompressedBytes: 1, StagedBytes: 1, DecompressedBytes: 1,
			WrittenBytes: 1, Percent: 1.5, Error: "e", ErrorOffset: 1, RequestedBy: "b", RequestedAt: now, UpdatedAt: now,
			Preflight: &Preflight{DiskBytes: 1},
		}, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21}},
	}
	for _, tc := range cases {
		m := cborKeys(t, tc.v)
		if len(m) != len(tc.want) {
			t.Errorf("%s: %d keys %v, want %d", tc.name, len(m), m, len(tc.want))
		}
		for _, k := range tc.want {
			if _, ok := m[k]; !ok {
				t.Errorf("%s: key %d missing in %v", tc.name, k, m)
			}
		}
	}
	// Zero State must not emit the time fields (omitzero).
	if m := cborKeys(t, State{}); len(m) != 0 {
		t.Errorf("zero State encodes %v, want empty", m)
	}
}

func TestStateRoundTrip(t *testing.T) {
	now := time.Date(2026, 11, 3, 1, 2, 3, 0, time.UTC)
	in := Reply{
		OK: true, Message: "armed",
		State: &State{
			Phase: PhaseStaging, RequestID: "r1", URLRedacted: "https://h/p", SHA256: goodSum, Attempts: 2,
			Compression: CompressionZstd, TargetDisk: "/dev/nvme0n1", DiskBytes: 1 << 40, StageOffset: 1 << 20,
			CompressedBytes: 1 << 30, StagedBytes: 1 << 29, Percent: 50, RequestedBy: "a@b.c",
			RequestedAt: now, UpdatedAt: now,
			Preflight: &Preflight{MemTotalBytes: 8 << 30, RequiredBytes: 4 << 30, ImageBytes: 1 << 30, ImageAcceptRanges: true},
		},
	}
	jb, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var jo Reply
	if err := json.Unmarshal(jb, &jo); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, jo) {
		t.Fatalf("json round trip:\n got %+v\nwant %+v", jo, in)
	}
	cb, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var co Reply
	if err := cbor.Unmarshal(cb, &co); err != nil {
		t.Fatal(err)
	}
	if !co.State.RequestedAt.Equal(now) || !co.State.UpdatedAt.Equal(now) {
		t.Fatalf("cbor times: %+v", co.State)
	}
	co.State.RequestedAt, co.State.UpdatedAt = now, now
	if !reflect.DeepEqual(in, co) {
		t.Fatalf("cbor round trip:\n got %+v\nwant %+v", co, in)
	}
}

func TestJSONKeys(t *testing.T) {
	b, err := json.Marshal(State{Phase: PhaseIdle, URLRedacted: "u", RequestID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"phase", "requestId", "urlRedacted", "autoConfirm", "attempts", "requestedAt", "updatedAt"} {
		if _, ok := m[k]; !ok {
			t.Errorf("State JSON missing %q: %v", k, m)
		}
	}
	if _, ok := m["preflight"]; ok {
		t.Error("nil preflight must be omitted")
	}
}

func TestMarkerAndProgressJSON(t *testing.T) {
	now := time.Date(2026, 11, 3, 1, 2, 3, 0, time.UTC)
	m := Marker{Version: MarkerVersion, URL: "https://h/p?sig=x", SHA256: goodSum, Size: 5, AutoConfirm: true, RequestID: "r", RequestedBy: "u", RequestedAt: now}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"version", "url", "sha256", "size", "autoConfirm", "requestId", "requestedBy", "requestedAt"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("Marker JSON missing %q", k)
		}
	}
	var back Marker
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m, back) {
		t.Fatalf("marker round trip: %+v vs %+v", back, m)
	}
	// Size is omitted when zero.
	b, _ = json.Marshal(Marker{Version: 1})
	raw = nil
	_ = json.Unmarshal(b, &raw)
	if _, ok := raw["size"]; ok {
		t.Error("marker size must be omitted when zero")
	}

	p := Progress{RequestID: "r", StageOffset: 1, StagedBytes: 2, CompressedBytes: 3, Verified: true, WriteStarted: true}
	b, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	raw = nil
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"requestId", "stageOffset", "stagedBytes", "compressedBytes", "verified", "writeStarted"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("Progress JSON missing %q", k)
		}
	}
	var pb Progress
	if err := json.Unmarshal(b, &pb); err != nil || pb != p {
		t.Fatalf("progress round trip: %+v %v", pb, err)
	}
}

func TestSecureBootValidate(t *testing.T) {
	img := &Image{URL: "https://images.example.com/a.img", SHA256: goodSum}
	bundle := []byte(`{"mode":"transfer"}`)
	ok := map[string]Request{
		"arm without secure boot": {Op: OpArm, Image: img},
		"arm transfer":            {Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootTransfer, Bundle: bundle}},
		"arm release":             {Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootRelease, Bundle: bundle}},
		"arm keep":                {Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootKeep}},
	}
	for name, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	big := make([]byte, MaxSecureBootBundle+1)
	bad := map[string]struct {
		req  Request
		want string
	}{
		"unknown mode":       {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: "wipe"}}, "secureBoot: mode"},
		"empty mode":         {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{}}, "secureBoot: mode"},
		"transfer no bundle": {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootTransfer}}, "secureBoot: bundle"},
		"release no bundle":  {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootRelease}}, "secureBoot: bundle"},
		"keep with bundle":   {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootKeep, Bundle: bundle}}, "secureBoot: bundle"},
		"bundle too large":   {Request{Op: OpArm, Image: img, SecureBoot: &SecureBoot{Mode: SecureBootTransfer, Bundle: big}}, "secureBoot: bundle"},
		"with restore":       {Request{Op: OpArm, Restore: &Restore{}, SecureBoot: &SecureBoot{Mode: SecureBootKeep}}, "secureBoot: not allowed for a restore"},
		"confirm":            {Request{Op: OpConfirm, SecureBoot: &SecureBoot{Mode: SecureBootKeep}}, "secureBoot: not allowed for confirm"},
		"plan":               {Request{Op: OpPlan, SecureBoot: &SecureBoot{Mode: SecureBootKeep}}, "secureBoot: not allowed for plan"},
	}
	for name, tc := range bad {
		err := tc.req.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		}
	}
	if SecureBootTransfer != "transfer" || SecureBootRelease != "release" || SecureBootKeep != "keep" ||
		CodeSecureBootRequired != "secure_boot_required" || CodeSecureBootRefused != "secure_boot_refused" {
		t.Fatal("secure boot identifiers changed")
	}
}

// TestSecureBootWire: the new keys are appended (Request 7, State 22) and
// absent when unset, so old readers and old requests are unchanged.
func TestSecureBootWire(t *testing.T) {
	sb := &SecureBoot{Mode: SecureBootTransfer, Bundle: []byte("{}")}
	if m := cborKeys(t, Request{Op: "arm", SecureBoot: sb}); len(m) != 2 || m[7] == nil {
		t.Fatalf("request keys %v", m)
	}
	if m := cborKeys(t, *sb); len(m) != 2 || m[1] == nil || m[2] == nil {
		t.Fatalf("secure boot keys %v", m)
	}
	if m := cborKeys(t, State{SecureBoot: SecureBootRelease}); len(m) != 1 || m[22] == nil {
		t.Fatalf("state keys %v", m)
	}
	pk := strings.Repeat("ab", 32)
	if m := cborKeys(t, State{SecureBoot: SecureBootTransfer, SecureBootPKSHA256: pk}); len(m) != 2 || m[23] != pk {
		t.Fatalf("state pk keys %v", m)
	}
	if b, _ := json.Marshal(State{SecureBootPKSHA256: pk}); !strings.Contains(string(b), `"secureBootPkSha256":"`+pk+`"`) {
		t.Fatalf("state pk json %s", b)
	}
	if m := cborKeys(t, Request{Op: "arm"}); len(m) != 1 {
		t.Fatalf("plain request keys %v", m)
	}
	for _, v := range []any{Marker{Version: 1}, Progress{}, State{}} {
		b, _ := json.Marshal(v)
		if strings.Contains(strings.ToLower(string(b)), "secureboot") {
			t.Errorf("unset secure boot field encoded: %s", b)
		}
	}
	mk := Marker{Version: 1, SecureBoot: sb}
	b, _ := json.Marshal(mk)
	var back Marker
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back.SecureBoot, sb) {
		t.Fatalf("marker round trip %+v %v", back.SecureBoot, err)
	}
	p := Progress{SecureBootStarted: true}
	b, _ = json.Marshal(p)
	if !strings.Contains(string(b), `"secureBootStarted":true`) {
		t.Fatalf("progress %s", b)
	}
}
