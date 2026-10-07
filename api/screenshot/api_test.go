package screenshot

import (
	"errors"
	"strings"
	"testing"
)

const goodShot = "abcdef0123456789"

func TestSubjects(t *testing.T) {
	if got := RequestSubject("dev1"); got != "cmd.dev1.device.screenshot.v2" {
		t.Fatal(got)
	}
	if got := ChunkSubject("dev1", goodShot, 42); got != "edge.dev1.screenshot."+goodShot+".000042" {
		t.Fatal(got)
	}
	if got := DoneSubject("dev1", goodShot); got != "edge.dev1.screenshot."+goodShot+".done" {
		t.Fatal(got)
	}
}

func TestParseRoundTrip(t *testing.T) {
	for _, seq := range []int{0, 1, 999999} {
		d, s, q, done, err := ParseChunkSubject(ChunkSubject("dev-1", goodShot, seq))
		if err != nil || d != "dev-1" || s != goodShot || q != seq || done {
			t.Fatalf("seq %d: %v %v %v %v %v", seq, d, s, q, done, err)
		}
	}
	d, s, q, done, err := ParseChunkSubject(DoneSubject("dev1", goodShot))
	if err != nil || d != "dev1" || s != goodShot || q != 0 || !done {
		t.Fatalf("done: %v %v %v %v %v", d, s, q, done, err)
	}
}

func TestParseRejects(t *testing.T) {
	bad := []string{
		"", "edge", "edge.d.screenshot.x.000001",
		"edge.d.screenshot." + goodShot,
		"edge.d.screenshot." + goodShot + ".1",
		"edge.d.screenshot." + goodShot + ".0000001",
		"edge.d.screenshot." + goodShot + ".00000a",
		"edge.d.screenshot." + goodShot + ".-00001",
		"edge.d.screenshot." + goodShot + ".+00001",
		"edge.d.screenshot." + goodShot + ".DONE",
		"edge.d.screenshot." + goodShot + ".000001.extra",
		"edge.d.screenshot." + goodShot + ".*",
		"edge.d.screenshot." + goodShot + ".>",
		"edge.*.screenshot." + goodShot + ".000001",
		"edge..screenshot." + goodShot + ".000001",
		"edge.d.screenshot.*.000001",
		"edge.d.screenshot.>.done",
		"edge.d.screenshot.short.done",
		"edge.d.screenshot." + strings.Repeat("a", 65) + ".done",
		"edge.d.other." + goodShot + ".done",
		"evt.d.screenshot." + goodShot + ".done",
		"edge.d.screenshot." + goodShot + "x*.done",
		"edge.d e.screenshot." + goodShot + ".done",
	}
	for _, s := range bad {
		if _, _, _, _, err := ParseChunkSubject(s); !errors.Is(err, ErrBadSubject) {
			t.Errorf("%q: expected ErrBadSubject, got %v", s, err)
		}
	}
}

func TestValidShotID(t *testing.T) {
	ok := []string{goodShot, strings.Repeat("A", 64), "ABCDEFGHIJKLMNOP234567ab", "a-b_c-d_e-f_g-h_"}
	for _, s := range ok {
		if !ValidShotID(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	bad := []string{"", "abc", strings.Repeat("a", 15), strings.Repeat("a", 65),
		"abcdef.123456789", "abcdef*123456789", "abcdef>123456789", "abcdef 123456789",
		"abcdef/123456789", "abcdef=123456789", "abcdef12345678é9", "abcdef\n123456789"}
	for _, s := range bad {
		if ValidShotID(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestLimits(t *testing.T) {
	if DefaultChunkSize != 131072 || MaxChunkSize != 262144 || MaxImageBytes != 33554432 {
		t.Fatal("limits changed")
	}
}
