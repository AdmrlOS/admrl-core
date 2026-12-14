package board_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func TestFDTParseAndEncodeRoundTrip(t *testing.T) {
	ref := boardsdktest.NanoReference(t)
	tr, err := board.ParseFDT(ref)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := tr.RootString("model"); s != "NVIDIA Jetson Orin Nano Developer Kit" {
		t.Fatalf("model %q", s)
	}
	again, err := board.ParseFDT(boardsdktest.EncodeFDT(tr))
	if err != nil || !reflect.DeepEqual(again, tr) {
		t.Fatalf("re-encode differs: %v", err)
	}
}

func TestFDTRejectsMalformed(t *testing.T) {
	ref := boardsdktest.NanoReference(t)
	for name, b := range map[string][]byte{
		"empty":     nil,
		"magic":     append([]byte{0, 0, 0, 0}, ref[4:]...),
		"truncated": ref[:len(ref)-100],
		"short":     ref[:39],
	} {
		if _, err := board.ParseFDT(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// A property length pointing past the structure block.
	bad := append([]byte(nil), ref...)
	idx := strings.Index(string(bad), "NVIDIA Jetson Orin Nano Developer Kit")
	if idx < 8 {
		t.Fatal("model not found")
	}
	bad[idx-8], bad[idx-7] = 0x7f, 0xff
	if _, err := board.ParseFDT(bad); err == nil {
		t.Error("oversized property length parsed")
	}
}

func TestFDTLookupAndRootString(t *testing.T) {
	tr, err := board.ParseFDT(boardsdktest.FinalizedReference(t))
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := tr.RootString("admiral,board-id"); !ok || id != boardsdktest.RefBoard {
		t.Fatalf("%q %v", id, ok)
	}
	if _, ok := tr.RootString("no-such-property"); ok {
		t.Fatal("missing property found")
	}
	if tr.Lookup("/") != tr.Root || tr.Lookup("/no/such/node") != nil {
		t.Fatal("lookup")
	}
	// A string property that is not NUL-terminated exactly once is no string.
	boardsdktest.SetRootString(tr, "x", "a")
	tr.Root.Props[len(tr.Root.Props)-1].Value = []byte("ab")
	if _, ok := tr.RootString("x"); ok {
		t.Fatal("unterminated string accepted")
	}
	tr.Root.Props[len(tr.Root.Props)-1].Value = []byte("a\x00b\x00")
	if _, ok := tr.RootString("x"); ok {
		t.Fatal("embedded NUL accepted")
	}
}
