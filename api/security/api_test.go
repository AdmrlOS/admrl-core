package security

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func sample() Event {
	return Event{ID: [16]byte{1, 2, 3}, Boot: "b", Seq: 1, TimeMillis: 1798848000000, Kind: KindUSBBlocked, Severity: SeverityMedium, Outcome: OutcomeBlocked, Object: "0781:5567"}
}

// The bytes deployed devices send: they never change.
func TestGolden(t *testing.T) {
	got, err := Encode([]Event{sample()})
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	const want = "a10181a80150010203000000000000000000000000000261620301041b000001a2d3b23000056b7573622e626c6f636b656406030767626c6f636b65640869303738313a35353637"
	if h := hex.EncodeToString(got[0]); h != want {
		t.Fatalf("got  %s\nwant %s", h, want)
	}
	b, err := Decode(got[0])
	if err != nil || !reflect.DeepEqual(b.Events, []Event{sample()}) {
		t.Fatalf("%+v %v", b, err)
	}
}

func TestClampMakesAnyEventFit(t *testing.T) {
	e := sample()
	e.Object = strings.Repeat("é", MaxString)
	e.Actor = "a\xff"
	e.Detail = map[string]string{}
	for i := range 20 {
		e.Detail[strings.Repeat("k", 300)+string(rune('a'+i))] = strings.Repeat("v", 300)
	}
	e.Detail["a"] = "kept"
	args := []string{"sh", "-c", strings.Repeat("x", 3*MaxArgsBytes), "gone"}
	e.Process = &Process{Path: "/bin/sh", Args: args}
	e.Clamp()
	if e.Detail["a"] != "kept" || !e.Process.ArgsCut || len(e.Process.Args) != 3 || e.Process.Args[1] != "-c" || e.Actor != "a?" {
		t.Fatalf("%+v %+v", e, e.Process.Args[:2])
	}
	if len(args[2]) != 3*MaxArgsBytes {
		t.Fatal("the caller's arguments were changed")
	}
	got, err := Encode([]Event{e})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(got[0]); err != nil {
		t.Fatal(err)
	}
}

func TestEncodeSplitsAndLosesNothing(t *testing.T) {
	var in []Event
	for i := range 200 {
		e := sample()
		e.Seq = uint64(i + 1)
		e.Process = &Process{Path: "/x", Args: []string{strings.Repeat("y", MaxArgsBytes)}}
		in = append(in, e)
	}
	msgs, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	var out []Event
	for _, m := range msgs {
		b, err := Decode(m)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b.Events...)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("%d in, %d out", len(in), len(out))
	}
}

func TestDecodeRefuses(t *testing.T) {
	long := sample()
	long.Object = strings.Repeat("x", MaxString+1)
	none := sample()
	none.Seq = 0
	args := sample()
	args.Process = &Process{Path: "/x", Args: []string{strings.Repeat("y", MaxArgsBytes+1)}}
	for name, e := range map[string]Event{"long string": long, "no number": none, "long arguments": args} {
		b, err := encMode.Marshal(Batch{Events: []Event{e}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Decode(bytes.Repeat([]byte{0}, MaxBatchBytes+1)); err == nil {
		t.Error("oversized message accepted")
	}
}

func TestEveryKindHasASeverity(t *testing.T) {
	for k, s := range severities {
		if s.String() == "unknown" {
			t.Errorf("%s: %d", k, s)
		}
	}
	if _, ok := Kind("nonsense").Severity(); ok {
		t.Error("an unknown kind has a severity")
	}
}

func FuzzDecode(f *testing.F) {
	b, _ := Encode([]Event{sample()})
	f.Add(b[0])
	f.Add([]byte{0xa1, 0x01, 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		b, err := Decode(in)
		if err != nil || len(b.Events) == 0 {
			return
		}
		for i := range b.Events {
			b.Events[i].Clamp()
		}
		out, err := Encode(b.Events)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, m := range out {
			again, err := Decode(m)
			if err != nil {
				t.Fatal(err)
			}
			n += len(again.Events)
		}
		if n != len(b.Events) {
			t.Fatalf("%d events became %d", len(b.Events), n)
		}
	})
}
