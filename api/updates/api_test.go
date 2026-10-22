package updates

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestSystemHeaderTarget(t *testing.T) {
	for _, target := range []string{"x86-nvidia", ""} {
		t.Run("JSON/"+target, func(t *testing.T) {
			want := SystemHeader{Architecture: "amd64", Board: "board", Target: target}
			b, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			if _, ok := fields["target"]; ok != (target != "") {
				t.Fatalf("target presence: %s", b)
			}
			var got SystemHeader
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
		t.Run("CBOR/"+target, func(t *testing.T) {
			want := SystemHeader{Architecture: "amd64", Board: "board", Target: target}
			b, err := cbor.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[int]cbor.RawMessage
			if err := cbor.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			if _, ok := fields[6]; ok != (target != "") {
				t.Fatalf("key 6 presence: %x", b)
			}
			var got SystemHeader
			if err := cbor.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
	t.Run("legacy JSON", func(t *testing.T) {
		var got SystemHeader
		if err := json.Unmarshal([]byte(`{"architecture":"arm64","board":"legacy"}`), &got); err != nil {
			t.Fatal(err)
		}
		if got.Architecture != "arm64" || got.Board != "legacy" || got.Target != "" {
			t.Fatalf("legacy: %+v", got)
		}
	})
	t.Run("legacy CBOR", func(t *testing.T) {
		b, err := cbor.Marshal(map[int]string{1: "arm64", 3: "legacy"})
		if err != nil {
			t.Fatal(err)
		}
		var got SystemHeader
		if err := cbor.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Architecture != "arm64" || got.Board != "legacy" || got.Target != "" {
			t.Fatalf("legacy: %+v", got)
		}
	})
}
