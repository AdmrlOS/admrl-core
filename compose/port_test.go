package compose

import (
	"encoding/json"
	"testing"
)

// High ports must round-trip. With int16, 50051 came back as -15485.
func TestPortNumber_HighPortsRoundTrip(t *testing.T) {
	for _, in := range []string{"1", "80", "32767", "32768", "50051", "65535", `"8080"`} {
		var p PortNumber
		if err := json.Unmarshal([]byte(in), &p); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		out, _ := json.Marshal(p)
		want := in
		if in[0] == '"' {
			want = in[1 : len(in)-1]
		}
		if string(out) != want {
			t.Fatalf("%s round-tripped to %s", in, out)
		}
	}
}

func TestPortNumber_RejectsOutOfRange(t *testing.T) {
	for _, in := range []string{"0", "65536", "-1", "99999999999999999999", `"70000"`, "1.5"} {
		var p PortNumber
		if err := json.Unmarshal([]byte(in), &p); err == nil {
			t.Fatalf("%s accepted as %d", in, p)
		}
	}
}

// The device wire field is int16 and deployed; its bytes must not change.
func TestPortNumber_WireInt16IsBitPreserving(t *testing.T) {
	cases := map[PortNumber]int16{80: 80, 32767: 32767, 32768: -32768, 50051: -15485, 65535: -1}
	for p, want := range cases {
		if got := p.WireInt16(); got != want {
			t.Fatalf("%d -> %d, want %d", p, got, want)
		}
		if back := PortNumber(uint16(p.WireInt16())); back != p {
			t.Fatalf("device read-back of %d = %d", p, back)
		}
	}
}

// Documents written while PortNumber was int16 hold negative ports; the
// backend codec decodes every stored BSON type through these helpers.
func TestPortFromStored_DecodesLegacyValues(t *testing.T) {
	for stored, want := range map[int64]PortNumber{-15485: 50051, -1: 65535, 8080: 8080, -32768: 32768} {
		if got, err := PortFromStoredInt(stored); err != nil || got != want {
			t.Fatalf("int %d -> %d, %v; want %d", stored, got, err, want)
		}
	}
	if got, err := PortFromStoredDouble(22); err != nil || got != 22 {
		t.Fatalf("double 22 -> %d, %v", got, err)
	}
	if got, err := PortFromStoredDouble(-15485); err != nil || got != 50051 {
		t.Fatalf("double -15485 -> %d, %v", got, err)
	}
	if got, err := PortFromStoredString(" 443 "); err != nil || got != 443 {
		t.Fatalf("string 443 -> %d, %v", got, err)
	}
	for _, bad := range []float64{22.5, 70000, -40000} {
		if _, err := PortFromStoredDouble(bad); err == nil {
			t.Fatalf("double %v accepted", bad)
		}
	}
	for _, bad := range []int64{0, 65536, -40000} {
		if _, err := PortFromStoredInt(bad); err == nil {
			t.Fatalf("int %d accepted", bad)
		}
	}
	for _, bad := range []string{"", "x", "-1", "0", "70000"} {
		if _, err := PortFromStoredString(bad); err == nil {
			t.Fatalf("string %q accepted", bad)
		}
	}
}
