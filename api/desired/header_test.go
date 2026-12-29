package desired

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var pi4Header = []HeaderFunction{
	{Name: "pwm0", Pins: []int{18}},
	{Name: "spi0", Pins: []int{7, 8, 9, 10, 11}},
	{Name: "spi0-1cs", Pins: []int{8, 9, 10, 11}},
}

func TestHeaderSetting(t *testing.T) {
	for _, tc := range []struct {
		in       string
		names    []string
		badForm  bool
		badBoard bool
	}{
		{in: ""}, {in: "default"}, {in: "none"},
		{in: "spi0,pwm0", names: []string{"pwm0", "spi0"}},
		{in: "spi0,spi0-1cs", names: []string{"spi0", "spi0-1cs"}, badBoard: true}, // share GPIO 8-11
		{in: "i2s", names: []string{"i2s"}, badBoard: true},
		{in: "spi0,spi0", badForm: true},
		{in: "spi0,none", badForm: true},
		{in: "default,spi0", badForm: true},
		{in: "spi0 pwm0", badForm: true},
		{in: "SPI0", badForm: true},
		{in: "spi0,", badForm: true},
		{in: "../x", badForm: true},
	} {
		names, err := ParseHeader(tc.in)
		if (err != nil) != tc.badForm || !slices.Equal(names, tc.names) {
			t.Errorf("ParseHeader(%q) = %v, %v", tc.in, names, err)
			continue
		}
		if err := CheckHeader(names, pi4Header); (err != nil) != tc.badBoard {
			t.Errorf("CheckHeader(%q) = %v", tc.in, err)
		}
		if len(names) > 0 {
			again, err := ParseHeader(FormatHeader(names))
			if err != nil || !slices.Equal(again, names) {
				t.Errorf("%q does not round trip: %v %v", tc.in, again, err)
			}
		}
	}
}

func FuzzParseHeader(f *testing.F) {
	f.Add("spi0,pwm0")
	f.Add("none")
	f.Fuzz(func(t *testing.T, s string) {
		names, err := ParseHeader(s)
		if err != nil || len(names) == 0 {
			return
		}
		if len(names) > MaxHeaderFunctions || slices.ContainsFunc(names, func(n string) bool { return !ValidHeaderName(n) }) {
			t.Fatalf("%q accepted as %q", s, names)
		}
	})
}

// Wire: key 11, and nothing at all when unset (existing revisions hold).
func TestHeaderWire(t *testing.T) {
	b, err := cbor.Marshal(SystemSpec{Header: "none"})
	if err != nil || hex.EncodeToString(b) != "a10b646e6f6e65" {
		t.Fatalf("%x %v", b, err)
	}
	if b, _ := cbor.Marshal(SystemSpec{}); hex.EncodeToString(b) != "a0" {
		t.Fatalf("%x", b)
	}
	if b, _ := cbor.Marshal(HeaderFunction{Name: "pwm0", Pins: []int{18}}); hex.EncodeToString(b) != "a2016470776d30028112" {
		t.Fatalf("%x", b)
	}
}
