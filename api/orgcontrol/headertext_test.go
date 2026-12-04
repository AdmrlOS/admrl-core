package orgcontrol

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// F3: the HeaderName value is the header CBOR in unpadded base64url, as
// api/envelope encodes its header.
func TestHeaderText(t *testing.T) {
	f := newFixture(t)
	h := approve(t, statement(ClassConfig, issued), testItems("desired"), f.deleg, "ci-1")[0]
	v := EncodeHeaderText(h)
	if strings.ContainsAny(v, "=+/\r\n ") {
		t.Fatalf("not unpadded base64url: %.40s", v)
	}
	back, err := DecodeHeaderText(v)
	if err != nil || !bytes.Equal(back, h) {
		t.Fatalf("round trip: %v", err)
	}
	if MaxHeaderTextSize != (MaxHeaderSize*8+5)/6 {
		t.Fatal("text cap is not the base64url length of MaxHeaderSize")
	}
	full := make([]byte, MaxHeaderSize)
	if b, err := DecodeHeaderText(EncodeHeaderText(full)); err != nil || len(b) != MaxHeaderSize {
		t.Fatalf("largest header: %v", err)
	}
	for name, s := range map[string]string{
		"empty":            "",
		"newline only":     "\n",
		"inner newline":    v[:8] + "\r\n" + v[8:],
		"trailing newline": v + "\n",
		"space":            v[:8] + " " + v[8:],
		"padded":           EncodeHeaderText(h[:1]) + "==",
		"std alphabet":     strings.NewReplacer("-", "+", "_", "/").Replace(v) + "+",
		"one char":         "A",
		"non-zero tail":    "AB",
		"too long":         strings.Repeat("A", MaxHeaderTextSize+1),
	} {
		if _, err := DecodeHeaderText(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
