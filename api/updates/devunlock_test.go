package updates

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func devUnlockGrant() DevUnlockGrant {
	return DevUnlockGrant{
		DeviceID:  "0b1e6f0a-1111-4222-8333-444455556666",
		Scopes:    []string{DevUnlockScopeDebugBuilds, DevUnlockScopeUnsigned},
		Issued:    1796342400,
		Expires:   1796342400 + MaxDevUnlockLife,
		KeyID:     "k1",
		Signature: bytes.Repeat([]byte{7}, 64),
	}
}

func TestDevUnlockStatementGolden(t *testing.T) {
	g := devUnlockGrant()
	want := "admiral-dev-unlock/v1\ndevice=0b1e6f0a-1111-4222-8333-444455556666\n" +
		"scopes=debug-builds,unsigned\nissued=1796342400\nexpires=1798934400\n"
	if got := string(g.Statement()); got != want {
		t.Fatalf("statement:\n%q\nwant\n%q", got, want)
	}
}

func TestDevUnlockValidate(t *testing.T) {
	if err := func() error { g := devUnlockGrant(); return g.Validate() }(); err != nil {
		t.Fatalf("valid grant: %v", err)
	}
	bad := map[string]func(*DevUnlockGrant){
		"empty device":      func(g *DevUnlockGrant) { g.DeviceID = "" },
		"device newline":    func(g *DevUnlockGrant) { g.DeviceID = "a\nscopes=unsigned" },
		"device equals":     func(g *DevUnlockGrant) { g.DeviceID = "a=b" },
		"no scopes":         func(g *DevUnlockGrant) { g.Scopes = nil },
		"unknown scope":     func(g *DevUnlockGrant) { g.Scopes = []string{"root"} },
		"unsorted scopes":   func(g *DevUnlockGrant) { g.Scopes = []string{"unsigned", "debug-builds"} },
		"duplicate scope":   func(g *DevUnlockGrant) { g.Scopes = []string{"unsigned", "unsigned"} },
		"scope with comma":  func(g *DevUnlockGrant) { g.Scopes = []string{"params,unsigned"} },
		"zero issued":       func(g *DevUnlockGrant) { g.Issued = 0 },
		"expires at issued": func(g *DevUnlockGrant) { g.Expires = g.Issued },
		"too long":          func(g *DevUnlockGrant) { g.Expires = g.Issued + MaxDevUnlockLife + 1 },
		"no key id":         func(g *DevUnlockGrant) { g.KeyID = "" },
		"short signature":   func(g *DevUnlockGrant) { g.Signature = g.Signature[:63] },
	}
	for name, mutate := range bad {
		g := devUnlockGrant()
		mutate(&g)
		if err := g.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDevUnlockHas(t *testing.T) {
	g := devUnlockGrant()
	if !g.Has(DevUnlockScopeUnsigned) || g.Has(DevUnlockScopeParams) {
		t.Fatal("Has")
	}
	var none *DevUnlockGrant
	if none.Has(DevUnlockScopeUnsigned) {
		t.Fatal("nil grant has a scope")
	}
}

func TestDevUnlockCommandCBOR(t *testing.T) {
	g := devUnlockGrant()
	raw, err := cbor.Marshal(&DevUnlockCommand{Grant: &g})
	if err != nil {
		t.Fatal(err)
	}
	var got DevUnlockCommand
	if err := cbor.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Grant == nil || !reflect.DeepEqual(*got.Grant, g) {
		t.Fatalf("round trip: %+v", got.Grant)
	}
	// A clear command is an empty map and decodes to a nil grant.
	raw, err = cbor.Marshal(&DevUnlockCommand{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, []byte{0xa0}) {
		t.Fatalf("clear command bytes: %x", raw)
	}
	var clear DevUnlockCommand
	if err := cbor.Unmarshal(raw, &clear); err != nil || clear.Grant != nil {
		t.Fatalf("clear decode: %v %+v", err, clear.Grant)
	}
	if DevUnlockSubject("d1") != "cmd.d1.devunlock" {
		t.Fatal("subject")
	}
}
