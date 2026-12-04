package desired

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/network"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// approvalFixture fills every section, every removed path and some
// credential-like kept fields. A real bundle never carries both Workload and
// Services; the projection does not care.
func approvalFixture() *Bundle {
	t0 := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	auth := func(p string) *container.AuthConfig {
		return &container.AuthConfig{Username: "u", Password: p, RegistryToken: "rt-" + p,
			AWS: &container.AWSAuthConfig{Region: "r", AccessKeyID: "ak", SecretAccessKey: "sk-" + p, SessionToken: "st-" + p}}
	}
	secret := []container.SecretFile{{ID: "s1", Path: "/etc/app/key", Mode: 0o600, SHA256: "aa", Content: []byte("secret content")}}
	return &Bundle{
		Generation: 7, Revision: "rev", RenderedAt: t0, Source: "backend", Sections: map[string]string{"workload": "h1", "network": "h2"},
		Secrets:    secret,
		SecretRefs: []SecretRef{{ID: "s1", Path: "/etc/app/key", SHA256: "aa", Mode: 0o600}},
		Workload: &container.Configuration{Name: "app", Image: "registry.example/app@sha256:01", Environment: map[string]string{"A": "1", "B": "2"},
			Options: &container.Options{ReadOnlyRoot: true}, Version: 3, ConfigurationName: "cfg", UpdatedAt: t0,
			Auth: auth("w"), StageOnly: true, SecretFiles: secret},
		Network: &network.NetworkConfiguration{
			ClientNetworks: []network.ClientNetwork{{SSID: "site", PSK: "wifi-pass", Priority: 1}},
			Interfaces: []network.InterfaceConfig{{MatchMAC: "00:00:00:00:00:01", Enabled: true, Type: "wifi",
				Wifi: &network.WifiDevice{Mode: "ap", AccessPoint: &network.AccessPointConfig{SSID: "ap", PSK: "ap-pass"}}}},
			Nameservers: []string{"9.9.9.9"}},
		Identity: &device.IdentityMessage{Identity: &device.Identification{DeviceId: "dev-1", FleetId: "fleet-a", FleetName: "Fleet A"},
			Features: &device.FeatureFlags{RemoteSupport: true}},
		System: &SystemSpec{PowerMode: "MAXN", Updates: &UpdatesSpec{Channel: "stable"}, SSH: &SSHAccess{Keys: []string{"ssh-ed25519 AAAA one"}},
			Policy: &DevicePolicy{Network: &NetworkPolicy{HubPQ: "prefer"}}, USB: &USBPolicy{Mode: "allow-all"}},
		BundleFirst: true,
		Services: &container.ServiceSet{ConfigurationName: "set", Version: 2, StageOnly: true, SecretFiles: secret,
			Services: []container.Service{
				{Name: "web", Image: "registry.example/web@sha256:02", Auth: auth("s0"), Secrets: []string{"s1"}},
				{Name: "db", Image: "registry.example/db@sha256:03", Auth: auth("s1")},
			},
			ConfigFiles: []container.ConfigFile{{Name: "conf", Content: []byte("x=1"), SHA256: "bb"}}},
	}
}

func mustMarshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func content(t testing.TB, b []byte) [32]byte {
	t.Helper()
	c, err := ApprovalContent(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// (a) Removed fields do not change the content.
func TestApprovalDroppedFields(t *testing.T) {
	base := content(t, mustMarshal(t, approvalFixture()))
	auth := &container.AuthConfig{Password: "other", IdentityToken: "it", AWS: &container.AWSAuthConfig{SecretAccessKey: "other"}}
	for name, edit := range map[string]func(*Bundle){
		"1 generation":       func(b *Bundle) { b.Generation = 8 },
		"2 revision":         func(b *Bundle) { b.Revision = "" },
		"3 renderedAt":       func(b *Bundle) { b.RenderedAt = b.RenderedAt.Add(time.Hour) },
		"9 secrets":          func(b *Bundle) { b.Secrets = nil },
		"9 secret content":   func(b *Bundle) { b.Secrets = []container.SecretFile{{ID: "s1", Content: []byte("other")}} },
		"10 source":          func(b *Bundle) { b.Source = "seed" },
		"11 sections":        func(b *Bundle) { b.Sections = nil },
		"4.13 workload auth": func(b *Bundle) { b.Workload.Auth = auth },
		"4.13 no auth":       func(b *Bundle) { b.Workload.Auth = nil },
		"4.15 stageOnly":     func(b *Bundle) { b.Workload.StageOnly = false },
		"4.17 secretFiles":   func(b *Bundle) { b.Workload.SecretFiles = nil },
		"13.5 stageOnly":     func(b *Bundle) { b.Services.StageOnly = false },
		"13.11 secretFiles":  func(b *Bundle) { b.Services.SecretFiles = nil },
		"13.6.0.8 auth":      func(b *Bundle) { b.Services.Services[0].Auth = auth },
		"13.6.1.8 no auth":   func(b *Bundle) { b.Services.Services[1].Auth = nil },
	} {
		b := approvalFixture()
		edit(b)
		if content(t, mustMarshal(t, b)) != base {
			t.Errorf("%s changed the content", name)
		}
	}
	// The view holds no credential or secret content that was removed.
	view, _ := ApprovalView(mustMarshal(t, approvalFixture()))
	for _, s := range []string{"secret content", "rt-w", "sk-w", "st-s0", "rt-s1", "rev", "backend"} {
		if bytes.Contains(view, []byte(s)) {
			t.Errorf("view holds %q", s)
		}
	}
}

// (b) A change in any kept field of each section changes the content.
func TestApprovalKeptFields(t *testing.T) {
	base := content(t, mustMarshal(t, approvalFixture()))
	for name, edit := range map[string]func(*Bundle){
		"4.6 workload image":           func(b *Bundle) { b.Workload.Image = "registry.example/app@sha256:ff" },
		"4.4 workload env value":       func(b *Bundle) { b.Workload.Environment["A"] = "x" },
		"4.8.6 workload options":       func(b *Bundle) { b.Workload.Options.ReadOnlyRoot = false },
		"4.11 workload version":        func(b *Bundle) { b.Workload.Version = 4 },
		"5.2.0.2 wifi psk":             func(b *Bundle) { b.Network.ClientNetworks[0].PSK = "other" },
		"5.1.0.4.4.2 ap psk":           func(b *Bundle) { b.Network.Interfaces[0].Wifi.AccessPoint.PSK = "other" },
		"5.4 nameservers":              func(b *Bundle) { b.Network.Nameservers = []string{"1.1.1.1"} },
		"6.2.3 identity fleet":         func(b *Bundle) { b.Identity.Identity.FleetId = "fleet-b" },
		"6.4.2 remote support":         func(b *Bundle) { b.Identity.Features.RemoteSupport = false },
		"6.1 identity control":         func(b *Bundle) { b.Identity.Control = &device.Control{Operation: "reboot"} },
		"7.1 power mode":               func(b *Bundle) { b.System.PowerMode = "15W" },
		"7.2.1 update channel":         func(b *Bundle) { b.System.Updates.Channel = "beta" },
		"7.7.7.2 hub pq":               func(b *Bundle) { b.System.Policy.Network.HubPQ = "require" },
		"7.8.3 ssh keys":               func(b *Bundle) { b.System.SSH.Keys = append(b.System.SSH.Keys, "ssh-ed25519 BBBB two") },
		"7.9.2 usb mode":               func(b *Bundle) { b.System.USB.Mode = "allow-list" },
		"8.0.3 secret ref hash":        func(b *Bundle) { b.SecretRefs[0].SHA256 = "cc" },
		"12 bundleFirst":               func(b *Bundle) { b.BundleFirst = false },
		"13.6.0.2 service image":       func(b *Bundle) { b.Services.Services[0].Image = "registry.example/web@sha256:ff" },
		"13.6.0.13 service secrets":    func(b *Bundle) { b.Services.Services[0].Secrets = nil },
		"13.6 service order":           func(b *Bundle) { s := b.Services.Services; s[0], s[1] = s[1], s[0] },
		"13.13.0.2 config file":        func(b *Bundle) { b.Services.ConfigFiles[0].Content = []byte("x=2") },
		"13.2 set version":             func(b *Bundle) { b.Services.Version = 3 },
		"4 workload removed":           func(b *Bundle) { b.Workload = nil },
		"13 services removed":          func(b *Bundle) { b.Services = nil },
		"4.10 workload updatedAt":      func(b *Bundle) { b.Workload.UpdatedAt = b.Workload.UpdatedAt.Add(time.Second) },
		"6.2.5 identity fleet name":    func(b *Bundle) { b.Identity.Identity.FleetName = "Renamed" },
		"8 secret refs removed":        func(b *Bundle) { b.SecretRefs = nil },
		"7.10 board":                   func(b *Bundle) { b.System.Board = &device.BoardAssignment{BoardID: "b"} },
		"5.1.0.4.4.1 ap ssid":          func(b *Bundle) { b.Network.Interfaces[0].Wifi.AccessPoint.SSID = "ap2" },
		"13.6.0.4 service env (new)":   func(b *Bundle) { b.Services.Services[0].Environment = map[string]string{"K": "v"} },
		"6.4.6 edgewire targets (new)": func(b *Bundle) { b.Identity.Features.EdgeWireTargets = []device.EdgeWireTarget{{ID: "t", Kind: "tcp"}} },
	} {
		b := approvalFixture()
		edit(b)
		if content(t, mustMarshal(t, b)) == base {
			t.Errorf("%s did not change the content", name)
		}
	}
}

// withKey adds key k = val to the map at path (top level for an empty path)
// of the generic form of raw and re-encodes it.
func withKey(t *testing.T, raw []byte, path []uint64, k, val any) []byte {
	t.Helper()
	var v any
	if err := approvalDec.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	m := v.(map[any]any)
	for _, p := range path {
		m = m[p].(map[any]any)
	}
	m[k] = val
	return mustMarshal(t, v)
}

// mapHasKey reports whether the generic form of b has key k in the map at path.
func mapHasKey(t *testing.T, b []byte, path []uint64, k any) bool {
	var v any
	if err := approvalDec.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	m := v.(map[any]any)
	for _, p := range path {
		m = m[p].(map[any]any)
	}
	_, ok := m[k]
	return ok
}

// (c) Unknown keys at any depth are content and survive, where decoding into
// the struct would lose them.
func TestApprovalUnknownKeys(t *testing.T) {
	raw := mustMarshal(t, approvalFixture())
	base := content(t, raw)
	for name, c := range map[string]struct {
		path []uint64
		key  any
	}{
		"top level int key":         {nil, uint64(99)},
		"top level text key":        {nil, "future"},
		"workload section":          {[]uint64{4}, uint64(99)},
		"nested map (4.8 options)":  {[]uint64{4, 8}, uint64(99)},
		"nested map (7.7.7 policy)": {[]uint64{7, 7, 7}, uint64(42)},
	} {
		in := withKey(t, raw, c.path, c.key, "new behaviour")
		got := content(t, in)
		if got == base {
			t.Errorf("%s: unknown key did not change the content", name)
		}
		if again := content(t, in); again != got {
			t.Errorf("%s: not stable", name)
		}
		view, _ := ApprovalView(in)
		if !mapHasKey(t, view, c.path, c.key) {
			t.Errorf("%s: key not kept in the view", name)
		}
		// A struct decode (what an older or newer library would see) drops
		// the key: its re-encoding gives another content.
		var b Bundle
		if err := cbor.Unmarshal(in, &b); err != nil {
			t.Fatal(err)
		}
		if content(t, mustMarshal(t, &b)) == got {
			t.Errorf("%s: struct round trip kept the key; test proves nothing", name)
		}
	}
}

// looseEncode writes the generic form with map keys in reverse canonical
// order and every unsigned integer in 8 bytes.
func looseEncode(t *testing.T, v any) []byte {
	switch x := v.(type) {
	case map[any]any:
		type kv struct{ k, v []byte }
		var items []kv
		for k, val := range x {
			items = append(items, kv{looseEncode(t, k), looseEncode(t, val)})
		}
		sort.Slice(items, func(i, j int) bool { return bytes.Compare(items[i].k, items[j].k) > 0 })
		out := head(5, uint64(len(items)))
		for _, it := range items {
			out = append(append(out, it.k...), it.v...)
		}
		return out
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, looseEncode(t, e)...)
		}
		return out
	case uint64:
		return head(0, x)
	default:
		b, err := approvalEnc.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

// head is a CBOR head of major type mt with an 8-byte argument.
func head(mt byte, n uint64) []byte {
	out := []byte{mt<<5 | 27}
	return binary.BigEndian.AppendUint64(out, n)
}

// (d) Key order and integer widths in the input do not change the content.
func TestApprovalEncodingIndependent(t *testing.T) {
	raw := mustMarshal(t, approvalFixture())
	var v any
	if err := approvalDec.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	loose := looseEncode(t, v)
	if bytes.Equal(loose, raw) || len(loose) <= len(raw) {
		t.Fatal("loose encoding is not different")
	}
	if content(t, loose) != content(t, raw) {
		t.Fatal("key order or integer width changed the content")
	}
	// Default encoding of the struct puts maps in random order: many runs agree.
	for range 20 {
		if content(t, mustMarshal(t, approvalFixture())) != content(t, raw) {
			t.Fatal("map order changed the content")
		}
	}
	// Floats keep their value whatever their width.
	f16 := mustMarshal(t, map[uint64]any{12: true, 99: float32(1.5)})
	f64 := mustMarshal(t, map[uint64]any{12: true, 99: float64(1.5)})
	if content(t, f16) != content(t, f64) {
		t.Fatal("float width changed the content")
	}
	if content(t, f64) == content(t, mustMarshal(t, map[uint64]any{12: true, 99: float64(2.5)})) {
		t.Fatal("float value lost")
	}
	if content(t, mustMarshal(t, map[uint64]any{99: math.Inf(1)})) == content(t, mustMarshal(t, map[uint64]any{99: math.Inf(-1)})) {
		t.Fatal("infinity sign lost")
	}
}

func TestApprovalStrict(t *testing.T) {
	raw := mustMarshal(t, approvalFixture())
	deep := []byte{}
	for range 40 {
		deep = append(deep, 0xa1, 0x01)
	}
	deep = append(deep, 0x01)
	for name, b := range map[string][]byte{
		"empty":          nil,
		"too large":      make([]byte, MaxApprovalBundleSize+1),
		"not a map":      {0x83, 1, 2, 3},
		"trailing":       append(bytes.Clone(raw), 0),
		"duplicate key":  {0xa2, 0x01, 0x01, 0x01, 0x02},
		"duplicate wide": {0xa2, 0x01, 0x01, 0x18, 0x01, 0x02},
		"indefinite map": {0xbf, 0x01, 0x01, 0xff},
		"indefinite str": {0xa1, 0x01, 0x7f, 0x61, 0x61, 0xff},
		"tag":            {0xa1, 0x01, 0xc1, 0x01},
		"too deep":       deep,
		"array key":      {0xa1, 0x81, 0x01, 0x01},
		"two NaN keys":   {0xa2, 0xf9, 0xff, 0xe0, 0x30, 0xf9, 0xff, 0x30, 0x34}, // found by the fuzzer
		"float key":      {0xa1, 0xf9, 0x3e, 0x00, 0x01},
		"bool key":       {0xa1, 0xf5, 0x01},
		"bytes key":      {0xa1, 0x41, 0x00, 0x01},
		"nested key":     {0xa1, 0x04, 0x81, 0xa1, 0xf6, 0x01},
		"bad utf-8":      {0xa1, 0x01, 0x61, 0xff},
		"truncated":      raw[:len(raw)-1],
	} {
		if _, err := ApprovalContent(b); !errors.Is(err, ErrApprovalBundle) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Text and integer keys side by side, and negative keys, are fine.
	if _, err := ApprovalContent([]byte{0xa3, 0x01, 0x01, 0x61, 0x61, 0x02, 0x20, 0x03}); err != nil {
		t.Fatal(err)
	}
	// An empty bundle and a bundle of removed fields only have the same content.
	if content(t, []byte{0xa0}) != content(t, mustMarshal(t, &Bundle{Generation: 1, Source: "seed"})) {
		t.Fatal("removed fields count")
	}
}

type approvalVector struct {
	Description string `json:"description"`
	Domain      string `json:"domain"`
	Bundle      string `json:"bundle_hex"`
	View        string `json:"view_hex"`
	Content     string `json:"content_hex"`
}

// (e) Golden vector: the stored bundle bytes give the stored view and
// content; the fixture (in any map order) gives the same content.
func TestApprovalGolden(t *testing.T) {
	path := "testdata/approval-content.json"
	if *update {
		raw := mustMarshal(t, approvalFixture())
		view, err := ApprovalView(raw)
		if err != nil {
			t.Fatal(err)
		}
		c := content(t, raw)
		v := approvalVector{Description: "approvalFixture (approval_test.go) encoded by cbor.Marshal (the backend's encoder); view and content per desired/approval.go",
			Domain: ApprovalDomain, Bundle: hex.EncodeToString(raw), View: hex.EncodeToString(view), Content: hex.EncodeToString(c[:])}
		b, _ := json.MarshalIndent(v, "", " ")
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v approvalVector
	if err := json.Unmarshal(raw, &v); err != nil || v.Domain != ApprovalDomain {
		t.Fatalf("vector: %v", err)
	}
	in, _ := hex.DecodeString(v.Bundle)
	view, err := ApprovalView(in)
	if err != nil || hex.EncodeToString(view) != v.View {
		t.Fatalf("view drift: %v", err)
	}
	c := content(t, in)
	if hex.EncodeToString(c[:]) != v.Content {
		t.Fatal("content drift")
	}
	if fresh := content(t, mustMarshal(t, approvalFixture())); hex.EncodeToString(fresh[:]) != v.Content {
		t.Fatal("fixture content drift: the projection or the fixture changed")
	}
}

// (f) Never panics; whatever parses has the content of its canonical
// re-encoding.
func FuzzApprovalContent(f *testing.F) {
	f.Add(mustMarshal(f, approvalFixture()))
	f.Add([]byte{0xa0})
	f.Add([]byte{0xa2, 0x01, 0x01, 0x18, 0x01, 0x02})
	f.Add([]byte{0xa1, 0x04, 0xa2, 0x0d, 0x01, 0x18, 0x63, 0xf9, 0x3e, 0x00})
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := ApprovalContent(in)
		if err != nil {
			return
		}
		var v any
		if err := approvalDec.Unmarshal(in, &v); err != nil {
			t.Fatalf("content without a parse: %v", err)
		}
		canon, err := approvalEnc.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if c2, err := ApprovalContent(canon); err != nil || c2 != c {
			t.Fatalf("canonical re-encoding differs: %v", err)
		}
	})
}
