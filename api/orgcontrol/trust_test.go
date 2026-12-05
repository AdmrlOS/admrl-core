package orgcontrol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The onboard and renew reply as the backend encodes it (text keys,
// cbor.Marshal defaults); nested shapes as on the wire, values made up.
type tObj struct {
	KID   string `cbor:"kid"`
	Body  []byte `cbor:"body"`
	SigEd []byte `cbor:"sig_ed25519"`
	SigML []byte `cbor:"sig_mldsa65"`
}

type tBundle struct {
	RootKIDs    []string         `cbor:"root_kids"`
	IssuerCerts []tObj           `cbor:"issuer_certs"`
	Revocations []tObj           `cbor:"revocations"`
	Legacy      []map[string]any `cbor:"legacy"`
	ServerTime  int64            `cbor:"server_time"`
}

type tIssuerKey struct {
	KID     string `cbor:"kid"`
	Scope   string `cbor:"scope"`
	Ed25519 string `cbor:"ed25519"`
	MLDSA65 string `cbor:"mldsa65"`
}

type tAccessKey struct {
	KeyID   string `cbor:"kid"`
	Public  string `cbor:"pub"`
	MLDSA65 string `cbor:"mldsa65,omitempty"`
}

type tEndpoints struct {
	TCP []string `cbor:"tcp,omitempty"`
	KCP []string `cbor:"kcp,omitempty"`
	WSS []string `cbor:"wss,omitempty"`
}

type tReply struct {
	AssignedTarget              *string           `cbor:"assigned_target,omitempty"`
	SystemTargetBootstrapNeeded bool              `cbor:"system_target_bootstrap_needed,omitempty"`
	DeviceID                    string            `cbor:"device_id"`
	JWT                         string            `cbor:"jwt"`
	PairingKey                  string            `cbor:"pairing_key"`
	HubURLs                     []string          `cbor:"hub_urls"`
	Endpoints                   *tEndpoints       `cbor:"endpoints,omitempty"`
	AccessKeys                  []tAccessKey      `cbor:"access_keys,omitempty"`
	EdgeWireTrust               []tIssuerKey      `cbor:"edgewire_trust,omitempty"`
	EdgeWireTrustBundle         *tBundle          `cbor:"edgewire_trust_bundle,omitempty"`
	EdgeWireDeviceCert          *tObj             `cbor:"edgewire_device_cert,omitempty"`
	EdgeWireLAN                 map[string]any    `cbor:"edgewire_lan,omitempty"`
	RescueLANPolicy             []byte            `cbor:"rescue_lan_policy,omitempty"`
	RescueLAN                   map[string]any    `cbor:"rescue_lan,omitempty"`
	IdentityVersion             int               `cbor:"identity_version"`
	UpdateRequired              bool              `cbor:"update_required,omitempty"`
	Manifest                    map[string]any    `cbor:"manifest,omitempty"`
	CryptoPolicy                map[uint64]any    `cbor:"crypto_policy,omitempty"`
	EnvelopeIssuer              map[uint64]any    `cbor:"envelope_issuer,omitempty"`
	OrgControl                  []byte            `cbor:"org_control,omitempty"`
	DeviceSecret                map[uint64][]byte `cbor:"device_secret,omitempty"`
	IdentityFP                  []byte            `cbor:"identity_fp,omitempty"`
	IdentityAlgs                []string          `cbor:"identity_algs,omitempty"`
	OrgApproval                 []byte            `cbor:"org_approval,omitempty"`
}

// onboardReply is a full v2 onboard reply.
func onboardReply() *tReply {
	target := "jetson-orin"
	return &tReply{
		AssignedTarget:      &target,
		DeviceID:            "dev-1",
		JWT:                 "jwt-onboard",
		PairingKey:          "PAIR-0001",
		HubURLs:             []string{"nats://hub-1.example:4222", "nats://hub-2.example:4222"},
		Endpoints:           &tEndpoints{TCP: []string{"nats://hub-1.example:4222"}, WSS: []string{"wss://hub-1.example/ws"}},
		AccessKeys:          []tAccessKey{{KeyID: "ak-1", Public: "cHVibGljLWtleS0x", MLDSA65: "bWxkc2EtMQ"}, {KeyID: "ak-0", Public: "cHVibGljLWtleS0w"}},
		EdgeWireTrust:       []tIssuerKey{{KID: "ew-1", Scope: "standard", Ed25519: "ZWQ", MLDSA65: "bWw"}, {KID: "ew-r", Scope: "rescue", Ed25519: "ZWQy", MLDSA65: "bWwy"}},
		EdgeWireTrustBundle: &tBundle{RootKIDs: []string{"root-a", "root-b"}, IssuerCerts: []tObj{{KID: "root-a", Body: []byte("cert"), SigEd: []byte{1}, SigML: []byte{2}}}, Revocations: []tObj{{KID: "root-a", Body: []byte("list"), SigEd: []byte{3}, SigML: []byte{4}}}, Legacy: []map[string]any{{"kid": "ew-1", "scope": "standard"}}, ServerTime: 1796428800},
		EdgeWireDeviceCert:  &tObj{KID: "iss-1", Body: []byte("device cert"), SigEd: []byte{5}, SigML: []byte{6}},
		EdgeWireLAN:         map[string]any{"server_time": 1796428800, "min_nbf": 1796000000, "revoked": []any{}},
		RescueLANPolicy:     []byte{0xa1, 0x61, 0x70, 0xf5},
		RescueLAN:           map[string]any{"min_nbf": 1796000000},
		IdentityVersion:     2,
		UpdateRequired:      true,
		Manifest:            map[string]any{"operations": []any{"agent"}},
		CryptoPolicy:        map[uint64]any{1: []byte("policy"), 2: []any{}},
		EnvelopeIssuer:      map[uint64]any{1: []byte("issuer cert"), 2: []any{}},
		OrgControl:          []byte{0xa1, 0x01, 0x80},
		DeviceSecret:        map[uint64][]byte{1: []byte("secret"), 3: []byte("handle")},
		IdentityFP:          []byte{7, 8, 9},
		IdentityAlgs:        []string{"ed25519+mldsa65"},
	}
}

// renewReply is the renew reply of the same device: fewer fields, a new JWT.
func renewReply() *tReply {
	r := onboardReply()
	r.AssignedTarget, r.UpdateRequired, r.Manifest, r.CryptoPolicy, r.DeviceSecret, r.IdentityAlgs = nil, false, nil, nil, nil, nil
	r.JWT = "jwt-renew"
	r.EdgeWireTrustBundle.ServerTime += 1500
	return r
}

func marshalReply(t testing.TB, r *tReply) []byte {
	t.Helper()
	b, err := cbor.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func trustContent(t testing.TB, b []byte) [32]byte {
	t.Helper()
	c, err := TrustContent(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTrustDroppedKeys(t *testing.T) {
	base := trustContent(t, marshalReply(t, onboardReply()))
	if trustContent(t, marshalReply(t, renewReply())) != base {
		t.Fatal("onboard and renew replies of one device differ")
	}
	for name, edit := range map[string]func(*tReply){
		"device_id":     func(r *tReply) { r.DeviceID = "dev-2" },
		"jwt":           func(r *tReply) { r.JWT = "other" },
		"pairing_key":   func(r *tReply) { r.PairingKey = "" },
		"device_secret": func(r *tReply) { r.DeviceSecret[1] = []byte("x") },
		"identity":      func(r *tReply) { r.IdentityVersion, r.IdentityFP, r.IdentityAlgs = 1, nil, []string{"x"} },
		"update": func(r *tReply) {
			r.AssignedTarget, r.SystemTargetBootstrapNeeded, r.UpdateRequired, r.Manifest = nil, true, false, nil
		},
		"root-signed": func(r *tReply) { r.CryptoPolicy, r.EnvelopeIssuer, r.OrgControl = nil, map[uint64]any{9: 9}, []byte{1} },
		"lan": func(r *tReply) {
			r.EdgeWireDeviceCert, r.EdgeWireLAN, r.RescueLAN, r.RescueLANPolicy = nil, map[string]any{"x": 1}, nil, []byte{1}
		},
		"approval":    func(r *tReply) { r.OrgApproval = []byte("any header") },
		"bundle time": func(r *tReply) { r.EdgeWireTrustBundle.ServerTime = 1 },
		"bundle certs": func(r *tReply) {
			r.EdgeWireTrustBundle.IssuerCerts = append(r.EdgeWireTrustBundle.IssuerCerts, tObj{KID: "root-b"})
		},
		"bundle revoked": func(r *tReply) { r.EdgeWireTrustBundle.Revocations = nil },
		"everything gone": func(r *tReply) {
			*r = tReply{HubURLs: r.HubURLs, Endpoints: r.Endpoints, AccessKeys: r.AccessKeys, EdgeWireTrust: r.EdgeWireTrust, EdgeWireTrustBundle: &tBundle{RootKIDs: r.EdgeWireTrustBundle.RootKIDs, Legacy: r.EdgeWireTrustBundle.Legacy}}
		},
	} {
		r := onboardReply()
		edit(r)
		if trustContent(t, marshalReply(t, r)) != base {
			t.Errorf("%s: a removed key changed the content", name)
		}
	}
}

// The view is what a pending item stores and a signer is shown: it holds no
// transport secret, and its own content is the reply's.
func TestTrustViewIsContent(t *testing.T) {
	raw := marshalReply(t, onboardReply())
	view, err := TrustView(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"jwt-onboard", "secret", "PAIR-0001", "dev-1", "server_time", "issuer_certs"} {
		if bytes.Contains(view, []byte(s)) {
			t.Errorf("view holds %q", s)
		}
	}
	if trustContent(t, view) != trustContent(t, raw) {
		t.Fatal("the view's content is not the reply's")
	}
	if again, _ := TrustView(view); !bytes.Equal(again, view) {
		t.Fatal("view of the view differs")
	}
}

func TestTrustKeptKeys(t *testing.T) {
	base := trustContent(t, marshalReply(t, onboardReply()))
	for name, edit := range map[string]func(*tReply){
		"hub_urls":           func(r *tReply) { r.HubURLs = r.HubURLs[:1] },
		"hub_urls order":     func(r *tReply) { r.HubURLs[0], r.HubURLs[1] = r.HubURLs[1], r.HubURLs[0] },
		"endpoints":          func(r *tReply) { r.Endpoints.KCP = []string{"kcp://hub-1.example:4223"} },
		"no endpoints":       func(r *tReply) { r.Endpoints = nil },
		"access key":         func(r *tReply) { r.AccessKeys[1].Public = "b3RoZXI" },
		"access key added":   func(r *tReply) { r.AccessKeys = append(r.AccessKeys, tAccessKey{KeyID: "ak-9", Public: "eA"}) },
		"edgewire_trust":     func(r *tReply) { r.EdgeWireTrust[1].Scope = "standard" },
		"no edgewire_trust":  func(r *tReply) { r.EdgeWireTrust = nil },
		"bundle root_kids":   func(r *tReply) { r.EdgeWireTrustBundle.RootKIDs = []string{"root-a"} },
		"bundle legacy":      func(r *tReply) { r.EdgeWireTrustBundle.Legacy[0]["kid"] = "ew-9" },
		"no bundle":          func(r *tReply) { r.EdgeWireTrustBundle = nil },
		"hub_urls empty":     func(r *tReply) { r.HubURLs = []string{} },
		"hub_urls null":      func(r *tReply) { r.HubURLs = nil },
		"bundle legacy null": func(r *tReply) { r.EdgeWireTrustBundle.Legacy = nil },
	} {
		r := onboardReply()
		edit(r)
		if trustContent(t, marshalReply(t, r)) == base {
			t.Errorf("%s: a kept key did not change the content", name)
		}
	}
}

// genericReply decodes b into its generic form and applies edit.
func genericReply(t *testing.T, b []byte, edit func(map[any]any)) []byte {
	t.Helper()
	var v any
	if err := viewDec.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	edit(v.(map[any]any))
	out, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Unknown keys at any depth are content: a field the backend adds later is
// covered, and a decoder that does not know it cannot compute another value.
func TestTrustUnknownKeys(t *testing.T) {
	raw := marshalReply(t, onboardReply())
	base := trustContent(t, raw)
	for name, edit := range map[string]func(map[any]any){
		"top level text": func(m map[any]any) { m["future_roots"] = []any{"k"} },
		"top level int":  func(m map[any]any) { m[uint64(7)] = "x" },
		"in the bundle":  func(m map[any]any) { m["edgewire_trust_bundle"].(map[any]any)["future"] = true },
		"in an access key": func(m map[any]any) {
			m["access_keys"].([]any)[0].(map[any]any)["keys"] = []any{"k"}
		},
		"bundle replaced by bytes": func(m map[any]any) { m["edgewire_trust_bundle"] = []byte{1} },
	} {
		in := genericReply(t, raw, edit)
		got := trustContent(t, in)
		if got == base {
			t.Errorf("%s: unknown key did not change the content", name)
		}
		// The struct a decoder knows drops the key and gives the old value:
		// only the byte projection covers it.
		var r tReply
		if err := cbor.Unmarshal(in, &r); err == nil && trustContent(t, marshalReply(t, &r)) == got {
			t.Errorf("%s: struct round trip kept the key; test proves nothing", name)
		}
	}
	// Key order and integer widths do not matter.
	in := genericReply(t, raw, func(map[any]any) {})
	if trustContent(t, in) != base {
		t.Fatal("re-encoding changed the content")
	}
}

func TestTrustStrict(t *testing.T) {
	raw := marshalReply(t, onboardReply())
	deep := []byte{}
	for range 40 {
		deep = append(deep, 0xa1, 0x01)
	}
	deep = append(deep, 0x01)
	for name, b := range map[string][]byte{
		"empty":          nil,
		"too large":      make([]byte, MaxTrustReplySize+1),
		"not a map":      {0x83, 1, 2, 3},
		"trailing":       append(bytes.Clone(raw), 0),
		"duplicate key":  {0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02},
		"indefinite map": {0xbf, 0x01, 0x01, 0xff},
		"tag":            {0xa1, 0x01, 0xc1, 0x01},
		"too deep":       deep,
		"array key":      {0xa1, 0x81, 0x01, 0x01},
		"float key":      {0xa1, 0xf9, 0x3e, 0x00, 0x01},
		"nested key":     {0xa1, 0x61, 0x61, 0x81, 0xa1, 0xf6, 0x01},
		"bad utf-8":      {0xa1, 0x61, 0xff, 0x01},
		"truncated":      raw[:len(raw)-1],
	} {
		if _, err := TrustContent(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A reply of removed keys only has the content of an empty map.
	if trustContent(t, []byte{0xa1, 0x63, 'j', 'w', 't', 0x61, 'x'}) != trustContent(t, []byte{0xa0}) {
		t.Fatal("removed key counted")
	}
}

// The carrier: a reply with the approval still decodes in a reader without
// the field (an old agent); a reader takes it as a raw value so a wrong type
// cannot fail the reply.
func TestTrustApprovalCarrier(t *testing.T) {
	hdr := []byte{0xa1, 0x01, 0x41, 0x00}
	r := onboardReply()
	without := marshalReply(t, r)
	r.OrgApproval = hdr
	with := marshalReply(t, r)
	if trustContent(t, with) != trustContent(t, without) {
		t.Fatal("the carrier is content")
	}
	type oldReader struct {
		DeviceID string   `cbor:"device_id"`
		JWT      string   `cbor:"jwt"`
		HubURLs  []string `cbor:"hub_urls"`
	}
	var o oldReader
	if err := cbor.Unmarshal(with, &o); err != nil || o.JWT != "jwt-onboard" {
		t.Fatalf("old reader: %v", err)
	}
	type newReader struct {
		JWT         string          `cbor:"jwt"`
		OrgApproval cbor.RawMessage `cbor:"org_approval,omitempty"`
	}
	var n newReader
	if err := cbor.Unmarshal(with, &n); err != nil {
		t.Fatal(err)
	}
	if got, err := ParseApproval(n.OrgApproval); err != nil || !bytes.Equal(got, hdr) {
		t.Fatalf("ParseApproval: %x %v", got, err)
	}
	// Absent: nothing is encoded (omitempty) and the reader sees no field.
	n = newReader{}
	if err := cbor.Unmarshal(without, &n); err != nil || n.OrgApproval != nil || bytes.Contains(without, []byte(ApprovalField)) {
		t.Fatalf("absent field: %v", err)
	}
	// A text value under the key: the reply still decodes, the approval is refused.
	bad := genericReply(t, without, func(m map[any]any) { m[ApprovalField] = "text" })
	if err := cbor.Unmarshal(bad, &n); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseApproval(n.OrgApproval); !errors.Is(err, ErrMalformed) {
		t.Fatalf("text approval: %v", err)
	}
	big := make([]byte, MaxHeaderSize+1)
	bigRaw, _ := encMode.Marshal(big)
	maxRaw, _ := encMode.Marshal(big[:MaxHeaderSize])
	for name, raw := range map[string][]byte{
		"empty":       nil,
		"empty bytes": {0x40},
		"text":        {0x61, 0x61},
		"int":         {0x01},
		"trailing":    {0x41, 0x00, 0x00},
		"too large":   bigRaw,
		"indefinite":  {0x5f, 0x41, 0x00, 0xff},
	} {
		if _, err := ParseApproval(raw); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := ParseApproval(maxRaw); err != nil || len(got) != MaxHeaderSize {
		t.Fatalf("largest header: %v", err)
	}
}

// A trust approval for the reply's content verifies on every device it names
// and fails once a kept key changes.
func TestTrustApprovalVerifies(t *testing.T) {
	f := newFixture(t)
	raw := marshalReply(t, onboardReply())
	view, err := TrustView(raw)
	if err != nil {
		t.Fatal(err)
	}
	content := append([]byte(TrustDomain), view...)
	items := []item{{device: "dev-1", fleet: "fleet-a", subject: SubjectOnboard, content: content}, {device: "dev-2", fleet: "fleet-a", subject: SubjectOnboard, content: content}}
	now := issued.Add(time.Minute)
	hdrs := approve(t, statement(ClassTrust, issued), items, nil, "alice", "bob", "dave")
	q := Query{DeviceID: "dev-1", FleetID: "fleet-a", Class: ClassTrust, SubjectClass: SubjectOnboard, ContentHash: trustContent(t, marshalReply(t, renewReply())), Now: now, ClockTrusted: true}
	if _, err := Verify(f.set, hdrs[0], q); err != nil {
		t.Fatalf("renew reply under the onboard approval: %v", err)
	}
	r := onboardReply()
	r.HubURLs = append(r.HubURLs, "nats://elsewhere.example:4222")
	q.ContentHash = trustContent(t, marshalReply(t, r))
	if _, err := Verify(f.set, hdrs[0], q); !errors.Is(err, ErrProof) {
		t.Fatalf("changed hub list: %v", err)
	}
	// The delegation of the fixture does not hold class trust.
	dh := approve(t, statement(ClassTrust, issued), items, f.deleg, "ci-1")
	q.ContentHash = trustContent(t, raw)
	if _, err := Verify(f.set, dh[1], Query{DeviceID: "dev-2", FleetID: "fleet-a", Class: ClassTrust, SubjectClass: SubjectOnboard, ContentHash: q.ContentHash, Now: now, ClockTrusted: true}); !errors.Is(err, ErrDelegClass) {
		t.Fatalf("delegate without trust: %v", err)
	}
}

type trustVector struct {
	Description string `json:"description"`
	Domain      string `json:"domain"`
	Subject     string `json:"subject_class"`
	Reply       string `json:"reply_hex"`
	View        string `json:"view_hex"`
	Content     string `json:"content_hex"`
}

// Golden vector: the stored reply bytes give the stored view and content.
func TestTrustGolden(t *testing.T) {
	raw := marshalReply(t, onboardReply())
	if !*update {
		var v trustVector
		readVec(t, "trust-content.json", &v)
		raw = unhex(t, v.Reply)
	}
	view, err := TrustView(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := trustContent(t, raw)
	golden(t, "trust-content.json", trustVector{
		Description: "onboardReply (trust_test.go) encoded by cbor.Marshal (the backend's encoder); view and content per orgcontrol/trust.go",
		Domain:      TrustDomain, Subject: SubjectOnboard, Reply: hex.EncodeToString(raw), View: hex.EncodeToString(view), Content: hex.EncodeToString(c[:]),
	})
	if fresh := trustContent(t, marshalReply(t, onboardReply())); fresh != c {
		t.Fatal("fixture content drift: the projection or the fixture changed")
	}
}

func FuzzTrustContent(f *testing.F) {
	f.Add(marshalReply(f, onboardReply()))
	f.Add([]byte{0xa0})
	f.Add([]byte{0xa1, 0x75, 'e', 'd', 'g', 'e', 'w', 'i', 'r', 'e', '_', 't', 'r', 'u', 's', 't', '_', 'b', 'u', 'n', 'd', 'l', 'e', 0xa1, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := TrustContent(in)
		if err != nil {
			return
		}
		var v any
		if err := viewDec.Unmarshal(in, &v); err != nil {
			t.Fatalf("content without a parse: %v", err)
		}
		canon, err := encMode.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if c2, err := TrustContent(canon); err != nil || c2 != c {
			t.Fatalf("canonical re-encoding differs: %v", err)
		}
	})
}
