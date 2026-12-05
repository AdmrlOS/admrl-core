package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"testing/cryptotest"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/desired"
)

// The seal vector in testdata/seal.json is rebuilt here from fixed inputs:
// the seal key from a label, content keys and nonces from labels. Sealed
// files, hashes, the info strings and the Push key 8 list must equal the
// file byte for byte. HPKE takes its randomness from the standard library,
// so the wraps are read from the file and opened; -update makes them afresh
// under testing/cryptotest.SetGlobalRandom(sealWrapSeed), which reproduces
// them on the Go version recorded in the file.

const (
	sealKeyLabel = "admrl-core orgcontrol test seal key"
	sealOrg      = "org-test"
	sealDevice   = "dev-1"
	sealWrapSeed = 11
	sealVecFile  = "testdata/seal.json"
)

type sealFileVec struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Mode         uint32 `json:"mode"`
	UID          uint32 `json:"uid"`
	GID          uint32 `json:"gid"`
	Plaintext    string `json:"plaintext_hex"`
	Random       string `json:"content_key_and_nonce_hex"`
	AAD          string `json:"aad_hex"`
	SealedFile   string `json:"sealed_file_hex"`
	SealedHash   string `json:"sealed_hash_hex"`
	Info         string `json:"wrap_info_hex"`
	Wrap         string `json:"wrap_hex"`
	SealedItem   string `json:"sealed_item_hex"`
	ItemOverhead int    `json:"item_bytes_minus_plaintext"`
}

type sealVector struct {
	Description string        `json:"description"`
	Suite       string        `json:"suite"`
	KeyLabel    string        `json:"key_seed_is_sha256_of"`
	Pub         string        `json:"seal_pub_hex"`
	Fingerprint string        `json:"fingerprint_hex"`
	Org         string        `json:"org"`
	DeviceID    string        `json:"device_id"`
	WrapSeed    uint64        `json:"wrap_cryptotest_seed"`
	GoVersion   string        `json:"wraps_made_with"`
	Files       []sealFileVec `json:"files"`
	Items       string        `json:"push_key8_items_hex"`
	Push        string        `json:"push_hex"`
}

func testSealKey(tb testing.TB, label string) *SealKey {
	tb.Helper()
	seed := sha256.Sum256([]byte(label))
	k, err := ParseSealKey(seed[:])
	if err != nil {
		tb.Fatal(err)
	}
	return k
}

// sealInputs are the two files of the vector.
func sealInputs() []struct {
	meta SealedFile
	pt   []byte
} {
	return []struct {
		meta SealedFile
		pt   []byte
	}{
		{SealedFile{ID: "3f2a6c1e-0000-4000-8000-000000000001", Path: "/admrl/secrets/db.pass", Mode: 0o600, UID: 0, GID: 0}, []byte("correct horse battery staple\n")},
		{SealedFile{ID: "3f2a6c1e-0000-4000-8000-000000000002", Path: "/etc/app/tls/key.pem", Mode: 0o440, UID: 1000, GID: 1001}, bytes.Repeat([]byte("k"), 300)},
	}
}

func contentRandom(id string) []byte {
	k := sha256.Sum256([]byte("admrl-core orgcontrol test content key " + id))
	n := sha256.Sum256([]byte("admrl-core orgcontrol test content nonce " + id))
	return append(k[:], n[:SealNonceSize]...)
}

func mustSealContent(tb testing.TB, org string, meta SealedFile, pt []byte) (SealedFile, []byte) {
	tb.Helper()
	f, key, err := SealContent(bytes.NewReader(contentRandom(meta.ID)), org, meta, pt)
	if err != nil {
		tb.Fatal(err)
	}
	return f, key
}

func mustHash(tb testing.TB, f *SealedFile) [32]byte {
	tb.Helper()
	h, err := SealedHash(f)
	if err != nil {
		tb.Fatal(err)
	}
	return h
}

// buildSealVector computes everything but the wraps; wraps come from wrap.
func buildSealVector(t *testing.T, wrap func(i int, f *SealedFile, key []byte) []byte) (*sealVector, []SealedItem) {
	k := testSealKey(t, sealKeyLabel)
	fp := k.Fingerprint()
	v := &sealVector{
		Description: "sealed secret files per orgcontrol/seal.go (C-D29); built by seal_test.go",
		Suite:       "HPKE base mode, KEM MLKEM1024-P384 0x0051, KDF HKDF-SHA384 0x0002, AEAD AES-256-GCM 0x0002",
		KeyLabel:    sealKeyLabel, Pub: hex.EncodeToString(k.Public()), Fingerprint: hex.EncodeToString(fp[:]),
		Org: sealOrg, DeviceID: sealDevice, WrapSeed: sealWrapSeed,
	}
	var items []SealedItem
	for i, in := range sealInputs() {
		f, key := mustSealContent(t, sealOrg, in.meta, in.pt)
		h := mustHash(t, &f)
		aad, _ := contentAAD(sealOrg, &f)
		info, _ := wrapInfo(sealOrg, sealDevice, f.ID)
		fb, _ := encMode.Marshal(&f)
		it := SealedItem{File: f, Wrap: wrap(i, &f, key)}
		ib, _ := encMode.Marshal(&it)
		items = append(items, it)
		v.Files = append(v.Files, sealFileVec{ID: f.ID, Path: f.Path, Mode: f.Mode, UID: f.UID, GID: f.GID,
			Plaintext: hex.EncodeToString(in.pt), Random: hex.EncodeToString(contentRandom(f.ID)), AAD: hex.EncodeToString(aad),
			SealedFile: hex.EncodeToString(fb), SealedHash: hex.EncodeToString(h[:]), Info: hex.EncodeToString(info),
			Wrap: hex.EncodeToString(it.Wrap), SealedItem: hex.EncodeToString(ib), ItemOverhead: len(ib) - len(in.pt)})
	}
	list, err := EncodeSealedItems(items)
	if err != nil {
		t.Fatal(err)
	}
	push, err := encMode.Marshal(&desired.Push{Sealed: list})
	if err != nil {
		t.Fatal(err)
	}
	v.Items, v.Push = hex.EncodeToString(list), hex.EncodeToString(push)
	return v, items
}

func TestSealVector(t *testing.T) {
	k := testSealKey(t, sealKeyLabel)
	if *update {
		cryptotest.SetGlobalRandom(t, sealWrapSeed)
		v, _ := buildSealVector(t, func(_ int, f *SealedFile, key []byte) []byte {
			w, err := Wrap(k.Public(), sealOrg, sealDevice, f.ID, mustHash(t, f), key)
			if err != nil {
				t.Fatal(err)
			}
			return w
		})
		v.GoVersion = runtime.Version()
		b, _ := json.MarshalIndent(v, "", " ")
		if err := os.WriteFile(sealVecFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(sealVecFile)
	if err != nil {
		t.Fatal(err)
	}
	var want sealVector
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	got, items := buildSealVector(t, func(i int, _ *SealedFile, _ []byte) []byte {
		w, _ := hex.DecodeString(want.Files[i].Wrap)
		return w
	})
	got.GoVersion = want.GoVersion
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(&want)
	if !bytes.Equal(gb, wb) {
		t.Fatalf("seal vector changed:\n got %s\nwant %s", gb, wb)
	}
	for i, it := range items {
		pt, err := Open(k, sealOrg, sealDevice, &it)
		if err != nil || hex.EncodeToString(pt) != want.Files[i].Plaintext {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	list, _ := hex.DecodeString(want.Items)
	parsed, err := ParseSealedItems(list)
	if err != nil || len(parsed) != 2 {
		t.Fatalf("parse list: %v", err)
	}
	var push desired.Push
	pb, _ := hex.DecodeString(want.Push)
	if err := cbor.Unmarshal(pb, &push); err != nil || !bytes.Equal(push.Sealed, list) || push.Bundle != nil {
		t.Fatalf("push: %v", err)
	}
}

// Wrap is deterministic under fixed standard library randomness.
func TestWrapFixedRandomness(t *testing.T) {
	k := testSealKey(t, sealKeyLabel)
	in := sealInputs()[0]
	f, key := mustSealContent(t, sealOrg, in.meta, in.pt)
	wrap := func() []byte {
		cryptotest.SetGlobalRandom(t, sealWrapSeed)
		w, err := Wrap(k.Public(), sealOrg, sealDevice, f.ID, mustHash(t, &f), key)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	a, b := wrap(), wrap()
	if !bytes.Equal(a, b) || len(a) != WrapSize {
		t.Fatalf("wrap not reproducible (%d bytes)", len(a))
	}
}

// sealItem is input i sealed and wrapped for sealDevice.
func sealItem(tb testing.TB, i int) (*SealKey, SealedItem, []byte, []byte) {
	tb.Helper()
	k := testSealKey(tb, sealKeyLabel)
	in := sealInputs()[i]
	f, key := mustSealContent(tb, sealOrg, in.meta, in.pt)
	w, err := Wrap(k.Public(), sealOrg, sealDevice, f.ID, mustHash(tb, &f), key)
	if err != nil {
		tb.Fatal(err)
	}
	return k, SealedItem{File: f, Wrap: w}, key, in.pt
}

func cloneItem(it SealedItem) SealedItem {
	it.File.CT = append([]byte(nil), it.File.CT...)
	it.Wrap = append([]byte(nil), it.Wrap...)
	return it
}

// Every bound value: changing it makes the item not open.
func TestOpenBindings(t *testing.T) {
	k, item, key, pt := sealItem(t, 1)
	if got, err := Open(k, sealOrg, sealDevice, &item); err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("golden: %v", err)
	}
	other := testSealKey(t, "another device")
	cases := map[string]struct {
		key         *SealKey
		org, device string
		edit        func(*SealedItem)
		want        error
	}{
		"org":                {org: "org-other", want: ErrSealOpen},
		"device id":          {device: "dev-2", want: ErrSealOpen},
		"file id":            {edit: func(it *SealedItem) { it.File.ID += "x" }, want: ErrSealOpen},
		"path":               {edit: func(it *SealedItem) { it.File.Path += "x" }, want: ErrSealOpen},
		"mode":               {edit: func(it *SealedItem) { it.File.Mode = 0o600 }, want: ErrSealOpen},
		"uid":                {edit: func(it *SealedItem) { it.File.UID++ }, want: ErrSealOpen},
		"gid":                {edit: func(it *SealedItem) { it.File.GID++ }, want: ErrSealOpen},
		"ciphertext bit":     {edit: func(it *SealedItem) { it.File.CT[40] ^= 1 }, want: ErrSealOpen},
		"nonce bit":          {edit: func(it *SealedItem) { it.File.CT[0] ^= 1 }, want: ErrSealOpen},
		"wrap enc bit":       {edit: func(it *SealedItem) { it.Wrap[5] ^= 1 }, want: ErrSealOpen},
		"wrap P-384 point":   {edit: func(it *SealedItem) { it.Wrap[SealEncSize-1] ^= 1 }, want: ErrSealOpen},
		"wrap ct bit":        {edit: func(it *SealedItem) { it.Wrap[WrapSize-1] ^= 1 }, want: ErrSealOpen},
		"wrong key":          {key: other, want: ErrSealOpen},
		"truncated wrap":     {edit: func(it *SealedItem) { it.Wrap = it.Wrap[:WrapSize-1] }, want: ErrMalformed},
		"long wrap":          {edit: func(it *SealedItem) { it.Wrap = append(it.Wrap, 0) }, want: ErrMalformed},
		"truncated ct":       {edit: func(it *SealedItem) { it.File.CT = it.File.CT[:SealNonceSize+15] }, want: ErrMalformed},
		"bad device id":      {device: "dev 2", want: ErrMalformed},
		"bad org":            {org: "", want: ErrMalformed},
		"path not absolute":  {edit: func(it *SealedItem) { it.File.Path = "etc/x" }, want: ErrMalformed},
		"ct over the bound":  {edit: func(it *SealedItem) { it.File.CT = make([]byte, MaxSealedCT+1) }, want: ErrSealTooLarge},
		"mode over 0o7777":   {edit: func(it *SealedItem) { it.File.Mode = 0o10000 }, want: ErrMalformed},
		"path with nul byte": {edit: func(it *SealedItem) { it.File.Path = "/a\x00b" }, want: ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			it := cloneItem(item)
			if c.edit != nil {
				c.edit(&it)
			}
			kk, org, dev := k, sealOrg, sealDevice
			if c.key != nil {
				kk = c.key
			}
			if c.org != "" || name == "bad org" {
				org = c.org
			}
			if c.device != "" {
				dev = c.device
			}
			got, err := Open(kk, org, dev, &it)
			if !errors.Is(err, c.want) || got != nil {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	// The content key is bound to the metadata on its own: a new wrap over
	// changed metadata (as the backend could ask a signer for) still fails.
	for name, edit := range map[string]func(*SealedItem){
		"path": func(it *SealedItem) { it.File.Path = "/etc/app/other" },
		"mode": func(it *SealedItem) { it.File.Mode = 0o644 },
		"uid":  func(it *SealedItem) { it.File.UID = 0 },
		"gid":  func(it *SealedItem) { it.File.GID = 0 },
	} {
		it := cloneItem(item)
		edit(&it)
		w, err := Wrap(k.Public(), sealOrg, sealDevice, it.File.ID, mustHash(t, &it.File), key)
		if err != nil {
			t.Fatal(err)
		}
		it.Wrap = w
		if _, err := Open(k, sealOrg, sealDevice, &it); !errors.Is(err, ErrSealOpen) {
			t.Fatalf("rewrapped %s: %v", name, err)
		}
	}
	w, _ := Wrap(k.Public(), "org-other", sealDevice, item.File.ID, mustHash(t, &item.File), key)
	it := cloneItem(item)
	it.Wrap = w
	if _, err := Open(k, "org-other", sealDevice, &it); !errors.Is(err, ErrSealOpen) {
		t.Fatalf("rewrapped org: %v", err)
	}
	// A wrap for another device does not open on this one.
	w, _ = Wrap(k.Public(), sealOrg, "dev-2", item.File.ID, mustHash(t, &item.File), key)
	it.Wrap = w
	if _, err := Open(k, sealOrg, sealDevice, &it); !errors.Is(err, ErrSealOpen) {
		t.Fatalf("wrap for dev-2: %v", err)
	}
	// A wrap made over a wrong content key opens the wrap but not the content.
	w, _ = Wrap(k.Public(), sealOrg, sealDevice, item.File.ID, mustHash(t, &item.File), make([]byte, ContentKeySize))
	it.Wrap = w
	if _, err := Open(k, sealOrg, sealDevice, &it); !errors.Is(err, ErrSealOpen) {
		t.Fatalf("wrong content key: %v", err)
	}
}

func TestSealKey(t *testing.T) {
	k, err := GenerateSealKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseSealKey(k.Bytes())
	if err != nil || !bytes.Equal(again.Public(), k.Public()) || len(k.Bytes()) != SealKeySize || len(k.Public()) != SealPubSize {
		t.Fatalf("round trip: %v", err)
	}
	fp, err := SealFingerprint(k.Public())
	if err != nil || fp != k.Fingerprint() || fp != sha256.Sum256(k.Public()) {
		t.Fatalf("fingerprint: %v", err)
	}
	if s := k.String() + k.GoString(); strings.Contains(s, hex.EncodeToString(k.Bytes())) || s != "orgcontrol.SealKeyorgcontrol.SealKey" {
		t.Fatalf("prints %q", s)
	}
	if _, err := GenerateSealKey(bytes.NewReader(make([]byte, SealKeySize-1))); err == nil {
		t.Fatal("short reader")
	}
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := ParseSealKey(make([]byte, n)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%d bytes: %v", n, err)
		}
	}
	pub := k.Public()
	if _, err := SealFingerprint(pub[:SealPubSize-1]); !errors.Is(err, ErrMalformed) {
		t.Fatalf("short pub: %v", err)
	}
	bad := append([]byte(nil), pub...)
	bad[SealPubSize-97] = 0x02 // not an uncompressed point
	if _, err := SealFingerprint(bad); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad point: %v", err)
	}
	bad = append([]byte(nil), pub...)
	for i := range 2 { // first ML-KEM coefficient >= q
		bad[i] = 0xff
	}
	if _, err := SealFingerprint(bad); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad ML-KEM key: %v", err)
	}
}

func TestSealContentErrors(t *testing.T) {
	meta := sealInputs()[0].meta
	if _, _, err := SealContent(nil, sealOrg, meta, make([]byte, MaxSealedContent+1)); !errors.Is(err, ErrSealTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	f, key, err := SealContent(nil, sealOrg, meta, make([]byte, MaxSealedContent))
	if err != nil || len(f.CT) != MaxSealedCT || len(key) != ContentKeySize {
		t.Fatalf("at the bound: %v", err)
	}
	empty, _, err := SealContent(nil, sealOrg, meta, nil)
	if err != nil || len(empty.CT) != SealNonceSize+16 {
		t.Fatalf("empty: %v", err)
	}
	withCT := meta
	withCT.CT = []byte{}
	for name, c := range map[string]struct {
		org  string
		meta SealedFile
	}{
		"ct set":    {sealOrg, withCT},
		"org":       {"org with space", meta},
		"id":        {sealOrg, SealedFile{ID: "", Path: "/a"}},
		"long id":   {sealOrg, SealedFile{ID: strings.Repeat("a", MaxID+1), Path: "/a"}},
		"path":      {sealOrg, SealedFile{ID: "a", Path: "/" + strings.Repeat("a", MaxSealedPath)}},
		"utf8 path": {sealOrg, SealedFile{ID: "a", Path: "/\xff"}},
		"mode":      {sealOrg, SealedFile{ID: "a", Path: "/a", Mode: 0o17777}},
	} {
		if _, _, err := SealContent(nil, c.org, c.meta, []byte("x")); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, _, err := SealContent(bytes.NewReader(make([]byte, ContentKeySize)), sealOrg, meta, []byte("x")); err == nil {
		t.Fatal("short reader")
	}
	// Fresh randomness: two seals of the same content differ.
	a, _, _ := SealContent(nil, sealOrg, meta, []byte("x"))
	b, _, _ := SealContent(nil, sealOrg, meta, []byte("x"))
	if bytes.Equal(a.CT, b.CT) {
		t.Fatal("same ciphertext twice")
	}
}

func TestWrapErrors(t *testing.T) {
	k := testSealKey(t, sealKeyLabel)
	var h [32]byte
	key := make([]byte, ContentKeySize)
	for name, err := range map[string]error{
		"short key": func() error { _, err := Wrap(k.Public(), sealOrg, sealDevice, "f", h, key[:31]); return err }(),
		"org":       func() error { _, err := Wrap(k.Public(), "", sealDevice, "f", h, key); return err }(),
		"device":    func() error { _, err := Wrap(k.Public(), sealOrg, "a\x00b", "f", h, key); return err }(),
		"file id":   func() error { _, err := Wrap(k.Public(), sealOrg, sealDevice, "a b", h, key); return err }(),
		"pub":       func() error { _, err := Wrap(k.Public()[1:], sealOrg, sealDevice, "f", h, key); return err }(),
	} {
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := SealedHashHex(&SealedFile{ID: "a", Path: "/a"}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("hash of a file without ciphertext: %v", err)
	}
}

func TestSealedItemsCodec(t *testing.T) {
	_, item, _, _ := sealItem(t, 1)
	second := cloneItem(item)
	second.File.ID = "second"
	list, err := EncodeSealedItems([]SealedItem{item, second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSealedItems(list)
	if err != nil || len(got) != 2 || got[1].File.ID != "second" || !bytes.Equal(got[0].Wrap, item.Wrap) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := EncodeSealedItems(nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("empty: %v", err)
	}
	if _, err := EncodeSealedItems([]SealedItem{item, item}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("duplicate id: %v", err)
	}
	many := make([]SealedItem, MaxSealedItems+1)
	if _, err := EncodeSealedItems(many); !errors.Is(err, ErrSealTooLarge) {
		t.Fatalf("too many: %v", err)
	}
	bad := cloneItem(item)
	bad.Wrap = bad.Wrap[1:]
	if _, err := EncodeSealedItems([]SealedItem{bad}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad wrap: %v", err)
	}

	enc := func(v any) []byte {
		b, err := encMode.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var generic []map[uint64]any
	if err := cbor.Unmarshal(list, &generic); err != nil {
		t.Fatal(err)
	}
	extra := []map[uint64]any{{1: generic[0][1], 2: generic[0][2], 3: 1}}
	noWrap := []map[uint64]any{{1: generic[0][1]}}
	dupIDs := enc([]SealedItem{item, item})
	big := make([]any, MaxSealedItems+1)
	for i := range big {
		big[i] = generic[0]
	}
	for name, c := range map[string]struct {
		in   []byte
		want error
	}{
		"empty input":       {nil, ErrMalformed},
		"empty list":        {[]byte{0x80}, ErrMalformed},
		"null":              {[]byte{0xf6}, ErrMalformed},
		"unknown key":       {enc(extra), ErrMalformed},
		"missing wrap":      {enc(noWrap), ErrMalformed},
		"duplicate ids":     {dupIDs, ErrMalformed},
		"trailing byte":     {append(append([]byte(nil), list...), 0), ErrMalformed},
		"not canonical":     {append([]byte{0x98, 0x02}, list[1:]...), ErrMalformed},
		"too many":          {enc(big), ErrMalformed},
		"over the size cap": {make([]byte, MaxSealedListSize+1), ErrSealTooLarge},
		"indefinite":        {append(append([]byte{0x9f}, list[1:]...), 0xff), ErrMalformed},
	} {
		if _, err := ParseSealedItems(c.in); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestCheckSealed(t *testing.T) {
	_, item, _, _ := sealItem(t, 1)
	second := cloneItem(item)
	second.File.ID, second.File.Path = "second", "/admrl/secrets/second"
	ref := func(it SealedItem) desired.SecretRef {
		h, err := SealedHashHex(&it.File)
		if err != nil {
			t.Fatal(err)
		}
		return desired.SecretRef{ID: it.File.ID, Path: it.File.Path, Mode: it.File.Mode, Sealed: h}
	}
	clear := desired.SecretRef{ID: "clear", Path: "/admrl/secrets/clear", SHA256: strings.Repeat("ab", 32), Mode: 0o600}
	refs := []desired.SecretRef{clear, ref(item), ref(second)}
	items := []SealedItem{second, item}
	if err := CheckSealed(refs, items); err != nil {
		t.Fatal(err)
	}
	if err := CheckSealed([]desired.SecretRef{clear}, nil); err != nil {
		t.Fatalf("clear only: %v", err)
	}
	if err := CheckSealed(nil, nil); err != nil {
		t.Fatalf("nothing: %v", err)
	}
	edit := func(f func([]desired.SecretRef, []SealedItem) ([]desired.SecretRef, []SealedItem)) error {
		r := append([]desired.SecretRef(nil), refs...)
		var is []SealedItem
		for _, it := range items {
			is = append(is, cloneItem(it))
		}
		return CheckSealed(f(r, is))
	}
	for name, c := range map[string]struct {
		f    func([]desired.SecretRef, []SealedItem) ([]desired.SecretRef, []SealedItem)
		want error
	}{
		"ref without item": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) { return r, is[:1] }, ErrSealMissing},
		"item without ref": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) { return r[:2], is }, ErrSealHash},
		"item twice": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			return r, append(is, is[0])
		}, ErrSealHash},
		"path differs": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[1].Path = "/admrl/secrets/x"
			return r, is
		}, ErrSealHash},
		"mode differs": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[1].Mode = 0o600
			return r, is
		}, ErrSealHash},
		"hash differs": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			is[1].File.UID++
			return r, is
		}, ErrSealHash},
		"ct differs": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			is[1].File.CT[20] ^= 1
			return r, is
		}, ErrSealHash},
		"item not well formed": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			is[1].File.CT = nil
			return r, is
		}, ErrMalformed},
		"sealed and sha256": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[1].SHA256 = clear.SHA256
			return r, is
		}, ErrMalformed},
		"upper case hash": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[1].Sealed = strings.ToUpper(r[1].Sealed)
			return r, is
		}, ErrMalformed},
		"short hash": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[1].Sealed = r[1].Sealed[:62]
			return r, is
		}, ErrMalformed},
		"path twice": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			r[0].Path = r[1].Path
			return r, is
		}, ErrMalformed},
		"id twice": {func(r []desired.SecretRef, is []SealedItem) ([]desired.SecretRef, []SealedItem) {
			d := r[1]
			d.Path = "/admrl/secrets/other"
			return append(r, d), is
		}, ErrMalformed},
	} {
		if err := edit(c.f); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// TestSealSizes prints the size table of the report (go test -v -run TestSealSizes).
func TestSealSizes(t *testing.T) {
	k := testSealKey(t, sealKeyLabel)
	if WrapSize != 1713 || SealPubSize != 1665 || SealEncSize != 1665 {
		t.Fatalf("sizes: wrap %d pub %d enc %d", WrapSize, SealPubSize, SealEncSize)
	}
	for _, size := range []int{0, 1 << 10, 4 << 10, MaxSealedContent} {
		var items []SealedItem
		for i := range MaxSealedItems {
			meta := SealedFile{ID: "3f2a6c1e-0000-4000-8000-0000000000" + hex.EncodeToString([]byte{byte(i)}), Path: "/admrl/secrets/file-" + hex.EncodeToString([]byte{byte(i)}), Mode: 0o600}
			f, key, err := SealContent(nil, sealOrg, meta, make([]byte, size))
			if err != nil {
				t.Fatal(err)
			}
			w, err := Wrap(k.Public(), sealOrg, sealDevice, f.ID, mustHash(t, &f), key)
			if err != nil {
				t.Fatal(err)
			}
			items = append(items, SealedItem{File: f, Wrap: w})
		}
		one, _ := encMode.Marshal(&items[0])
		list, err := EncodeSealedItems(items)
		if err != nil {
			t.Fatal(err)
		}
		push, _ := encMode.Marshal(&desired.Push{Sealed: list})
		if len(push) > MaxSealedListSize {
			t.Fatalf("push of %d bytes over the cap", len(push))
		}
		t.Logf("content %6d B: item %6d B (overhead %d), 64-item list %8d B, push key 8 %8d B", size, len(one), len(one)-size, len(list), len(push))
	}
}

func FuzzParseSealedItems(f *testing.F) {
	_, item, _, _ := sealItem(f, 0)
	list, err := EncodeSealedItems([]SealedItem{item})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(list)
	f.Add([]byte{0x80})
	f.Add([]byte{0x81, 0xa2, 0x01, 0xa0, 0x02, 0x40})
	f.Fuzz(func(t *testing.T, in []byte) {
		items, err := ParseSealedItems(in)
		if err != nil {
			return
		}
		out, err := EncodeSealedItems(items)
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("not canonical: %v", err)
		}
	})
}

// vectorItem is the first item of testdata/seal.json: the same bytes in
// every fuzz worker process (a fresh wrap would differ).
func vectorItem(tb testing.TB) SealedItem {
	raw, err := os.ReadFile(sealVecFile)
	if err != nil {
		tb.Fatal(err)
	}
	var v sealVector
	if err := json.Unmarshal(raw, &v); err != nil {
		tb.Fatal(err)
	}
	list, _ := hex.DecodeString(v.Items)
	items, err := ParseSealedItems(list)
	if err != nil {
		tb.Fatal(err)
	}
	return items[0]
}

// FuzzOpen: altered items never open and never panic.
func FuzzOpen(f *testing.F) {
	k, item := testSealKey(f, sealKeyLabel), vectorItem(f)
	f.Add(item.File.CT, item.Wrap, item.File.Path)
	f.Add([]byte{}, []byte{}, "/")
	f.Add(item.File.CT[:SealNonceSize+16], item.Wrap[:SealEncSize], "/x")
	f.Fuzz(func(t *testing.T, ct, wrap []byte, path string) {
		it := SealedItem{File: SealedFile{ID: item.File.ID, Path: path, Mode: item.File.Mode, UID: item.File.UID, GID: item.File.GID, CT: ct}, Wrap: wrap}
		pt, err := Open(k, sealOrg, sealDevice, &it)
		same := bytes.Equal(ct, item.File.CT) && bytes.Equal(wrap, item.Wrap) && path == item.File.Path
		if (err == nil) != same || (err != nil && pt != nil) {
			t.Fatalf("opened=%v same=%v", err == nil, same)
		}
	})
}

// The seal_key echo is trust content: present it is in the view, and a
// different key is a different content.
func TestTrustKeepsSealKey(t *testing.T) {
	withKey := func(key []byte) []byte {
		var m map[string]any
		if err := cbor.Unmarshal(marshalReply(t, onboardReply()), &m); err != nil {
			t.Fatal(err)
		}
		if key != nil {
			m[SealKeyField] = key
		}
		b, err := cbor.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a, b := testSealKey(t, "a").Public(), testSealKey(t, "b").Public()
	view, err := TrustView(withKey(a))
	if err != nil || !bytes.Contains(view, []byte(SealKeyField)) || !bytes.Contains(view, a) {
		t.Fatalf("view without seal_key: %v", err)
	}
	none, ca, cb := trustContent(t, withKey(nil)), trustContent(t, withKey(a)), trustContent(t, withKey(b))
	if none == ca || ca == cb {
		t.Fatal("seal_key not in trust content")
	}
	if SealPubField != "seal_pub" || SealKeyField != "seal_key" || FeatureSecret != "orgcontrol.secret" {
		t.Fatal("wire names changed")
	}
}

// FeatureSecret is a well-formed agent feature that no service requires:
// NormalizeFeatures keeps it, KnownFeatures and CheckSetFeatures do not move.
func TestFeatureSecret(t *testing.T) {
	if !desired.ValidFeatureName(FeatureSecret) || desired.IsKnownFeature(FeatureSecret) ||
		len(desired.NormalizeFeatures([]string{FeatureSecret})) != 1 {
		t.Fatal("feature name")
	}
}
