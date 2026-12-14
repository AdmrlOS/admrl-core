package board_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// The vector is admrl-core api/updates/testdata/board-artifact.json (test seed 0x00..0x1f).
func TestVectorStatementAndSignature(t *testing.T) {
	v := loadVector(t)
	if string(v.Artifact.Statement()) != v.Statement {
		t.Fatalf("statement drift:\n%q\n%q", v.Artifact.Statement(), v.Statement)
	}
	pub := v.Priv(t).Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != v.PublicKey {
		t.Fatal("seed does not produce the vector public key")
	}
	// The vector's own signature verifies against the documented key format.
	if err := board.VerifyArtifact(&v.Artifact, "nvidia-tegra234", v.Artifact.BaseRelease, v.KeyConfig()); err != nil {
		t.Fatal(err)
	}
}

func TestParseKeys(t *testing.T) {
	v := loadVector(t)
	for _, blank := range []string{"", " ", "\n"} {
		if keys, err := board.ParseKeys(blank); err != nil || len(keys) != 0 {
			t.Errorf("%q: %v %v", blank, keys, err)
		}
	}
	keys, err := board.ParseKeys(v.KeyConfig() + ", other=" + base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil || len(keys) != 2 || len(keys[v.Artifact.KeyID]) != ed25519.PublicKeySize {
		t.Fatalf("%v %v", keys, err)
	}
	for name, config := range map[string]string{
		"not base64":   "a=not-base64!",
		"short key":    "a=" + base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"no separator": "a",
		"empty id":     "=" + v.PublicKey,
		"duplicate id": v.KeyConfig() + "," + v.KeyConfig(),
		"empty entry":  v.KeyConfig() + ",",
	} {
		if _, err := board.ParseKeys(config); err == nil || err.Error() != "invalid board signing key list" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifyArtifactRefusals(t *testing.T) {
	v := loadVector(t)
	other := base64.StdEncoding.EncodeToString(make([]byte, 32))
	const tgt = "nvidia-tegra234"
	rel := v.Artifact.BaseRelease
	cases := []struct {
		name    string
		mutate  func(*updates.BoardArtifact)
		target  string
		release string
		keys    string
		code    string
		msg     string // substring of the error, tells the refusals apart
	}{
		{"ok", func(*updates.BoardArtifact) {}, tgt, rel, v.KeyConfig(), "", ""},
		{"keys unset", func(*updates.BoardArtifact) {}, tgt, rel, "", board.CodeKeysMissing, "no board signing keys"},
		{"keys blank", func(*updates.BoardArtifact) {}, tgt, rel, " ", board.CodeKeysMissing, "no board signing keys"},
		{"keys malformed", func(*updates.BoardArtifact) {}, tgt, rel, "release-test=not-base64!", board.CodeKeysMissing, "invalid board signing key list"},
		{"keys duplicate id", func(*updates.BoardArtifact) {}, tgt, rel, v.KeyConfig() + "," + v.KeyConfig(), board.CodeKeysMissing, "invalid board signing key list"},
		{"unknown key id", func(b *updates.BoardArtifact) { b.KeyID = "other" }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "unknown board signing key"},
		{"wrong key", func(*updates.BoardArtifact) {}, tgt, rel, "release-test=" + other, board.CodeArtifactInvalid, "invalid board signature"},
		{"signature bit flip", func(b *updates.BoardArtifact) { b.Signature[0] ^= 1 }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "invalid board signature"},
		{"sha swapped", func(b *updates.BoardArtifact) { b.SHA256 = strings.Repeat("a", 64) }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "invalid board signature"},
		{"size swapped", func(b *updates.BoardArtifact) { b.Size++ }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "invalid board signature"},
		{"revision swapped", func(b *updates.BoardArtifact) { b.Revision = 2 }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "invalid board signature"},
		{"base_release swapped (media follows the swap)", func(b *updates.BoardArtifact) { b.BaseRelease = "x" }, tgt, "x", v.KeyConfig(), board.CodeArtifactInvalid, "invalid board signature"},
		{"base_target differs from media", func(*updates.BoardArtifact) {}, "nvidia-tegra264", rel, v.KeyConfig(), board.CodeArtifactInvalid, "base_target"},
		{"media board_base_release empty", func(*updates.BoardArtifact) {}, tgt, "", v.KeyConfig(), board.CodeArtifactInvalid, "board_base_release"},
		{"media board_base_release differs", func(*updates.BoardArtifact) {}, tgt, "2026.11.1-build.41", v.KeyConfig(), board.CodeArtifactInvalid, "board_base_release"},
		{"shape invalid", func(b *updates.BoardArtifact) { b.SHA256 = "ABC" }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "sha256"},
		{"oversize", func(b *updates.BoardArtifact) { b.Size = updates.MaxBoardDTBSize + 1 }, tgt, rel, v.KeyConfig(), board.CodeArtifactInvalid, "size"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := v.Artifact
			b.Signature = append([]byte(nil), b.Signature...)
			tc.mutate(&b)
			err := board.VerifyArtifact(&b, tc.target, tc.release, tc.keys)
			if codeOf(err) != tc.code || (tc.code == "") != (err == nil) {
				t.Fatalf("code %q want %q: %v", codeOf(err), tc.code, err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("error %q lacks %q", err, tc.msg)
			}
		})
	}
}

// The contract's kid scope rule: with a valid signature under a configured key,
// a board-custom- kid must not verify a release board and a release kid must
// not verify a c- board.
func TestKeyScopeRule(t *testing.T) {
	v := loadVector(t)
	priv := v.Priv(t)
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	const custom = "c-0b1c2d3e-4f50-4a6b-8c7d-8e9fa0b1c2d3"
	for _, tc := range []struct {
		kid, board string
		ok         bool
	}{
		{"release-test", v.Artifact.BoardID, true},
		{"board-custom-staging-v1", custom, true},
		{"board-custom-staging-v1", v.Artifact.BoardID, false},
		{"release-test", custom, false},
		{"board-custom-staging-v1", "c-0B1C2D3E-4F50-4A6B-8C7D-8E9FA0B1C2D3", false},
	} {
		b := v.Artifact
		b.KeyID, b.BoardID = tc.kid, tc.board
		b.Signature = ed25519.Sign(priv, b.Statement())
		err := board.VerifyArtifact(&b, b.BaseTarget, b.BaseRelease, tc.kid+"="+pub)
		if (err == nil) != tc.ok {
			t.Errorf("kid %s board %s: err %v, want ok=%v", tc.kid, tc.board, err, tc.ok)
		}
	}
	if !board.KeyInScope("board-custom-x", custom) || board.KeyInScope("board-custom-x", "seeed-j4012") || board.KeyInScope("gh-staging-v1", custom) {
		t.Fatal("scope rule")
	}
}

func TestV2ExactCoreVectorAndStripping(t *testing.T) {
	v := loadV2Vector(t)
	if string(v.Artifact.Statement()) != v.Statement {
		t.Fatal("v2 vector statement drift")
	}
	if err := board.VerifyArtifact(&v.Artifact, v.Artifact.BaseTarget, v.Artifact.BaseRelease, v.KeyConfig()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*updates.BoardArtifact){
		"strip":          func(b *updates.BoardArtifact) { b.BootSignature = nil },
		"empty":          func(b *updates.BoardArtifact) { b.BootSignature = &updates.BoardBootSignature{} },
		"signature hash": func(b *updates.BoardArtifact) { b.BootSignature.SHA256 = strings.Repeat("d", 64) },
		"signature size": func(b *updates.BoardArtifact) { b.BootSignature.Size++ },
		"relabel v1": func(b *updates.BoardArtifact) {
			b.Signature = ed25519.Sign(v.Priv(t), updates.BoardStatement(b.BoardID, b.Revision, b.BaseTarget, b.BaseVersion, b.BaseRelease, b.SHA256, b.Size))
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := v.Artifact
			sig := *b.BootSignature
			b.BootSignature = &sig
			mutate(&b)
			if err := board.VerifyArtifact(&b, b.BaseTarget, b.BaseRelease, v.KeyConfig()); err == nil {
				t.Fatal("crypto downgrade accepted")
			}
		})
	}
	b := v.Artifact
	sig := *b.BootSignature
	b.BootSignature = &sig
	b.URL = "https://other.test/presigned?a=b"
	sig.URL = "https://other.test/sig?q=x"
	if err := board.VerifyArtifact(&b, b.BaseTarget, b.BaseRelease, v.KeyConfig()); err != nil {
		t.Fatal(err)
	}
}

// Board artifacts and dispatch tuples verify by the contract's common rule
// through sigverify: the tagged list plus the legacy Ed25519 signature,
// against {kid,pub} entries, with the object's own kid completing.
func TestTaggedSignatureCommonRule(t *testing.T) {
	v := loadV2Vector(t)
	priv := v.Priv(t)
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	config := v.KeyConfig() + ",other-release=" + base64.StdEncoding.EncodeToString(otherPub)
	keys, err := board.ParseKeys(config)
	if err != nil {
		t.Fatal(err)
	}
	b, in := dispatchAssembly(t)
	tuple := in.Dispatch.A.Tuple
	kid := b.KeyID
	zero := make([]byte, ed25519.SignatureSize)
	ed := func(k ed25519.PrivateKey, kid string, msg []byte) sigverify.Sig {
		return sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: kid, Sig: ed25519.Sign(k, msg)}
	}
	pq := []sigverify.Sig{
		{Alg: sigverify.AlgMLDSA87, KeyID: kid, Sig: make([]byte, 4627)},
		{Alg: sigverify.AlgSLHDSASHA2192, KeyID: kid, Sig: make([]byte, 16224)},
	}
	cases := []struct {
		name string
		// edit returns the legacy signature and the list for an object whose
		// statement is msg and whose valid legacy signature is good.
		edit func(msg, good []byte) ([]byte, []sigverify.Sig)
		ok   bool
	}{
		{"legacy only", func(_, good []byte) ([]byte, []sigverify.Sig) { return good, nil }, true},
		{"triple with the legacy Ed25519", func(_, good []byte) ([]byte, []sigverify.Sig) {
			return good, append([]sigverify.Sig{{Alg: sigverify.AlgEd25519, KeyID: kid, Sig: good}}, pq...)
		}, true},
		{"list without Ed25519 takes the legacy one", func(_, good []byte) ([]byte, []sigverify.Sig) { return good, pq }, true},
		{"unknown alg and unknown kid ignored", func(msg, good []byte) ([]byte, []sigverify.Sig) {
			return good, []sigverify.Sig{{Alg: "X-Unknown", KeyID: kid, Sig: good}, ed(otherPriv, "nobody", msg)}
		}, true},
		{"tagged Ed25519 differs from a valid legacy", func(_, good []byte) ([]byte, []sigverify.Sig) {
			return good, []sigverify.Sig{ed(priv, kid, []byte("other statement"))}
		}, false},
		{"valid tagged Ed25519, bad legacy", func(msg, _ []byte) ([]byte, []sigverify.Sig) {
			return zero, []sigverify.Sig{ed(priv, kid, msg)}
		}, false},
		{"only another trusted kid completes", func(msg, _ []byte) ([]byte, []sigverify.Sig) {
			return zero, []sigverify.Sig{ed(otherPriv, "other-release", msg)}
		}, false},
		{"more than sigverify.MaxSigs", func(_, good []byte) ([]byte, []sigverify.Sig) {
			var many []sigverify.Sig
			for range sigverify.MaxSigs {
				many = append(many, sigverify.Sig{Alg: "X-Unknown", KeyID: kid, Sig: good})
			}
			return good, many
		}, false},
	}
	for _, tc := range cases {
		t.Run("artifact/"+tc.name, func(t *testing.T) {
			a := *b
			a.Signature, a.Signatures = tc.edit(a.Statement(), b.Signature)
			if err := board.VerifyArtifact(&a, a.BaseTarget, a.BaseRelease, config); (err == nil) != tc.ok {
				t.Fatalf("ok=%v, got %v", tc.ok, err)
			}
		})
		t.Run("dispatch/"+tc.name, func(t *testing.T) {
			d := tuple
			d.Signature, d.Signatures = tc.edit(d.Statement(), tuple.Signature)
			if err := board.VerifyDispatchTuple(&d, b, keys); (err == nil) != tc.ok {
				t.Fatalf("ok=%v, got %v", tc.ok, err)
			}
		})
	}
}

func TestVerifyTaggedEntriesReturnsSigners(t *testing.T) {
	v := loadV2Vector(t)
	keys, err := board.ParseKeys(v.KeyConfig())
	if err != nil {
		t.Fatal(err)
	}
	a := v.Artifact
	res, ok := board.VerifyTaggedEntries(board.LegacyTrust(keys), sigverify.PurposeBoard, a.Statement(), a.KeyID, a.Signature, nil)
	if !ok || len(res.Signers) != 1 || res.Signers[0].KeyID != a.KeyID {
		t.Fatalf("%v %+v", ok, res)
	}
	if _, ok := board.VerifyTaggedEntries(board.LegacyTrust(keys), sigverify.PurposeBoard, []byte("other"), a.KeyID, a.Signature, nil); ok {
		t.Fatal("signature of another statement verified")
	}
}

func TestAssignmentJSON(t *testing.T) {
	v := loadVector(t)
	got, err := board.AssignmentJSON(&v.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"board_id":"nvidia-orin-nano-super-devkit","revision":1,"source":"provisioning"}`; string(got) != want {
		t.Fatalf("%s", got)
	}
}
