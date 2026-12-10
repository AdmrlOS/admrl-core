package updates

import (
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func loaderStatementArtifact() *BoardArtifact {
	h := strings.Repeat("a", 64)
	return &BoardArtifact{
		BoardID: "nvidia-orin-nano-devkit", Revision: 1, BaseTarget: "nvidia-tegra234", BaseVersion: "1.2.3", BaseRelease: "build-1",
		URL: "https://example.invalid/dtb", SHA256: h, Size: 10, KeyID: "k", Signature: make([]byte, 64),
		BootSignature: &BoardBootSignature{URL: "https://example.invalid/sig", SHA256: h, Size: 10},
		LoaderStatement: &BoardLoaderStatement{
			Statement:  BoardDispatchBlob{URL: "https://example.invalid/stmt", SHA256: h, Size: MaxBoardLoaderStatementSize},
			Signatures: BoardDispatchBlob{URL: "https://example.invalid/sigs", SHA256: h, Size: MaxBoardLoaderSignaturesSize},
		},
	}
}

func TestBoardLoaderStatementValidate(t *testing.T) {
	if err := loaderStatementArtifact().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*BoardArtifact){
		"statement too large":  func(a *BoardArtifact) { a.LoaderStatement.Statement.Size++ },
		"signatures too large": func(a *BoardArtifact) { a.LoaderStatement.Signatures.Size++ },
		"statement empty":      func(a *BoardArtifact) { a.LoaderStatement.Statement.Size = 0 },
		"statement hash":       func(a *BoardArtifact) { a.LoaderStatement.Statement.SHA256 = "x" },
		"signatures url":       func(a *BoardArtifact) { a.LoaderStatement.Signatures.URL = "http://example.invalid/sigs" },
		"v1 artifact":          func(a *BoardArtifact) { a.BootSignature = nil },
	} {
		a := loaderStatementArtifact()
		mutate(a)
		if a.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The descriptor is not part of the signed statement and an artifact without
// it encodes exactly as before.
func TestBoardLoaderStatementIsAdditive(t *testing.T) {
	with := loaderStatementArtifact()
	without := loaderStatementArtifact()
	without.LoaderStatement = nil
	if string(with.Statement()) != string(without.Statement()) {
		t.Fatal("the descriptor changed the signed statement")
	}
	b, err := cbor.Marshal(without)
	if err != nil {
		t.Fatal(err)
	}
	var m map[int]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[15]; ok {
		t.Fatal("key 15 present without a descriptor")
	}
	b, err = cbor.Marshal(with)
	if err != nil {
		t.Fatal(err)
	}
	var back BoardArtifact
	if err := cbor.Unmarshal(b, &back); err != nil || back.LoaderStatement == nil || back.LoaderStatement.Signatures.Size != MaxBoardLoaderSignaturesSize {
		t.Fatalf("round trip: %v %+v", err, back.LoaderStatement)
	}
}
