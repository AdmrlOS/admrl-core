package boardsdktest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media/board"
)

// Vector is a board artifact vector of admrl-core api/updates/testdata
// (test seed 0x00..0x1f), copied to media/board/testdata.
type Vector struct {
	SeedHex   string                `json:"seed_hex"`
	PublicKey string                `json:"public_key"`
	Statement string                `json:"statement"`
	Artifact  updates.BoardArtifact `json:"artifact"`
}

// LoadVector reads the vector file at path.
func LoadVector(t testing.TB, path string) Vector {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v Vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// KeyConfig is the vector's key in board.ParseKeys format.
func (v Vector) KeyConfig() string { return v.Artifact.KeyID + "=" + v.PublicKey }

// Priv is the vector's signing key.
func (v Vector) Priv(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// PutFile writes data to path (0600) and returns path.
func PutFile(t testing.TB, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// BoardFDT is a small structurally real, padded v17 FDT for b. Crypto tests
// sign these exact bytes; no metadata-vector illustrative digest is treated
// as a physical blob.
func BoardFDT(b *updates.BoardArtifact) []byte {
	return BoardFDTCompatible(b, []byte("admiral,test-only\x00"))
}

// BoardFDTCompatible is BoardFDT with another compatible property.
func BoardFDTCompatible(b *updates.BoardArtifact, compatible []byte) []byte {
	var st, str bytes.Buffer
	write := func(n uint32) { _ = binary.Write(&st, binary.BigEndian, n) }
	write(1)
	st.Write([]byte{0, 0, 0, 0})
	for _, p := range []struct {
		name  string
		value []byte
	}{
		{"compatible", compatible},
		{"admiral,board-id", append([]byte(b.BoardID), 0)},
		{"admiral,board-revision", binary.BigEndian.AppendUint32(nil, b.Revision)},
		{"admiral,base-release", append([]byte(b.BaseRelease), 0)},
	} {
		write(3)
		write(uint32(len(p.value)))
		write(uint32(str.Len()))
		str.WriteString(p.name)
		str.WriteByte(0)
		st.Write(p.value)
		for st.Len()%4 != 0 {
			st.WriteByte(0)
		}
	}
	write(2)
	write(9)
	data := make([]byte, 56+st.Len()+str.Len()+128)
	for i, n := range []uint32{0xd00dfeed, uint32(len(data)), 56, uint32(56 + st.Len()), 40, 17, 16, 0, uint32(str.Len()), uint32(st.Len())} {
		binary.BigEndian.PutUint32(data[i*4:i*4+4], n)
	}
	copy(data[56:], st.Bytes())
	copy(data[56+st.Len():], str.Bytes())
	return data
}

// DispatchTuple is b's signed fresh-media dispatch tuple for a selector and
// its signature (test URLs, signed with the vector key).
func DispatchTuple(t testing.TB, v Vector, b *updates.BoardArtifact, selector, sig []byte) updates.BoardDispatchTuple {
	t.Helper()
	tuple := updates.BoardDispatchTuple{BoardID: b.BoardID, Revision: b.Revision, BaseTarget: b.BaseTarget, BaseVersion: b.BaseVersion, BaseRelease: b.BaseRelease, RelativeDTBPath: updates.BoardFile, DTBSHA256: b.SHA256, DTBSize: b.Size, DTBSignatureSHA256: b.BootSignature.SHA256, DTBSignatureSize: b.BootSignature.Size, Selector: updates.BoardDispatchBlob{URL: "https://fixtures.invalid/selector", SHA256: SHAHex(selector), Size: int64(len(selector))}, SelectorSignature: updates.BoardDispatchBlob{URL: "https://fixtures.invalid/selector-sig", SHA256: SHAHex(sig), Size: int64(len(sig))}, KeyID: b.KeyID}
	tuple.Signature = ed25519.Sign(v.Priv(t), tuple.Statement())
	return tuple
}

// DispatchAssembly is a complete signed v2 artifact (vectorPath is
// board-artifact-v2.json) with the verified files on disk: everything
// board.SlotFiles needs.
func DispatchAssembly(t testing.TB, vectorPath string) (*updates.BoardArtifact, board.Inputs) {
	t.Helper()
	v := LoadVector(t, vectorPath)
	b := v.Artifact
	dtb, sig := BoardFDT(&b), []byte("TEST ONLY signature bytes; unit writer is not crypto admission")
	b.SHA256, b.Size = SHAHex(dtb), int64(len(dtb))
	bs := *b.BootSignature
	b.BootSignature = &bs
	bs.SHA256, bs.Size = SHAHex(sig), int64(len(sig))
	b.Signature = ed25519.Sign(v.Priv(t), b.Statement())
	selector, _ := board.SelectorBytes(updates.BoardFile)
	tuple := DispatchTuple(t, v, &b, selector, sig)
	dir := t.TempDir()
	record, err := board.ArtifactRecordJSON(&b)
	if err != nil {
		t.Fatal(err)
	}
	slot := board.VerifiedDispatchSlot{Tuple: tuple, Selector: PutFile(t, filepath.Join(dir, "selector"), selector), Signature: PutFile(t, filepath.Join(dir, "selector-sig"), sig)}
	return &b, board.Inputs{DTB: PutFile(t, filepath.Join(dir, "dtb"), dtb), Signature: PutFile(t, filepath.Join(dir, "sig"), sig), Record: record, Dispatch: &board.VerifiedDispatch{A: slot, B: slot}}
}
