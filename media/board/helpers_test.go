package board_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

const (
	vectorV1 = "testdata/board-artifact.json"
	vectorV2 = "testdata/board-artifact-v2.json"
)

func loadVector(t *testing.T) boardsdktest.Vector   { return boardsdktest.LoadVector(t, vectorV1) }
func loadV2Vector(t *testing.T) boardsdktest.Vector { return boardsdktest.LoadVector(t, vectorV2) }

func dispatchAssembly(t *testing.T) (*updates.BoardArtifact, board.Inputs) {
	t.Helper()
	return boardsdktest.DispatchAssembly(t, vectorV2)
}

func hashBoard(data []byte) string { return boardsdktest.SHAHex(data) }

func codeOf(err error) string { return media.CodeOf(err, "") }

func le(name string, start, size int64) board.LayoutEntry {
	return board.LayoutEntry{Name: name, Start: start, Size: size}
}

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files left behind in %s: %v", dir, left)
	}
}

// countReader serves zero bytes and counts how many were read.
type countReader struct {
	read      int64
	remaining int64
}

func (r *countReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	clear(p)
	r.remaining -= int64(len(p))
	r.read += int64(len(p))
	return len(p), nil
}
func (r *countReader) Close() error { return nil }

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// testTaggedList is a triple in the wire shape: the Ed25519 signature the
// object already carries plus post-quantum signatures of the real sizes
// (placeholder bytes: the trust entries are {kid,pub}, so only the Ed25519
// signature is checked here; the agent checks the rest).
func testTaggedList(kid string, ed []byte) []byte {
	b64 := base64.StdEncoding.EncodeToString
	list, _ := json.Marshal([]map[string]string{
		{"alg": "Ed25519", "kid": kid, "sig": b64(ed)},
		{"alg": "ML-DSA-87", "kid": kid, "sig": b64(bytes.Repeat([]byte{0x87}, 4627))},
		{"alg": "SLH-DSA-SHA2-192s", "kid": kid, "sig": b64(bytes.Repeat([]byte{0x19}, 16224))},
	})
	return list
}

// withMember returns the JSON object obj with member name set to value.
func withMember(t *testing.T, obj []byte, name string, value []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(obj, &m); err != nil {
		t.Fatal(err)
	}
	m[name] = value
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// member walks raw JSON objects along path.
func member(t *testing.T, raw []byte, path ...string) []byte {
	t.Helper()
	for _, p := range path {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		raw = m[p]
	}
	return raw
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}
