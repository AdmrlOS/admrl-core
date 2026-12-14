package board_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media/board"
	"github.com/qdynamicsco/admrl-core/media/boardsdk/boardsdktest"
)

func TestOfflineRecordExactFullWire(t *testing.T) {
	b, _ := dispatchAssembly(t)
	before, _ := json.Marshal(b)
	record, err := board.ArtifactRecordJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Artifact                 *updates.BoardArtifact
		AgentVersion, LegacyName string
	}
	if err := json.Unmarshal(record, &got); err != nil {
		t.Fatal(err)
	}
	if got.Artifact == nil || got.AgentVersion != "" || got.LegacyName != "" {
		t.Fatal("incomplete BoardInstall wire")
	}
	a := *b
	sig := *b.BootSignature
	a.BootSignature = &sig
	a.URL = "https://offline.invalid/board.dtb"
	sig.URL = "https://offline.invalid/board.dtb.sig"
	wantArtifact, _ := json.Marshal(&a)
	want := append([]byte(`{"Artifact":`), wantArtifact...)
	want = append(want, []byte(`,"AgentVersion":"","LegacyName":""}`)...)
	if !bytes.Equal(record, want) {
		t.Fatalf("record wire mismatch\ngot %s\nwant %s", record, want)
	}
	if !ed25519.Verify(loadV2Vector(t).Priv(t).Public().(ed25519.PublicKey), got.Artifact.Statement(), got.Artifact.Signature) {
		t.Fatal("offline application signature lost")
	}
	after, _ := json.Marshal(b)
	if !bytes.Equal(before, after) {
		t.Fatal("record sanitization mutated artifact")
	}
	if bytes.Contains(record, []byte("fixtures.invalid")) {
		t.Fatal("transport URLs persisted")
	}
}

func TestArtifactRecordRefusals(t *testing.T) {
	b, _ := dispatchAssembly(t)
	if _, err := board.ArtifactRecordJSON(nil); err == nil {
		t.Error("nil artifact")
	}
	v1 := loadVector(t).Artifact
	if _, err := board.ArtifactRecordJSON(&v1); err == nil {
		t.Error("v1 artifact (no boot signature)")
	}
	bad := *b
	bad.SHA256 = "ABC"
	if _, err := board.ArtifactRecordJSON(&bad); err == nil {
		t.Error("invalid artifact")
	}
}

// The record leaves the dispatch tuple and the loader statement out: the
// statement's two files sit in the slot themselves, and every record on
// media written so far carries none.
func TestArtifactRecordOmitsDispatchAndLoaderStatement(t *testing.T) {
	b, in := dispatchAssembly(t)
	plain, err := board.ArtifactRecordJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	with := *b
	with.LoaderStatement = testStatementDescriptor("https://blobs.test", testStatementBytes, testSignaturesBytes)
	tuple := in.Dispatch.A.Tuple
	with.Dispatch = &tuple
	got, err := board.ArtifactRecordJSON(&with)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, got) || strings.Contains(string(got), "loader_statement") || strings.Contains(string(got), `"dispatch"`) {
		t.Fatalf("record differs:\n%s\n%s", plain, got)
	}
	if with.LoaderStatement == nil || with.Dispatch == nil {
		t.Fatal("record mutated the artifact")
	}
}

func TestDispatchStatementExact(t *testing.T) {
	b, _ := dispatchAssembly(t)
	v := loadV2Vector(t)
	selector, _ := board.SelectorBytes("board.dtb")
	tuple := boardsdktest.DispatchTuple(t, v, b, selector, []byte("sig"))
	want := fmt.Sprintf("admiral-board-dispatch/v1\nboard=%s\nrevision=%d\ntarget=%s\nversion=%s\nbase_release=%s\npath=board.dtb\ndtb=%s\ndtb_size=%d\ndtb_sig=%s\ndtb_sig_size=%d\nselector=%s\nselector_size=30\nselector_sig=%s\nselector_sig_size=3\n", b.BoardID, b.Revision, b.BaseTarget, b.BaseVersion, b.BaseRelease, b.SHA256, b.Size, b.BootSignature.SHA256, b.BootSignature.Size, hashBoard(selector), hashBoard([]byte("sig")))
	if string(tuple.Statement()) != want {
		t.Fatalf("statement drift\ngot %s\nwant %s", tuple.Statement(), want)
	}
	tuple.Selector.URL = "https://other.invalid/presigned?secret=x"
	tuple.KeyID = "alias"
	if string(tuple.Statement()) != want {
		t.Fatal("URL/key alias entered signed statement")
	}
}

func TestDispatchClosedJSON(t *testing.T) {
	b, _ := dispatchAssembly(t)
	selector, _ := board.SelectorBytes("board.dtb")
	tuple := boardsdktest.DispatchTuple(t, loadV2Vector(t), b, selector, []byte("sig"))
	raw, _ := json.Marshal(updates.BoardDispatch{A: tuple, B: tuple})
	var good updates.BoardDispatch
	if err := json.Unmarshal(raw, &good); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"missing b": []byte(`{"a":{}}`), "null a": bytes.Replace(raw, []byte(`"a":`), []byte(`"a":null,"c":`), 1),
		"unknown slot": bytes.Replace(raw, []byte(`"a":`), []byte(`"c":`), 1), "case slot": bytes.Replace(raw, []byte(`"a":`), []byte(`"A":`), 1),
		"duplicate slot":  append(append([]byte(`{"a":{},`), raw[1:]...), []byte{}...),
		"unknown tuple":   bytes.Replace(raw, []byte(`"board_id":`), []byte(`"extra":1,"board_id":`), 1),
		"case tuple":      bytes.Replace(raw, []byte(`"board_id":`), []byte(`"Board_ID":`), 1),
		"duplicate tuple": bytes.Replace(raw, []byte(`"revision":`), []byte(`"revision":1,"revision":`), 1),
		"case blob":       bytes.Replace(raw, []byte(`"url":`), []byte(`"URL":`), 1),
		"duplicate blob":  bytes.Replace(raw, []byte(`"size":`), []byte(`"size":1,"size":`), 1),
		"missing blob":    bytes.Replace(raw, []byte(`"selector":{`), []byte(`"selector":{},"other":{`), 1),
		"null signature":  bytes.Replace(raw, []byte(`"signature":`), []byte(`"signature":null,"other":`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			var d updates.BoardDispatch
			if err := json.Unmarshal(data, &d); err == nil {
				t.Fatal("non-exact dispatch accepted")
			}
		})
	}
}

func TestDispatchEveryBindingAndBounds(t *testing.T) {
	b, _ := dispatchAssembly(t)
	v := loadV2Vector(t)
	selector, _ := board.SelectorBytes("board.dtb")
	tuple := boardsdktest.DispatchTuple(t, v, b, selector, []byte("sig"))
	keys, _ := board.ParseKeys(v.KeyConfig())
	if err := board.VerifyDispatchTuple(&tuple, b, keys); err != nil {
		t.Fatal(err)
	}
	if err := board.BindDispatchTuple(&tuple, b); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*updates.BoardDispatchTuple){
		"board": func(d *updates.BoardDispatchTuple) { d.BoardID = "other" }, "revision": func(d *updates.BoardDispatchTuple) { d.Revision++ }, "target": func(d *updates.BoardDispatchTuple) { d.BaseTarget = "other" }, "version": func(d *updates.BoardDispatchTuple) { d.BaseVersion = "other" }, "release": func(d *updates.BoardDispatchTuple) { d.BaseRelease = "other" }, "path": func(d *updates.BoardDispatchTuple) { d.RelativeDTBPath = "boot/board.dtb" }, "dtb hash": func(d *updates.BoardDispatchTuple) { d.DTBSHA256 = strings.Repeat("a", 64) }, "dtb size": func(d *updates.BoardDispatchTuple) { d.DTBSize++ }, "sig hash": func(d *updates.BoardDispatchTuple) { d.DTBSignatureSHA256 = strings.Repeat("a", 64) }, "sig size": func(d *updates.BoardDispatchTuple) { d.DTBSignatureSize++ }, "selector 256": func(d *updates.BoardDispatchTuple) { d.Selector.Size = 256 }, "selector 0": func(d *updates.BoardDispatchTuple) { d.Selector.Size = 0 }, "sig 65537": func(d *updates.BoardDispatchTuple) { d.SelectorSignature.Size = 65537 }, "sig 0": func(d *updates.BoardDispatchTuple) { d.SelectorSignature.Size = 0 }, "hash uppercase": func(d *updates.BoardDispatchTuple) { d.Selector.SHA256 = strings.Repeat("A", 64) }, "url http": func(d *updates.BoardDispatchTuple) { d.Selector.URL = "http://bad.invalid/x" }, "url credentials": func(d *updates.BoardDispatchTuple) { d.SelectorSignature.URL = "https://user@bad.invalid/x" }, "url fragment": func(d *updates.BoardDispatchTuple) { d.Selector.URL += "#" }, "unknown key": func(d *updates.BoardDispatchTuple) { d.KeyID = "unknown" }, "unsigned selector": func(d *updates.BoardDispatchTuple) { d.Selector.SHA256 = strings.Repeat("b", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			d := tuple
			mutate(&d)
			if err := board.VerifyDispatchTuple(&d, b, keys); err == nil {
				t.Fatal("invalid tuple accepted")
			}
		})
	}
	// Scope rule (S5): the keys are known and the signatures valid, so only
	// KeyInScope can refuse these.
	t.Run("custom kid on release board", func(t *testing.T) {
		scoped := map[string]ed25519.PublicKey{b.KeyID: keys[b.KeyID], "board-custom-" + b.KeyID: keys[b.KeyID]}
		d := tuple
		d.KeyID = "board-custom-" + b.KeyID
		d.Signature = ed25519.Sign(v.Priv(t), d.Statement())
		if err := board.VerifyDispatchTuple(&d, b, scoped); err == nil || !strings.Contains(err.Error(), "scope") {
			t.Fatalf("custom kid verified a release board: %v", err)
		}
	})
	t.Run("release kid on custom board", func(t *testing.T) {
		c := *b
		c.BoardID = boardsdktest.BoardID
		c.Signature = ed25519.Sign(v.Priv(t), c.Statement())
		d := boardsdktest.DispatchTuple(t, v, &c, selector, []byte("sig"))
		if err := board.VerifyDispatchTuple(&d, &c, keys); err == nil || !strings.Contains(err.Error(), "scope") {
			t.Fatalf("release kid verified a c- board: %v", err)
		}
	})
	for _, path := range []string{"../board.dtb", "boot/../board.dtb", "/board.dtb", "a..b.dtb", "boot/boot/a.dtb", "a.dtb\n", "(a).dtb", "a?.dtb", "a.DTB", "a\\b.dtb", "-a.dtb"} {
		if _, err := board.SelectorBytes(path); err == nil {
			t.Fatalf("BSP grammar accepted %q", path)
		}
	}
	for _, path := range []string{"board.dtb", "boot/a_b-1.dtb", "A.dtb"} {
		if _, err := board.SelectorBytes(path); err != nil {
			t.Fatalf("BSP grammar rejected %q", path)
		}
	}
}

func TestBindDispatchTupleRefusals(t *testing.T) {
	b, in := dispatchAssembly(t)
	tuple := in.Dispatch.A.Tuple
	if err := board.BindDispatchTuple(nil, b); err == nil {
		t.Error("nil tuple")
	}
	if err := board.BindDispatchTuple(&tuple, nil); err == nil {
		t.Error("nil artifact")
	}
	v1 := loadVector(t).Artifact
	if err := board.BindDispatchTuple(&tuple, &v1); err == nil {
		t.Error("artifact without boot signature")
	}
}

func TestVerifyDispatchMetadata(t *testing.T) {
	b, in := dispatchAssembly(t)
	keys := loadV2Vector(t).KeyConfig()
	dispatch := &updates.BoardDispatch{A: in.Dispatch.A.Tuple, B: in.Dispatch.B.Tuple}
	if err := board.VerifyDispatchMetadata(dispatch, b, keys); err != nil {
		t.Fatal(err)
	}
	if err := board.VerifyDispatchMetadata(nil, b, keys); err == nil {
		t.Error("missing dispatch accepted")
	}
	if err := board.VerifyDispatchMetadata(dispatch, b, "not a key list"); err == nil || err.Error() != "invalid board signing key list" {
		t.Errorf("bad key list: %v", err)
	}
	// Slot B is checked as slot A is.
	bad := *dispatch
	bad.B.Signature = make([]byte, ed25519.SignatureSize)
	if err := board.VerifyDispatchMetadata(&bad, b, keys); err == nil || !strings.Contains(err.Error(), "dispatch application signature") {
		t.Errorf("slot B unsigned: %v", err)
	}
}

func TestDispatchRecordExactAndNoMutation(t *testing.T) {
	b, in := dispatchAssembly(t)
	tuple := in.Dispatch.A.Tuple
	before, _ := json.Marshal(tuple)
	raw, err := board.DispatchRecordJSON(tuple)
	if err != nil {
		t.Fatal(err)
	}
	want := tuple
	want.Selector.URL = "https://offline.invalid/admrl-dtb.path"
	want.SelectorSignature.URL = "https://offline.invalid/admrl-dtb.path.sig"
	expected, _ := json.Marshal(want)
	if !bytes.Equal(raw, expected) {
		t.Fatal("not exact sanitized full signed tuple")
	}
	after, _ := json.Marshal(tuple)
	if !bytes.Equal(before, after) {
		t.Fatal("mutated claim tuple")
	}
	var stored updates.BoardDispatchTuple
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	keys, _ := board.ParseKeys(loadV2Vector(t).KeyConfig())
	if err := board.VerifyDispatchTuple(&stored, b, keys); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	json.Unmarshal(raw, &fields)
	for _, signature := range []json.RawMessage{json.RawMessage(`[1,2,3]`), json.RawMessage(`"AA=="`), json.RawMessage(`"not-base64"`)} {
		fields["signature"] = signature
		bad, _ := json.Marshal(fields)
		if err := json.Unmarshal(bad, &stored); err == nil {
			t.Fatal("non-base64-64 signature accepted")
		}
	}
}

func TestDispatchRecordOversize(t *testing.T) {
	_, in := dispatchAssembly(t)
	tuple := in.Dispatch.A.Tuple
	tuple.Signatures = nil
	tuple.BoardID = strings.Repeat("x", 40000)
	if _, err := board.DispatchRecordJSON(tuple); err == nil || !strings.Contains(err.Error(), "oversize") {
		t.Fatalf("oversize record: %v", err)
	}
}

// requestLog is a TLS server for blobs that records every request path and
// can fail a request by its position.
type requestLog struct {
	*httptest.Server
	mu     sync.Mutex
	paths  []string
	failAt int // 1-based request number answered 500; 0 none
}

func newRequestLog(t *testing.T, blobs map[string][]byte) *requestLog {
	t.Helper()
	l := &requestLog{}
	l.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.paths = append(l.paths, r.URL.Path)
		n := len(l.paths)
		b, ok := blobs[r.URL.Path]
		fail := l.failAt == n
		l.mu.Unlock()
		switch {
		case fail:
			w.WriteHeader(500)
		case ok:
			w.Write(b)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(l.Close)
	return l
}

func (l *requestLog) requests() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.paths...)
}

// servedDispatch is a verified artifact whose dispatch tuple names the two
// selector files served by the returned server.
func servedDispatch(t *testing.T, selector, selectorSig []byte) (*updates.BoardArtifact, *updates.BoardDispatch, *requestLog, string) {
	t.Helper()
	v := loadV2Vector(t)
	srv := newRequestLog(t, map[string][]byte{"/selector": selector, "/selector.sig": selectorSig})
	b, _ := dispatchAssembly(t)
	tuple := boardsdktest.DispatchTuple(t, v, b, selector, selectorSig)
	tuple.Selector.URL, tuple.SelectorSignature.URL = srv.URL+"/selector", srv.URL+"/selector.sig"
	tuple.Signature = ed25519.Sign(v.Priv(t), tuple.Statement())
	return b, &updates.BoardDispatch{A: tuple, B: tuple}, srv, v.KeyConfig()
}

func TestVerifiedDispatchFiles(t *testing.T) {
	ctx := context.Background()
	selector, _ := board.SelectorBytes(updates.BoardFile)
	sig := []byte("TEST selector signature bytes")
	t.Run("both slots downloaded by their signed hashes", func(t *testing.T) {
		b, dispatch, srv, keys := servedDispatch(t, selector, sig)
		dir := t.TempDir()
		got, err := board.VerifiedDispatchFiles(ctx, srv.Client(), dir, dispatch, b, b.BaseTarget, b.BaseRelease, keys)
		if err != nil {
			t.Fatal(err)
		}
		if reqs := strings.Join(srv.requests(), ","); reqs != "/selector,/selector.sig,/selector,/selector.sig" {
			t.Fatalf("requests %q", reqs)
		}
		for name, slot := range map[string]board.VerifiedDispatchSlot{"a": got.A, "b": got.B} {
			s, err1 := board.BoundedRegular(slot.Selector, board.SelectorLimit)
			g, err2 := board.BoundedRegular(slot.Signature, 1<<16)
			if err1 != nil || err2 != nil || !bytes.Equal(s, selector) || !bytes.Equal(g, sig) {
				t.Errorf("slot %s: %v %v", name, err1, err2)
			}
			if slot.Tuple.KeyID != dispatch.A.KeyID || !bytes.Equal(slot.Tuple.Signature, dispatch.A.Signature) {
				t.Errorf("slot %s tuple differs", name)
			}
		}
	})
	t.Run("any failed download removes every download", func(t *testing.T) {
		for failAt := 1; failAt <= 4; failAt++ {
			b, dispatch, srv, keys := servedDispatch(t, selector, sig)
			srv.failAt = failAt
			dir := t.TempDir()
			got, err := board.VerifiedDispatchFiles(ctx, srv.Client(), dir, dispatch, b, b.BaseTarget, b.BaseRelease, keys)
			if err == nil || got != nil {
				t.Fatalf("request %d failed but got %v %v", failAt, got, err)
			}
			emptyDir(t, dir)
		}
	})
	t.Run("selector bytes must be the signed path", func(t *testing.T) {
		other := []byte("admiral-dtb-path/v1\nother.dtb\n")
		b, dispatch, srv, keys := servedDispatch(t, other, sig)
		dir := t.TempDir()
		got, err := board.VerifiedDispatchFiles(ctx, srv.Client(), dir, dispatch, b, b.BaseTarget, b.BaseRelease, keys)
		if err == nil || got != nil || !strings.Contains(err.Error(), "selector bytes do not match signed path") {
			t.Fatalf("%v %v", got, err)
		}
		emptyDir(t, dir)
	})
	t.Run("refused before anything is fetched", func(t *testing.T) {
		for name, edit := range map[string]func(*updates.BoardArtifact, *updates.BoardDispatch, *string, *string){
			"no dispatch":   func(_ *updates.BoardArtifact, d *updates.BoardDispatch, _, _ *string) { *d = updates.BoardDispatch{} },
			"wrong target":  func(_ *updates.BoardArtifact, _ *updates.BoardDispatch, target, _ *string) { *target = "other" },
			"wrong release": func(_ *updates.BoardArtifact, _ *updates.BoardDispatch, _, release *string) { *release = "other" },
			"unsigned slot B": func(_ *updates.BoardArtifact, d *updates.BoardDispatch, _, _ *string) {
				d.B.Signature = make([]byte, 64)
			},
			"unknown key list": nil,
		} {
			b, dispatch, srv, keys := servedDispatch(t, selector, sig)
			target, release := b.BaseTarget, b.BaseRelease
			if edit != nil {
				edit(b, dispatch, &target, &release)
			} else {
				keys = "other=" + strings.Repeat("A", 43) + "="
			}
			d := dispatch
			if name == "no dispatch" {
				d = nil
			}
			if got, err := board.VerifiedDispatchFiles(ctx, srv.Client(), t.TempDir(), d, b, target, release, keys); err == nil || got != nil {
				t.Errorf("%s: accepted", name)
			}
			if n := len(srv.requests()); n != 0 {
				t.Errorf("%s: %d requests before verification finished", name, n)
			}
		}
	})
}
