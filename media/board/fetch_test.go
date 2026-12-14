package board_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media/board"
)

func TestHTTPClient(t *testing.T) {
	// The 2 minute default applies when the caller's client sets no timeout, and the caller's is untouched.
	orig := &http.Client{}
	if got := board.HTTPClient(orig); got.Timeout != 2*time.Minute || orig.Timeout != 0 {
		t.Fatalf("default timeout %v (caller's %v), want 2m0s and untouched", got.Timeout, orig.Timeout)
	}
	if got := board.HTTPClient(nil); got.Timeout != 2*time.Minute {
		t.Fatalf("nil client timeout %v", got.Timeout)
	}
	// A timeout the caller set wins.
	if got := board.HTTPClient(&http.Client{Timeout: 5 * time.Second}); got.Timeout != 5*time.Second {
		t.Fatalf("caller timeout overridden: %v", got.Timeout)
	}
	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	via := func(n int) []*http.Request { return make([]*http.Request, n) }
	var called int
	custom := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { called++; return nil }}
	c := board.HTTPClient(custom)
	for name, tc := range map[string]struct {
		url  string
		hops int
		want string
	}{
		"http":               {"http://cdn.example/board.dtb", 1, "insecure"},
		"userinfo":           {"https://user:pass@cdn.example/board.dtb", 1, "insecure"},
		"username only":      {"https://user@cdn.example/board.dtb", 1, "insecure"},
		"hop limit":          {"https://cdn.example/board.dtb", 10, "too many"},
		"hop limit and http": {"http://cdn.example/board.dtb", 10, "too many"},
	} {
		called = 0
		err := c.CheckRedirect(req(tc.url), via(tc.hops))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if called != 0 {
			t.Errorf("%s: the caller's CheckRedirect ran before the board policy refused", name)
		}
	}
	// An accepted hop reaches the caller's CheckRedirect; with none, 9 hops are fine.
	called = 0
	if err := c.CheckRedirect(req("https://cdn.example/board.dtb"), via(9)); err != nil || called != 1 {
		t.Errorf("accepted hop: %v (caller ran %d times)", err, called)
	}
	if err := board.HTTPClient(&http.Client{}).CheckRedirect(req("https://cdn.example/board.dtb"), via(9)); err != nil {
		t.Errorf("9 hops: %v", err)
	}
}

func TestDownloadBothBlobsRawBounded(t *testing.T) {
	for _, max := range []int64{updates.MaxBoardDTBSize, updates.MaxBoardBootSignatureSize} {
		t.Run(fmt.Sprint(max), func(t *testing.T) {
			body := &countReader{remaining: 64 << 20}
			client := &http.Client{Transport: roundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Accept-Encoding") != "identity" {
					t.Fatal("raw encoding not requested")
				}
				return &http.Response{StatusCode: 200, Body: body, ContentLength: -1, Header: make(http.Header)}, nil
			})}
			cache := t.TempDir()
			if _, err := board.Download(context.Background(), client, cache, "https://blobs.test/x", strings.Repeat("0", 64), max, max); err == nil {
				t.Fatal("oversize accepted")
			}
			if body.read != max+1 {
				t.Fatalf("read %d want %d", body.read, max+1)
			}
			emptyDir(t, cache)
		})
	}
	for _, raw := range []string{"http://blobs.test/x", "https://user@blobs.test/x", "https://blobs.test/x#fragment"} {
		if _, err := board.Download(context.Background(), nil, t.TempDir(), raw, hashBoard([]byte("x")), 1, 4); err == nil {
			t.Fatal("insecure URL accepted")
		}
	}
	for _, encoding := range []string{"gzip", "br"} {
		client := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("x")), ContentLength: 1, Header: http.Header{"Content-Encoding": []string{encoding}}}, nil
		})}
		if _, err := board.Download(context.Background(), client, t.TempDir(), "https://blobs.test/x", hashBoard([]byte("x")), 1, 4); err == nil {
			t.Fatal("transformed bytes accepted")
		}
	}
}

func TestDownloadVerifiesSizeAndHash(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blob" {
			w.Write([]byte("blob bytes"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	good := []byte("blob bytes")
	dir := t.TempDir()
	path, err := board.Download(context.Background(), srv.Client(), dir, srv.URL+"/blob", hashBoard(good), int64(len(good)), 64)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(good) {
		t.Fatalf("%q %v", got, err)
	}
	for name, tc := range map[string]struct {
		path, hash string
		size       int64
	}{
		"hash":        {"/blob", hashBoard([]byte("other")), int64(len(good))},
		"size":        {"/blob", hashBoard(good), int64(len(good)) + 1},
		"not found":   {"/missing", hashBoard(good), int64(len(good))},
		"upper hash":  {"/blob", strings.ToUpper(hashBoard(good)), int64(len(good))},
		"zero size":   {"/blob", hashBoard(good), 0},
		"over bound":  {"/blob", hashBoard(good), 65},
		"short hash":  {"/blob", "abc", int64(len(good))},
		"empty hash":  {"/blob", "", int64(len(good))},
		"hash length": {"/blob", hashBoard(good) + "00", int64(len(good))},
	} {
		d := t.TempDir()
		if p, err := board.Download(context.Background(), srv.Client(), d, srv.URL+tc.path, tc.hash, tc.size, 64); err == nil {
			t.Errorf("%s: accepted %s", name, p)
		}
		emptyDir(t, d)
	}
}

func TestSelectorRawBounded255(t *testing.T) {
	body := &countReader{remaining: 65536}
	client := &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: -1, Body: body, Header: make(http.Header)}, nil
	})}
	cache := t.TempDir()
	if _, err := board.Download(context.Background(), client, cache, "https://fixtures.invalid/selector", strings.Repeat("a", 64), 255, 255); err == nil {
		t.Fatal("oversized selector accepted")
	}
	if body.read != 256 {
		t.Fatalf("read %d bytes; expected bound+1", body.read)
	}
	emptyDir(t, cache)
}

func TestBoundedRegular(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	os.WriteFile(ok, []byte("1234"), 0o600)
	if got, err := board.BoundedRegular(ok, 4); err != nil || string(got) != "1234" {
		t.Fatalf("%q %v", got, err)
	}
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(ok, link)
	for name, p := range map[string]string{"empty": empty, "symlink": link, "directory": dir, "missing": filepath.Join(dir, "nope")} {
		if _, err := board.BoundedRegular(p, 4); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := board.BoundedRegular(ok, 3); err == nil {
		t.Error("oversize accepted")
	}
}
