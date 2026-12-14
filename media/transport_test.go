package media

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicTransportRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("reached")) })) // listens on 127.0.0.1
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := PublicTransport().RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("dialed a loopback server")
	}
	if !strings.Contains(err.Error(), "address is not public") {
		t.Fatalf("err = %v", err)
	}
}

// Every non-public range is refused at connect time, after name resolution:
// private, link-local (cloud metadata), loopback, unspecified and the IPv6
// equivalents.
func TestPublicTransportRefusesNonPublicAddresses(t *testing.T) {
	for _, host := range []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "127.0.0.1", "0.0.0.0", "[::1]", "[fd00::1]", "[fe80::1]", "[::ffff:10.0.0.1]"} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+host+":81/", nil)
		resp, err := PublicTransport().RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s: dialed", host)
			continue
		}
		if !strings.Contains(err.Error(), "address is not public") {
			t.Errorf("%s: err = %v", host, err)
		}
	}
}
