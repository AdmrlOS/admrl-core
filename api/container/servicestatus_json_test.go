package container

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A stopped service has no start time: its JSON must not claim year 1.
func TestServiceStatusJSONOmitsZeroTimes(t *testing.T) {
	code := 0
	b, err := json.Marshal(ServiceStatus{Name: "job", State: "STOPPED", ExitCode: &code, Health: &ServiceHealth{Status: "healthy"}})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(s, "startedAt") || strings.Contains(s, "checkedAt") || strings.Contains(s, "0001-01-01") {
		t.Fatalf("zero times in JSON: %s", s)
	}
	at := time.Date(2026, 12, 16, 1, 38, 7, 0, time.UTC)
	b, _ = json.Marshal(ServiceStatus{Name: "web", StartedAt: at})
	var back ServiceStatus
	if err := json.Unmarshal(b, &back); err != nil || !back.StartedAt.Equal(at) {
		t.Fatalf("round trip: %s -> %+v %v", b, back, err)
	}
}
