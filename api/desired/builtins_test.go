package desired

import (
	"reflect"
	"strings"
	"testing"
)

func values(l []ListEntry) []string {
	var out []string
	for _, e := range l {
		out = append(out, e.Value)
	}
	return out
}

func sources(l []ListEntry) string {
	var b strings.Builder
	for _, e := range l {
		b.WriteString(e.Source[:1])
	}
	return b.String()
}

func TestBuiltinValuesUnchanged(t *testing.T) {
	if !reflect.DeepEqual(BuiltinNTPPools, []string{"time.cloudflare.com", "time.google.com", "time.aws.com"}) ||
		!reflect.DeepEqual(BuiltinProbeTargets, []string{"1.1.1.2:80", "9.9.9.9:443"}) ||
		!reflect.DeepEqual(BuiltinTimeSources, []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204"}) ||
		!reflect.DeepEqual(BuiltinDNS, []string{"9.9.9.9:53", "1.1.1.2:53"}) ||
		!reflect.DeepEqual(BuiltinDNSv6, []string{"[2620:fe::fe]:53", "[2606:4700:4700::1112]:53"}) {
		t.Fatal("built-in lists changed")
	}
}

// Expected values are what admiral-init internal/policy (NTPSources,
// ProbeTargets, TimeSources, DNSServers) and netclient.defaultFallbackDNS
// produced before the lists moved here.
func TestEffectiveLists(t *testing.T) {
	cases := []struct {
		name                     string
		e                        Effective
		host                     string
		ipv6                     bool
		ntp, probe, dns, ts      []string
		ntpSrc, probeSrc, dnsSrc string
	}{
		{
			name: "empty", host: "api.admrl.co",
			ntp:    []string{"time.cloudflare.com", "time.google.com", "time.aws.com"},
			probe:  []string{"api.admrl.co:443", "1.1.1.2:80", "9.9.9.9:443"},
			dns:    []string{"9.9.9.9:53", "1.1.1.2:53"},
			ts:     []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204", "http://api.admrl.co/"},
			ntpSrc: "bbb", probeSrc: "dbb", dnsSrc: "bb",
		},
		{
			name: "customer plus ipv6", host: "api.admrl.co", ipv6: true,
			e: Effective{
				NTPServers:   []string{"ntp.example.com"},
				ProbeTargets: []string{"10.0.0.1:443"},
				DNSServers:   []string{"10.0.0.53", "192.168.1.1:5353"},
			},
			ntp:    []string{"ntp.example.com", "time.cloudflare.com", "time.google.com", "time.aws.com"},
			probe:  []string{"api.admrl.co:443", "10.0.0.1:443", "1.1.1.2:80", "9.9.9.9:443"},
			dns:    []string{"10.0.0.53:53", "192.168.1.1:5353", "9.9.9.9:53", "1.1.1.2:53", "[2620:fe::fe]:53", "[2606:4700:4700::1112]:53"},
			ts:     []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204", "http://api.admrl.co/"},
			ntpSrc: "cbbb", probeSrc: "dcbb", dnsSrc: "ccbbdd",
		},
		{
			name: "customer duplicates builtins, case differences", host: "API.Example.COM",
			e: Effective{
				NTPServers:   []string{"TIME.Google.com", "time.google.com", "a.example.com", "A.EXAMPLE.com"},
				ProbeTargets: []string{"9.9.9.9:443", "API.example.com:443", "1.1.1.2:80"},
				DNSServers:   []string{"9.9.9.9", "1.1.1.2:53", "[2620:fe::fe]:53"},
			},
			ipv6:   true,
			ntp:    []string{"TIME.Google.com", "a.example.com", "time.cloudflare.com", "time.aws.com"},
			probe:  []string{"API.Example.COM:443", "9.9.9.9:443", "1.1.1.2:80"},
			dns:    []string{"9.9.9.9:53", "1.1.1.2:53", "[2620:fe::fe]:53", "[2606:4700:4700::1112]:53"},
			ts:     []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204", "http://API.Example.COM/"},
			ntpSrc: "ccbb", probeSrc: "dcc", dnsSrc: "cccd",
		},
		{
			name: "invalid ntp host dropped, blanks dropped", host: "api.admrl.co",
			e: Effective{
				NTPServers: []string{"bad host", "", "  ", "ok.example.com"},
				DNSServers: []string{" ", "10.1.1.1"},
			},
			ntp:    []string{"ok.example.com", "time.cloudflare.com", "time.google.com", "time.aws.com"},
			probe:  []string{"api.admrl.co:443", "1.1.1.2:80", "9.9.9.9:443"},
			dns:    []string{"10.1.1.1:53", "9.9.9.9:53", "1.1.1.2:53"},
			ts:     []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204", "http://api.admrl.co/"},
			ntpSrc: "cbbb", probeSrc: "dbb", dnsSrc: "cbb",
		},
		{
			name: "custom api host with ipv6 literal", host: "10.0.0.5",
			ntp:    []string{"time.cloudflare.com", "time.google.com", "time.aws.com"},
			probe:  []string{"10.0.0.5:443", "1.1.1.2:80", "9.9.9.9:443"},
			dns:    []string{"9.9.9.9:53", "1.1.1.2:53"},
			ts:     []string{"http://1.1.1.1", "http://1.0.0.1", "http://clients3.google.com/generate_204", "http://10.0.0.5/"},
			ntpSrc: "bbb", probeSrc: "dbb", dnsSrc: "bb",
		},
	}
	for _, c := range cases {
		l := EffectiveLists(c.e, c.host, c.ipv6)
		if !reflect.DeepEqual(values(l.NTPServers), c.ntp) || sources(l.NTPServers) != c.ntpSrc {
			t.Errorf("%s ntp: %v %s", c.name, values(l.NTPServers), sources(l.NTPServers))
		}
		if !reflect.DeepEqual(values(l.ProbeTargets), c.probe) || sources(l.ProbeTargets) != c.probeSrc {
			t.Errorf("%s probe: %v %s", c.name, values(l.ProbeTargets), sources(l.ProbeTargets))
		}
		if !reflect.DeepEqual(values(l.DNSServers), c.dns) || sources(l.DNSServers) != c.dnsSrc {
			t.Errorf("%s dns: %v %s", c.name, values(l.DNSServers), sources(l.DNSServers))
		}
		if !reflect.DeepEqual(values(l.TimeSources), c.ts) {
			t.Errorf("%s time: %v", c.name, values(l.TimeSources))
		}
		if last := l.TimeSources[len(l.TimeSources)-1]; last.Source != ListDevice {
			t.Errorf("%s: api time source must be tagged device: %+v", c.name, last)
		}
	}
}

func TestEffectiveListsNoSharedBackingArrays(t *testing.T) {
	l := EffectiveLists(Effective{}, "h", false)
	l.NTPServers[0].Value = "x"
	if BuiltinNTPPools[0] != "time.cloudflare.com" || EffectiveLists(Effective{}, "h", false).NTPServers[0].Value != "time.cloudflare.com" {
		t.Fatal("EffectiveLists must not alias the built-ins")
	}
}

func TestHostnameFromName(t *testing.T) {
	long := strings.Repeat("a", 60)
	for in, want := range map[string]string{
		"":                             "",
		"unknown":                      "",
		"  Unknown ":                   "",
		"Kiosk 01":                     "kiosk-01",
		"  --Front_Door!!  ":           "front-door",
		"a   b":                        "a-b",
		"UPPER.case":                   "upper-case",
		"caf\u00e9":                    "caf",
		"\u00e9\u00e9":                 "",
		"!!!":                          "",
		"x-y":                          "x-y",
		long:                           strings.Repeat("a", 54),
		strings.Repeat("a", 53) + " b": strings.Repeat("a", 53),
	} {
		if got := HostnameFromName(in); got != want {
			t.Errorf("HostnameFromName(%q) = %q want %q", in, got, want)
		}
	}
}
