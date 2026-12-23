package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const campus = `# The campus.
root core-1 00:00:5e:00:53:02   # core-2 by its MAC
device core-* acc-* rtr-1
device ap-*
edge acc-1 Gi1/0/1-24 GigabitEthernet1/0/3* Te1/1/4
stp-version rstp
max-changes 6
`

func load(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Load(strings.NewReader(s), "campus.policy")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := load(t, campus)
	want := &Policy{
		Source:     "campus.policy",
		Roots:      []string{"core-1", "00:00:5e:00:53:02"},
		Devices:    []string{"core-*", "acc-*", "rtr-1", "ap-*"},
		Edges:      []Edge{{Device: "acc-1", Ports: []string{"Gi1/0/1-24", "GigabitEthernet1/0/3*", "Te1/1/4"}}},
		Version:    "rstp",
		MaxChanges: 6,
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("\n got %+v\nwant %+v", p, want)
	}
	if l := p.Limits(); l.MaxChanges != 6 || l.Version != "rstp" {
		t.Fatalf("%+v", l)
	}
	var nilp *Policy
	if l := nilp.Limits(); l.MaxChanges != DefaultMaxChanges || l.Version != "" {
		t.Fatalf("%+v", l)
	}
	if l := load(t, "root x\n").Limits(); l.MaxChanges != DefaultMaxChanges {
		t.Fatalf("%+v", l)
	}
}

func TestMatching(t *testing.T) {
	p := load(t, campus)
	cases := []struct {
		names []string
		root  bool
		known bool
	}{
		{[]string{"core-1"}, true, true},
		{[]string{"CORE-1.example.net", "core-1"}, true, true},
		{[]string{"core-2", "00-00-5E-00-53-02"}, true, true},
		{[]string{"core-3"}, false, true},
		{[]string{"acc-9"}, false, true},
		{[]string{"00:00:5e:00:53:99"}, false, false},
		{[]string{"prn-3f"}, false, false},
		{nil, false, false},
	}
	for _, c := range cases {
		if p.RootAllowed(c.names) != c.root || p.Known(c.names) != c.known {
			t.Errorf("%v: root %v known %v", c.names, p.RootAllowed(c.names), p.Known(c.names))
		}
	}
	var nilp *Policy
	if !nilp.RootAllowed(nil) || !nilp.Known(nil) || nilp.HasRoots() || nilp.HasDevices() || nilp.IsEdge([]string{"a"}, "b") {
		t.Fatal("a nil policy allows everything")
	}
	if !p.HasRoots() || !p.HasDevices() {
		t.Fatal("has")
	}
	empty := load(t, "")
	if !empty.RootAllowed([]string{"x"}) || !empty.Known([]string{"x"}) {
		t.Fatal("an empty policy allows everything")
	}
}

func TestEdges(t *testing.T) {
	p := load(t, campus)
	cases := map[string]bool{
		"Gi1/0/1-24":              true,
		"GigabitEthernet1/0/1-24": true,
		"Gi1/0/31":                true,
		"gi1/0/3":                 true,
		"TenGigabitEthernet1/1/4": true,
		"Te1/1/5":                 false,
		"Gi1/0/1":                 false,
		"":                        false,
	}
	for port, want := range cases {
		if p.IsEdge([]string{"acc-1"}, port) != want {
			t.Errorf("%q: %v", port, !want)
		}
	}
	if p.IsEdge([]string{"acc-2"}, "Gi1/0/31") {
		t.Fatal("another device")
	}
}

func TestPortKey(t *testing.T) {
	cases := map[string]string{
		"GigabitEthernet1/0/5":  "gi1/0/5",
		"Gi1/0/5":               "gi1/0/5",
		"TenGigabitEthernet1/1": "te1/1",
		"FastEthernet0/1":       "fa0/1",
		"Port-channel 1":        "po1",
		"Ethernet1/1":           "eth1/1",
		"HundredGigE1/0/1":      "hu1/0/1",
		"port 7":                "port7",
	}
	for in, want := range cases {
		if got := PortKey(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if Match("", "x") || Match("x", "") || Match("abc*", "ab") {
		t.Fatal("empty and short names")
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"root\n":                       "campus.policy:1: root:",
		"\ndevice\n":                   "campus.policy:2: device:",
		"edge acc-1\n":                 "edge:",
		"stp-version fast\n":           "stp-version:",
		"stp-version\n":                "stp-version:",
		"max-changes\n":                "max-changes: want",
		"max-changes 0\n":              "max-changes: \"0\"",
		"max-changes many\n":           "max-changes: \"many\"",
		"vlan 10\n":                    "unknown statement \"vlan\"",
		strings.Repeat("x", maxLine+1): "line longer",
	}
	for in, want := range cases {
		_, err := Load(strings.NewReader(in), "campus.policy")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: %v", in, err)
		}
	}
	if _, err := Load(failReader{}, "x"); err == nil || !strings.Contains(err.Error(), "x: boom") {
		t.Fatal(err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestFormatRoundTrip(t *testing.T) {
	p := load(t, campus+"device a b c d e f g\n")
	var b strings.Builder
	if err := Format(&b, p, "Drafted for a test.\n\nSecond line."); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasPrefix(out, "# Drafted for a test.\n# Second line.\nroot core-1") || !strings.Contains(out, "device c d e f g\n") {
		t.Fatal(out)
	}
	q := load(t, out)
	q.Source = p.Source
	if !reflect.DeepEqual(p, q) {
		t.Fatalf("\n got %+v\nwant %+v", q, p)
	}
	var e strings.Builder
	if err := Format(&e, load(t, ""), ""); err != nil || e.String() != "" {
		t.Fatalf("%q %v", e.String(), err)
	}
	if err := Format(failWriter{}, p, ""); err == nil {
		t.Fatal("a failing writer was accepted")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }
