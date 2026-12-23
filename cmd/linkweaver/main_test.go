package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/linkweaver/internal/demo"
	"github.com/betulaydurmuss/linkweaver/internal/pcap"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo capture and its policy.
func demoFiles(t *testing.T) (pcapFile, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	pcapFile, policyFile = filepath.Join(dir, "demo.pcapng"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", pcapFile, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return pcapFile, policyFile
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never sends a frame") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "linkweaver dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{
		{"audit"}, {"devices"}, {"links"}, {"segments"}, {"tree"}, {"learn"}, {"policy"},
		{"device", "x.pcap"}, {"device", "-id", "core-1"},
	} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestAudit(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("audit", "-policy", pol, file)
	if code != 0 || !strings.Contains(out, "the wrong box can reshape or split the network") || !strings.Contains(out, "rogue-root") ||
		!strings.Contains(out, "policy demo.policy") || !strings.Contains(out, "bpdu-on-edge") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("audit", "-format", "json", "-code", "duplex-mismatch", file)
	var v struct {
		Summary  struct{ Devices int }
		Findings []struct{ Code, Ref string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.Summary.Devices != 12 || len(v.Findings) != 1 || v.Findings[0].Code != "duplex-mismatch" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("audit", "-policy", pol, "-fail-on", "bad", file); code != 1 {
		t.Fatal("a rogue root should fail -fail-on bad")
	}
	if code, _, _ := call("audit", "-fail-on", "bad", file); code != 1 {
		t.Fatal("without a policy the demo has a serious finding left: the native VLAN")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-level", "loud"}, {"-code", "nope"}, {"-format", "xml"}, {"-policy", filepath.Join(t.TempDir(), "none")}} {
		if code, _, stderr := call(append(append([]string{"audit"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("audit", "-format", "markdown", "-limit", "1", file, filepath.Join(filepath.Dir(file), "*.pcapng"))
	if code != 0 || !strings.Contains(out, "# Switched network audit: 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestAuditStdin(t *testing.T) {
	file, pol := demoFiles(t)
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("devices", "-policy", pol, "-"); code != 0 || !strings.Contains(out, "core-1") || !strings.Contains(out, "phone-7") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	file, _ := demoFiles(t)
	data, _ := os.ReadFile(file)
	cut := filepath.Join(dir, "cut.pcapng")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("audit", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "LEVEL") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestLists(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, _ := call("device", "-policy", pol, "-id", "acc-1", file)
	if code != 0 || !strings.Contains(out, "device acc-1") || !strings.Contains(out, "EX-2960X-48") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out, _ := call("device", "-id", "core-1", "-format", "json", file); code != 0 || !strings.Contains(out, `"port_list"`) {
		t.Fatal(out)
	}
	if code, _, stderr := call("device", "-id", "nobody", file); code != 1 || !strings.Contains(stderr, "run devices") {
		t.Fatal(stderr)
	}
	if code, out, _ := call("links", "-format", "markdown", file); code != 0 || !strings.Contains(out, "| l3 | core-2 Te1/0/1 | acc-1 Te0/2 |") {
		t.Fatal(out)
	}
	if code, out, _ := call("segments", file); code != 0 || !strings.Contains(out, "demo.pcapng/tap1") {
		t.Fatal(out)
	}
	if code, out, _ := call("tree", "-format", "json", file); code != 0 || !strings.Contains(out, `"root_device": "core-1"`) {
		t.Fatal(out)
	}
}

func TestNothingToMap(t *testing.T) {
	dir := t.TempDir()
	eth := filepath.Join(dir, "eth.pcap")
	var b bytes.Buffer
	w, _ := pcap.NewWriter(&b, pcap.LinkEthernet)
	_ = w.Write(demo.Start, make([]byte, 60))
	_ = os.WriteFile(eth, b.Bytes(), 0o600)
	code, _, stderr := call("devices", eth)
	if code != 0 || !strings.Contains(stderr, "no LLDP, CDP or BPDUs") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("learn", eth); code != 1 || !strings.Contains(stderr, "nothing to learn") {
		t.Fatal(stderr)
	}
}

func TestLearnAndPolicy(t *testing.T) {
	file, pol := demoFiles(t)
	code, out, stderr := call("learn", file)
	if code != 0 || !strings.Contains(out, "root core-1") || !strings.Contains(out, "edge acc-1 ") ||
		!strings.Contains(stderr, "check 00:00:5e:00:53:66: advertised no name") {
		t.Fatalf("%d\n%s\n%s", code, out, stderr)
	}
	learned := filepath.Join(t.TempDir(), "learned.policy")
	if code, out, _ := call("learn", "-o", learned, file); code != 0 || !strings.Contains(out, "1 root and") {
		t.Fatal(out)
	}
	// A learned policy reads back.
	if code, out, _ := call("policy", "-check", learned); code != 0 || !strings.Contains(out, "learned.policy: 1 root, ") {
		t.Fatal(out)
	}
	if code, out, _ := call("policy", "-example"); code != 0 || out != demo.Policy {
		t.Fatal(out)
	}
	want := "demo.policy: 3 roots, 6 device patterns, 3 edge lines; rstp; at most 4 topology changes a minute."
	if code, out, _ := call("policy", "-check", pol); code != 0 || !strings.Contains(out, want) {
		t.Fatal(out)
	}
	open := filepath.Join(t.TempDir(), "open.policy")
	_ = os.WriteFile(open, []byte("root core-1\n"), 0o600)
	if code, out, _ := call("policy", "-check", open); code != 0 || !strings.Contains(out, "any spanning tree version") {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "bad.policy")
	_ = os.WriteFile(bad, []byte("root core-1\nmax-changes loud\n"), 0o600)
	if code, _, stderr := call("policy", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.policy:2") {
		t.Fatal(stderr)
	}
}

func TestChecks(t *testing.T) {
	if code, out, _ := call("checks"); code != 0 || !strings.Contains(out, "native-vlan-mismatch") {
		t.Fatal(out)
	}
	if code, _, _ := call("checks", "-format", "csv"); code != 1 {
		t.Fatal("bad format")
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcapng")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "frames from 12 taps to") || strings.Contains(stdout, "policy") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 100_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-policy", "x", "-no-policy"); code != 1 || !strings.Contains(stderr, "contradict") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-policy", filepath.Join(t.TempDir(), "missing.policy")); code != 1 {
		t.Fatal("missing policy")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8770", "a b"); got != "http://127.0.0.1:8770/?token=a+b" {
		t.Fatal(got)
	}
	if count(1, "root") != "1 root" || count(2, "edge line") != "2 edge lines" {
		t.Fatal(count(2, "edge line"))
	}
}
