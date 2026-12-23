package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/capture"
	"github.com/betulaydurmuss/linkweaver/internal/demo"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/weave"
)

var (
	demoView capture.View
	demoCap  *capture.Capture
)

func view(t *testing.T) capture.View {
	t.Helper()
	if demoCap == nil {
		p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		c := capture.New("1", "demo.pcapng", "demo.pcapng", weave.Options{Policy: p})
		var buf bytes.Buffer
		if _, err := demo.WritePcap(&buf); err != nil {
			t.Fatal(err)
		}
		if err := c.ReadFrom(context.Background(), &buf, ""); err != nil {
			t.Fatal(err)
		}
		demoCap, demoView = c, c.View()
	}
	return demoView
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	fs := view(t).Findings
	if got := Pick(fs, Options{Level: weave.Bad}); len(got) != 3 || got[len(got)-1].Level != weave.Bad {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Level: weave.Warn}); len(got) != 16 {
		t.Fatal(len(got))
	}
	if got := Pick(fs, Options{Code: "mtu-mismatch"}); len(got) != 2 {
		t.Fatal(got)
	}
	if got := Pick(fs, Options{Limit: 2}); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestAudit(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(),
		"demo.pcapng  ethernet  ",
		"policy demo.policy: at risk: the wrong box can reshape or split the network",
		"12 devices (8 switches) on 12 segments, 10 links (2 blocked); 455 LLDP, 180 CDP, 3600 BPDUs; 3 unreadable",
		"root core-1 (4096.00:00:5e:00:53:01), moved 6 times, 72 topology changes",
		"findings: 3 bad, 13 warn, 1 info",
		"LEVEL  FINDING",
		"device 00:00:5e:00:53:66",
		"port acc-1 Gi0/5")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Level: weave.Bad}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  weave.Summary   `json:"summary"`
		Findings []weave.Finding `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &j); err != nil || len(j.Findings) != 3 || j.Summary.Devices != 12 {
		t.Fatal(err, j.Summary)
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "native-vlan-mismatch"}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Switched network audit: demo.pcapng", "no policy", "## Devices", "| core-1 | switch | EX-9300-48P |",
		"## Links", "| l5 | core-2 Te1/0/2 | acc-2 Te0/2 | tap5 | 10G | native VLAN 1 / 10 | acc-2 | bad |", "### bad:", "*What to do:*")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Code: "malformed", Level: weave.Bad}); err != nil || !strings.Contains(b.String(), "None.") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Audit(&b, capture.View{}, "", Options{Format: Table}); err != nil || !strings.Contains(b.String(), "No findings.") || !strings.Contains(b.String(), ": clean") {
		t.Fatal(err, b.String())
	}
	if strings.Contains(b.String(), "root") {
		t.Fatal("a capture without BPDUs has no root line")
	}
	if Audit(&b, v, "", Options{Format: "xml"}) == nil {
		t.Fatal("bad format accepted")
	}
	b.Reset()
	if err := Audit(&b, capture.View{Summary: weave.Summary{Dropped: 2, Trees: 1, Root: "4096.00:00:5e:00:53:01", RootMoves: 1}}, "", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "; 2 over the limits", "root 4096.00:00:5e:00:53:01, moved once")
}

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		s    weave.Summary
		want string
	}{
		{weave.Summary{Bad: 1, Warn: 2}, "at risk: the wrong box can reshape or split the network"},
		{weave.Summary{Warn: 1}, "needs attention"},
		{weave.Summary{Info: 3}, "clean"},
		{weave.Summary{}, "clean"},
	} {
		if got := Verdict(c.s); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
	if Worst(weave.Summary{Info: 1}) != weave.Info || Worst(weave.Summary{}) != "" {
		t.Fatal("worst")
	}
	if Root(weave.Summary{}) != "-" || Root(weave.Summary{Root: "r"}) != "r" || Root(weave.Summary{Root: "r", RootDevice: "d"}) != "d (r)" {
		t.Fatal("root")
	}
}

func TestListings(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Devices(&b, v.Devices, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "DEVICE  ", "4096.00:00:5e:00:53:01 (root)", "core-2, acc-1, acc-2 +1", "lldp cdp rstp")
	b.Reset()
	if err := Links(&b, v.Links, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "| Link | End A |", "duplex full / half, max frame 9216 / 1518", "| l3 | core-2 Te1/0/1 | acc-1 Te0/2 |")
	b.Reset()
	if err := Segments(&b, v.Segments, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "SEGMENT", "tap9     shared", "tap11    stub")
	b.Reset()
	if err := Links(&b, v.Links, JSON); err != nil {
		t.Fatal(err)
	}
	var ls []weave.Link
	if err := json.Unmarshal(b.Bytes(), &ls); err != nil || len(ls) != 10 {
		t.Fatal(err, len(ls))
	}
	if Devices(&b, v.Devices, "xml") == nil || Segments(failWriter{}, v.Segments, Table) == nil {
		t.Fatal("errors lost")
	}
}

func TestDetailPages(t *testing.T) {
	v := view(t)
	var b bytes.Buffer
	if err := Trees(&b, v.Trees, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "tree spanning tree", "core-1 (4096.00:00:5e:00:53:01)", "rstp, stp", "BRIDGES", "(root)", "ROOT MOVES", "00:00:5e:00:53:66 (0.00:00:5e:00:53:66)")
	b.Reset()
	if err := Trees(&b, nil, Markdown); err != nil || !strings.Contains(b.String(), "No BPDUs") {
		t.Fatal(err, b.String())
	}
	b.Reset()
	if err := Trees(&b, []weave.Tree{{Label: "VLAN 2 tree"}, {Label: "VLAN 3 tree", Root: "r"}}, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "tree VLAN 2 tree", "tree VLAN 3 tree", "never")
	b.Reset()
	d, _ := demoCap.Device("acc-1")
	if err := DeviceDetail(&b, d, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "# Device acc-1", "Example Switch OS 15.2(7)E4", "## Ports", "| Te0/2 | tap3 | core-2 Te1/0/1 |",
		"alternate (inferred)", "designated, edge", "## In the spanning tree", "## Findings", "**bad**")
	b.Reset()
	c, _ := demoCap.Device("core-1")
	if err := DeviceDetail(&b, c, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "device core-1", "4096.00:00:5e:00:53:01, the root", "PORTS", "9216", "IN THE SPANNING TREE", "NEW ROOT")
	b.Reset()
	if err := DeviceDetail(&b, c, JSON); err != nil || !strings.Contains(b.String(), `"port_list"`) {
		t.Fatal(err)
	}
	if DeviceDetail(&b, d, "xml") == nil || DeviceDetail(failWriter{}, d, Table) == nil {
		t.Fatal("errors lost")
	}
}

func TestChecks(t *testing.T) {
	var b bytes.Buffer
	if err := Checks(&b, Table); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "LEVEL  CODE", "rogue-root", "policy")
	b.Reset()
	if err := Checks(&b, Markdown); err != nil {
		t.Fatal(err)
	}
	contains(t, b.String(), "## rogue-root (bad, needs a policy)", "*What to do:*")
	b.Reset()
	if err := Checks(&b, JSON); err != nil {
		t.Fatal(err)
	}
	var cs []weave.Check
	if err := json.Unmarshal(b.Bytes(), &cs); err != nil || len(cs) != len(weave.Checks) {
		t.Fatal(err)
	}
	if Checks(&b, "xml") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	if mdEscape("a|b*c_d`e<f\ng\\") != `a\|b\*c\_d\`+"`"+`e&lt;f g\\` {
		t.Fatal(mdEscape("a|b*c_d`e<f\ng\\"))
	}
	if plural(1, "reply") != "1 reply" || plural(2, "reply") != "2 replies" || plural(3, "host") != "3 hosts" || plural(2, "switch") != "2 switches" {
		t.Fatal("plural")
	}
	if clockTime(time.Time{}) != "-" || Dur(1500*time.Microsecond) != "2ms" || Dur(1234*time.Millisecond) != "1.2s" || Dur(90*time.Second) != "1m30s" {
		t.Fatal(Dur(1500 * time.Microsecond))
	}
	if list([]string{"a", "b", "c"}, 2) != "a, b +1" || orDash("") != "-" {
		t.Fatal("list")
	}
	if speed(0) != "-" || speed(100) != "100M" || speed(10000) != "10G" || times(0) != "never" || times(1) != "once" || times(3) != "3 times" {
		t.Fatal("speed")
	}
	if subject(weave.Finding{Kind: weave.KindDevice, Subject: "x"}) != "device x" {
		t.Fatal("subject")
	}
	if Audit(failWriter{}, view(t), "", Options{Format: Table}) == nil {
		t.Fatal("write error lost")
	}
}
