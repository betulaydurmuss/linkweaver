package weave_test

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/cdp"
	"github.com/betulaydurmuss/linkweaver/internal/demo"
	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
	"github.com/betulaydurmuss/linkweaver/internal/pcap"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/stp"
	"github.com/betulaydurmuss/linkweaver/internal/weave"
)

func load(t *testing.T, text string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(strings.NewReader(text), "test.policy")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// campus feeds the demo capture, one segment per tap.
func campus(t *testing.T, o weave.Options) *weave.Weave {
	t.Helper()
	w := weave.New(o)
	for _, f := range demo.Frames() {
		fr, err := frame.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		w.Add("demo#"+strconv.Itoa(f.Tap), demo.Taps[f.Tap], fr, demo.Start.Add(f.At))
	}
	return w
}

func codes(fs []weave.Finding) map[string][]weave.Finding {
	m := map[string][]weave.Finding{}
	for _, f := range fs {
		m[f.Code] = append(m[f.Code], f)
	}
	return m
}

func TestCampusFindsEveryCheck(t *testing.T) {
	w := campus(t, weave.Options{Policy: load(t, demo.Policy)})
	got := codes(w.Findings())
	for _, c := range weave.Checks {
		if len(got[c.Code]) == 0 {
			t.Errorf("%s not found", c.Code)
		}
	}
	if f := got["rogue-root"][0]; f.Level != weave.Bad || f.Kind != weave.KindDevice || f.Ref != "00:00:5e:00:53:66" {
		t.Errorf("rogue root: %+v", f)
	}
	if f := got["bpdu-on-edge"][0]; f.Subject != "acc-1 Gi0/5" || f.Kind != weave.KindPort {
		t.Errorf("edge: %+v", f)
	}
	if f := got["native-vlan-mismatch"][0]; !strings.Contains(f.Detail, "VLAN 1 untagged") {
		t.Errorf("native: %+v", f)
	}
	if f := got["neighbor-lost"][0]; f.Ref != "ap-1" {
		t.Errorf("lost: %+v", f)
	}
	var names []string
	for _, f := range got["unknown-device"] {
		names = append(names, f.Ref)
	}
	if !slices.Equal(names, []string{"00:00:5e:00:53:66", "prn-3f"}) {
		t.Errorf("unknown devices %v", names)
	}
	// Serious findings come first.
	fs := w.Findings()
	for i := 1; i < len(fs); i++ {
		if weave.Rank(fs[i].Level) > weave.Rank(fs[i-1].Level) {
			t.Fatalf("finding %d out of order", i)
		}
	}

	s := w.Summary()
	if s.Devices != 12 || s.Switches != 8 || s.Links != 10 || s.Blocked != 2 || s.Segments != 12 || s.Trees != 1 ||
		s.RootDevice != "core-1" || s.RootMoves != 6 || s.Changes != 72 || s.Malformed != 3 || s.Dropped != 0 ||
		s.Bad != 3 || s.Warn != 13 || s.Info != 1 || s.LLDP != 455 || s.CDP != 180 || s.BPDUs != 3600 || s.Other != 40 {
		t.Fatalf("%+v", s)
	}
	if s.Duration < 590 || s.Start != demo.Start {
		t.Fatalf("duration %v start %v", s.Duration, s.Start)
	}
}

func TestCampusWithoutPolicy(t *testing.T) {
	got := codes(campus(t, weave.Options{}).Findings())
	for _, code := range []string{"rogue-root", "bpdu-on-edge", "unknown-device"} {
		if len(got[code]) != 0 {
			t.Errorf("%s needs a policy", code)
		}
	}
	for _, code := range []string{"native-vlan-mismatch", "root-change", "split-root", "stp-mix", "malformed"} {
		if len(got[code]) == 0 {
			t.Errorf("%s missing without a policy", code)
		}
	}
	// Without a policy, versions are only told apart from each other.
	if f := got["stp-mix"][0]; !strings.Contains(f.Detail, "rstp") || !strings.Contains(f.Detail, "stp") {
		t.Errorf("%+v", f)
	}
}

func TestCampusViews(t *testing.T) {
	w := campus(t, weave.Options{Policy: load(t, demo.Policy)})
	ds := w.Devices()
	if len(ds) != 12 || ds[0].Role != "switch" || ds[len(ds)-1].Role == "switch" {
		t.Fatalf("%+v", ds)
	}
	roles := map[string]string{}
	for _, d := range ds {
		roles[d.ID] = d.Role
	}
	want := map[string]string{"core-1": "switch", "rtr-1": "router", "ap-1": "ap", "phone-7": "phone", "prn-3f": "host", "00:00:5e:00:53:66": "switch"}
	for id, role := range want {
		if roles[id] != role {
			t.Errorf("%s: %q, want %q", id, roles[id], role)
		}
	}

	d, ok := w.Device("acc-1")
	if !ok || d.Platform != "EX-2960X-48" || len(d.PortList) == 0 || len(d.Bridges) != 1 || d.Level != weave.Bad {
		t.Fatalf("%+v", d.Device)
	}
	var blocked, edge bool
	for _, p := range d.PortList {
		if p.Role == "alternate" {
			blocked = true
		}
		if p.Edge {
			edge = true
		}
	}
	if !blocked || !edge {
		t.Errorf("acc-1 ports: blocked %v edge %v", blocked, edge)
	}
	if _, ok := w.Device("nobody"); ok {
		t.Fatal("found nobody")
	}

	ls := w.Links()
	var at []string
	for _, l := range ls {
		if l.Blocked != "" {
			at = append(at, l.Blocked)
		}
	}
	slices.Sort(at)
	if len(ls) != 10 || !slices.Equal(at, []string{"acc-1", "acc-2"}) {
		t.Fatalf("links %d blocked %v", len(ls), at)
	}

	kinds := map[string]int{}
	for _, s := range w.Segments() {
		kinds[s.Kind]++
	}
	if kinds["link"] != 10 || kinds["shared"] != 1 || kinds["stub"]+kinds["quiet"] != 1 {
		t.Fatalf("%v", kinds)
	}

	ts := w.Trees()
	if len(ts) != 1 || ts[0].RootDevice != "core-1" || ts[0].RootPriority != 4096 || len(ts[0].Moves) != 6 || len(ts[0].Bridges) != 7 {
		t.Fatalf("%d trees", len(ts))
	}

	a := w.Activity()
	if len(a.BPDU) == 0 || len(a.BPDU) > 120 || len(a.LLDP) != len(a.BPDU) || len(a.TC) != len(a.BPDU) {
		t.Fatalf("activity %d", len(a.BPDU))
	}
	sum := 0
	for _, n := range a.BPDU {
		sum += n
	}
	if sum != 3600 {
		t.Fatalf("activity counts %d BPDUs", sum)
	}
}

func TestCampusLearn(t *testing.T) {
	w := campus(t, weave.Options{})
	d := w.Learn()
	if !slices.Equal(d.Policy.Roots, []string{"core-1"}) || len(d.Policy.Devices) == 0 || len(d.Policy.Edges) == 0 || len(d.Skipped) == 0 {
		t.Fatalf("%+v", d.Policy)
	}
	if slices.Contains(d.Policy.Devices, "00:00:5e:00:53:66") {
		t.Fatal("the rogue switch was learned")
	}
	text := d.Text("demo.pcapng")
	if !strings.HasPrefix(text, "# Drafted by linkweaver from demo.pcapng.") || !strings.Contains(text, "root core-1\n") {
		t.Fatal(text)
	}
	// The draft reads back, and with it the rogue switch is flagged; so is
	// the lab, whose root the draft does not name.
	got := codes(campus(t, weave.Options{Policy: load(t, text)}).Findings())
	if len(got["rogue-root"]) == 0 || got["rogue-root"][0].Ref != "00:00:5e:00:53:66" || len(got["unknown-device"]) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestEmpty(t *testing.T) {
	w := weave.New(weave.Options{})
	if s := w.Summary(); s.Frames != 0 || s.Devices != 0 || s.Root != "" {
		t.Fatalf("%+v", s)
	}
	if len(w.Devices()) != 0 || len(w.Links()) != 0 || len(w.Trees()) != 0 || len(w.Findings()) != 0 || len(w.Activity().BPDU) != 0 {
		t.Fatal("empty views")
	}
	if d := w.Learn(); len(d.Policy.Roots) != 0 || !strings.Contains(d.Text("x"), "Drafted by linkweaver") {
		t.Fatalf("%+v", d)
	}
	if w.Policy() != nil {
		t.Fatal("policy")
	}
}

func TestLimits(t *testing.T) {
	w := campus(t, weave.Options{MaxSegments: 2, MaxSpeakers: 3, MaxFindings: 1, MaxSeconds: 10})
	s := w.Summary()
	if s.Segments != 2 || s.Dropped == 0 || len(w.Findings()) > 1 {
		t.Fatalf("%+v", s)
	}
}

func TestCatalog(t *testing.T) {
	if weave.Rank(weave.Bad) <= weave.Rank(weave.Warn) || weave.Rank(weave.Warn) <= weave.Rank(weave.Info) || weave.Rank("") != 0 {
		t.Fatal("rank")
	}
	if c := weave.CheckFor("rogue-root"); !c.Policy || c.Level != weave.Bad {
		t.Fatalf("%+v", c)
	}
	if c := weave.CheckFor("nope"); c.Code != "nope" || c.Why != "" {
		t.Fatalf("%+v", c)
	}
	seen := map[string]bool{}
	for _, c := range weave.Checks {
		if seen[c.Code] || c.Title == "" || c.Why == "" || c.Fix == "" {
			t.Errorf("check %+v", c)
		}
		seen[c.Code] = true
	}
}

// --- small networks built frame by frame ------------------------------------

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func mac(n byte) frame.MAC { return frame.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, n} }

type net struct {
	t *testing.T
	w *weave.Weave
}

func (n net) send(seg string, k frame.Kind, src frame.MAC, vlan int, payload []byte, at time.Duration) {
	n.t.Helper()
	f, err := frame.Decode(pcap.LinkEthernet, frame.Build(k, src, vlan, payload))
	if err != nil {
		n.t.Fatal(err)
	}
	n.w.Add(seg, seg, f, t0.Add(at))
}

func bpdu(root, self frame.MAC, prio uint16, cost uint32, vlan int, flags uint8) []byte {
	return stp.Marshal(stp.BPDU{
		Version: stp.VersionRSTP, Type: stp.TypeRST, Flags: flags,
		Root: stp.BridgeID{Priority: 4096, MAC: root}, Cost: cost,
		Bridge: stp.BridgeID{Priority: prio, MAC: self}, Port: 0x8001,
		MaxAge: 20 * time.Second, Hello: 2 * time.Second, FwdDelay: 15 * time.Second, VLAN: vlan,
	})
}

func TestPVSTTrees(t *testing.T) {
	n := net{t, weave.New(weave.Options{})}
	for i := range 20 {
		at := time.Duration(i) * 2 * time.Second
		for _, v := range []int{10, 20} {
			n.send("a", frame.PVST, mac(1), 0, bpdu(mac(1), mac(1), 4096, 0, v, stp.Flags("designated", false)), at)
			n.send("a", frame.PVST, mac(2), 0, bpdu(mac(1), mac(2), 8192, 4, v, stp.Flags("root", false)), at)
		}
	}
	ts := n.w.Trees()
	if len(ts) != 2 || ts[0].VLAN != 10 || ts[1].VLAN != 20 || !strings.Contains(ts[0].Label, "10") {
		t.Fatalf("%d trees", len(ts))
	}
	if s := n.w.Summary(); s.Trees != 2 || s.Switches != 2 || s.Links != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestCDPOnlyAndTCN(t *testing.T) {
	n := net{t, weave.New(weave.Options{})}
	ad := func(id, port string, native int, duplex string) []byte {
		return cdp.Marshal(cdp.Advert{Version: 2, TTL: 180, DeviceID: id, PortID: port, Caps: 0x08, Platform: "Example 3650",
			Software: "Example OS 16.9", Mgmt: []netip.Addr{netip.MustParseAddr("192.0.2.9")}, NativeVLAN: native, Duplex: duplex})
	}
	for i := range 5 {
		at := time.Duration(i) * time.Minute
		n.send("x", frame.CDP, mac(1), 0, ad("sw-a.example.net", "GigabitEthernet1/0/1", 1, "full"), at)
		n.send("x", frame.CDP, mac(2), 0, ad("sw-b.example.net", "GigabitEthernet1/0/2", 1, "full"), at)
		// The same box on a second segment, by name.
		n.send("y", frame.CDP, mac(3), 0, ad("sw-a.example.net", "GigabitEthernet1/0/3", 1, "full"), at)
	}
	tcn := stp.Marshal(stp.BPDU{Type: stp.TypeTCN})
	n.send("x", frame.STP, mac(2), 0, tcn, 10*time.Second)
	if s := n.w.Summary(); s.Devices != 2 || s.Links != 1 || s.Changes != 1 || s.CDP != 15 {
		t.Fatalf("%+v", s)
	}
	d, ok := n.w.Device("sw-a")
	if !ok || len(d.PortList) != 2 || d.PortList[0].Name != "GigabitEthernet1/0/1" || d.Role != "switch" {
		t.Fatalf("%v %+v", ok, d.PortList)
	}
}

func TestMalformedNeedsNoSpeaker(t *testing.T) {
	n := net{t, weave.New(weave.Options{})}
	for i := range 3 {
		n.send("z", frame.LLDP, mac(9), 0, []byte{0, 0, 0, 0}, time.Duration(i)*time.Second)
		n.send("z", frame.CDP, mac(9), 0, []byte{9}, time.Duration(i)*time.Second)
		n.send("z", frame.Other, mac(8), 0, []byte{1, 2, 3}, time.Duration(i)*time.Second)
	}
	if s := n.w.Summary(); s.Devices != 0 || s.Malformed != 6 || s.Other != 3 {
		t.Fatalf("%+v", s)
	}
	if got := codes(n.w.Findings())["malformed"]; len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestLLDPDetail(t *testing.T) {
	n := net{t, weave.New(weave.Options{})}
	ad := func(name, port string, mau uint16, mtu int) []byte {
		return lldp.Marshal(lldp.Advert{
			Chassis: lldp.ID{Subtype: 4, Value: name + "-chassis"}, Port: lldp.ID{Subtype: 5, Value: port}, TTL: 120,
			SysName: name, SysDesc: "Example Switch OS 9.1", Caps: 0x04, Enabled: 0x04, PVID: 1, AutoNeg: true, MAU: mau, MaxFrame: mtu,
		})
	}
	for i := range 4 {
		at := time.Duration(i) * 30 * time.Second
		n.send("p", frame.LLDP, mac(1), 0, ad("edge-a", "ge-0/0/1", 30, 9216), at)
		n.send("p", frame.LLDP, mac(2), 0, ad("edge-b", "ge-0/0/1", 16, 1518), at)
	}
	ls := n.w.Links()
	if len(ls) != 1 || len(ls[0].Mismatch) != 2 || !strings.HasPrefix(ls[0].Mismatch[0], "max frame") || ls[0].Level != weave.Warn {
		t.Fatalf("%+v", ls)
	}
}

func TestMalformedIsBounded(t *testing.T) {
	n := net{t, weave.New(weave.Options{})}
	for i := range 1100 {
		src := frame.MAC{0x00, 0x00, 0x5e, 0x00, byte(i >> 8), byte(i)}
		n.send("z", frame.LLDP, src, 0, []byte{0, 0}, time.Duration(i)*time.Millisecond)
	}
	if s := n.w.Summary(); s.Dropped != 76 {
		t.Fatalf("%+v", s)
	}
	if got := codes(n.w.Findings())["malformed"]; len(got) != 1024 {
		t.Fatalf("%d malformed findings", len(got))
	}
}
