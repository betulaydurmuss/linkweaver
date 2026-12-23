package weave_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/cdp"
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

func codes(fs []weave.Finding) map[string][]weave.Finding {
	m := map[string][]weave.Finding{}
	for _, f := range fs {
		m[f.Code] = append(m[f.Code], f)
	}
	return m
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
