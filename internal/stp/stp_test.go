package stp

import (
	"errors"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
)

var (
	core = BridgeID{Priority: 4096, MAC: frame.MAC{0, 0, 0x5e, 0, 0x53, 0x01}}
	acc  = BridgeID{Priority: 32768, Ext: 1, MAC: frame.MAC{0, 0, 0x5e, 0, 0x53, 0x11}}
)

func rst() BPDU {
	return BPDU{
		Version: VersionRSTP, Type: TypeRST, Flags: Flags("designated", true),
		Root: core, Cost: 4, Bridge: acc, Port: 0x8005,
		MsgAge: time.Second, MaxAge: 20 * time.Second, Hello: 2 * time.Second, FwdDelay: 15 * time.Second,
	}
}

func TestRoundTrip(t *testing.T) {
	for _, p := range []BPDU{
		rst(),
		{Version: VersionSTP, Type: TypeConfig, Root: core, Bridge: core, Port: 0x8001, MaxAge: 20 * time.Second, Hello: 2 * time.Second},
		{Version: VersionSTP, Type: TypeTCN},
		{Version: VersionMSTP, Type: TypeRST, Flags: Flags("root", false), Root: core, Bridge: acc, Region: "campus"},
	} {
		got, err := Parse(Marshal(p))
		if err != nil || got != p {
			t.Fatalf("\n got %+v %v\nwant %+v", got, err, p)
		}
	}
	for _, p := range []BPDU{func() BPDU { p := rst(); p.VLAN = 30; return p }(), {Type: TypeConfig, Root: core, Bridge: core, VLAN: 1}} {
		got, err := ParsePVST(Marshal(p))
		if err != nil || got != p {
			t.Fatalf("\n got %+v %v\nwant %+v", got, err, p)
		}
	}
	// A PVST+ BPDU without the TLV, and a TCN, have no VLAN.
	if got, err := ParsePVST(Marshal(rst())); err != nil || got.VLAN != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := ParsePVST(Marshal(BPDU{Type: TypeTCN})); err != nil || !got.TCN() {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParsePVST([]byte{1}); err == nil {
		t.Fatal("a short PVST+ BPDU was read")
	}
}

func TestMalformed(t *testing.T) {
	cases := map[string][]byte{
		"short":    {0, 0, 2},
		"protocol": {0, 1, 2, 2},
		"type":     {0, 0, 2, 0x55},
		"config":   Marshal(rst())[:30],
		"rst":      Marshal(rst())[:35],
	}
	for name, b := range cases {
		if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRolesAndNames(t *testing.T) {
	for role, want := range map[string]string{"alternate": "alternate", "root": "root", "designated": "designated", "": "unknown"} {
		p := BPDU{Type: TypeRST, Flags: Flags(role, false)}
		if p.Role() != want || p.TC() {
			t.Errorf("%s: %s", role, p.Role())
		}
	}
	if (BPDU{Type: TypeConfig}).Role() != "designated" || (BPDU{Type: TypeTCN}).Role() != "root" {
		t.Fatal("config and notification roles")
	}
	if !(BPDU{Type: TypeTCN}).TC() || !rst().TC() {
		t.Fatal("topology change")
	}
	protos := map[string]BPDU{"pvst": {VLAN: 2}, "mstp": {Version: 3}, "rstp": {Version: 2}, "stp": {}}
	for want, p := range protos {
		if p.Protocol() != want {
			t.Errorf("%s: %s", want, p.Protocol())
		}
	}
	if core.String() != "4096.00:00:5e:00:53:01" || acc.String() != "32769.00:00:5e:00:53:11" {
		t.Fatal(core.String(), acc.String())
	}
	if core.Value() >= acc.Value() || core.Value()>>48 != 4096 {
		t.Fatal("values")
	}
	if PortString(0x8005) != "128.5" {
		t.Fatal(PortString(0x8005))
	}
}
