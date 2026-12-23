package lldp

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func full() Advert {
	return Advert{
		Chassis:  ID{Subtype: ChassisMAC, Value: "00:00:5e:00:53:01"},
		Port:     ID{Subtype: PortName, Value: "Gi1/0/1"},
		TTL:      120,
		PortDesc: "uplink to core",
		SysName:  "acc-1",
		SysDesc:  "Example Switch OS 15.2(7)E4",
		Caps:     CapBridge | CapRouter,
		Enabled:  CapBridge,
		Mgmt:     []netip.Addr{netip.MustParseAddr("192.0.2.21"), netip.MustParseAddr("2001:db8::21")},
		PVID:     10,
		VLANs:    []VLAN{{10, "staff"}, {20, "voice"}},
		AutoNeg:  true,
		MAU:      30,
		MaxFrame: 9216,
	}
}

func TestRoundTrip(t *testing.T) {
	a := full()
	got, err := Parse(Marshal(a))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, a) {
		t.Fatalf("\n got %+v\nwant %+v", got, a)
	}
	min := Advert{Chassis: ID{ChassisName, "lab"}, Port: ID{PortLocal, "7"}, TTL: 0}
	got, err = Parse(Marshal(min))
	if err != nil || !reflect.DeepEqual(got, min) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestAddressIDs(t *testing.T) {
	for _, id := range []ID{{ChassisAddr, "192.0.2.9"}, {ChassisAddr, "2001:db8::9"}} {
		got, err := Parse(Marshal(Advert{Chassis: id, Port: ID{PortAddr, "198.51.100.4"}, TTL: 30}))
		if err != nil || got.Chassis != id || got.Port.Value != "198.51.100.4" {
			t.Fatalf("%+v %v", got, err)
		}
	}
	// A MAC subtype holding text, and an address of an unknown family.
	got, err := Parse(Marshal(Advert{Chassis: ID{ChassisMAC, "not-a-mac"}, Port: ID{PortMAC, "x"}, TTL: 1}))
	if err != nil || got.Chassis.Value != "not-a-mac" || got.Port.Value != "x" {
		t.Fatalf("%+v %v", got, err)
	}
	b := []byte{0x02, 0x04, ChassisAddr, 9, 1, 2, 0x04, 0x02, PortLocal, 'p', 0x06, 0x02, 0, 5}
	got, err = Parse(b)
	if err != nil || got.Chassis.Value != "090102" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestMalformed(t *testing.T) {
	ok := Marshal(Advert{Chassis: ID{ChassisName, "a"}, Port: ID{PortLocal, "b"}, TTL: 5})
	cases := map[string][]byte{
		"empty":       nil,
		"half header": {0x02},
		"past end":    {0x02, 0x09, 1},
		"order":       {0x04, 0x02, 7, 'b'},
		"early end":   {0x02, 0x02, 7, 'a', 0x00, 0x00},
		"no id":       {0x02, 0x01, 7},
		"short ttl":   append(ok[:8:8], 0x06, 0x01, 1),
		"stops early": ok[:8],
		"short caps":  append(append([]byte{}, ok[:12]...), 0x0e, 0x02, 0, 4),
		"bad mgmt":    append(append([]byte{}, ok[:12]...), 0x10, 0x02, 9, 1),
		"short org":   append(append([]byte{}, ok[:12]...), 0xfe, 0x02, 0, 0x80),
	}
	for name, b := range cases {
		if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without an end TLV the advert still counts.
	if _, err := Parse(ok[:12]); err != nil {
		t.Fatal(err)
	}
	// Unknown TLVs and organisations are skipped.
	b := append(append([]byte{}, ok[:12]...), 0x12, 0x01, 0, 0xfe, 0x05, 1, 2, 3, 9, 9)
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestTextAndLimits(t *testing.T) {
	if got := Text([]byte("  a\tb\x01c\xff\n")); got != "a b.c?" {
		t.Fatalf("%q", got)
	}
	long := strings.Repeat("x", 600)
	got, err := Parse(Marshal(Advert{Chassis: ID{ChassisName, long}, Port: ID{PortLocal, "p"}, TTL: 1, SysDesc: long, VLANs: []VLAN{{1, long}}}))
	if err != nil || len(got.Chassis.Value) != 255 || len(got.SysDesc) != 511 || len(got.VLANs[0].Name) != 32 {
		t.Fatalf("%d %d %v", len(got.Chassis.Value), len(got.SysDesc), err)
	}
}

func TestCapsAndSpeed(t *testing.T) {
	if got := strings.Join(CapNames(CapBridge|CapPhone|CapOther), ","); got != "bridge,telephone,other" {
		t.Fatal(got)
	}
	if CapNames(0) != nil {
		t.Fatal("no capabilities")
	}
	cases := map[uint16]struct {
		speed  int
		duplex string
	}{10: {10, "half"}, 16: {100, "full"}, 15: {100, "half"}, 30: {1000, "full"}, 29: {1000, "half"}, 35: {10000, "full"}, 2: {0, ""}, 99: {0, ""}}
	for mau, want := range cases {
		s, d := Speed(mau)
		if s != want.speed || d != want.duplex {
			t.Errorf("%d: %d %s", mau, s, d)
		}
	}
}
