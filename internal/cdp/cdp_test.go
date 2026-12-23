package cdp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	a := Advert{
		Version: 2, TTL: 180, DeviceID: "core-1.example.net", PortID: "TenGigabitEthernet1/1",
		Addresses:  []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		Mgmt:       []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		Caps:       CapRouter | CapSwitch | CapIGMP,
		Software:   "Example Network OS, Version 17.9.4",
		Platform:   "EX-9300-48P",
		VTPDomain:  "campus",
		NativeVLAN: 1,
		Duplex:     "full",
	}
	b := Marshal(a)
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, a) {
		t.Fatalf("\n got %+v\nwant %+v", got, a)
	}
	if Checksum(b) != binary.BigEndian.Uint16(b[2:]) {
		t.Fatal("checksum")
	}
	half := Advert{Version: 1, TTL: 60, DeviceID: "rtr", Duplex: "half"}
	got, err = Parse(Marshal(half))
	if err != nil || !reflect.DeepEqual(got, half) {
		t.Fatalf("%+v %v", got, err)
	}
	// An odd length sums its last byte as the high half of a word.
	if Checksum([]byte{0, 0, 0, 0, 1}) != ^uint16(0x0100) {
		t.Fatal("odd checksum")
	}
	if Checksum([]byte{0xff, 0xff, 0, 0, 0xff, 0xff}) != 0 {
		t.Fatal("folded checksum")
	}
}

func TestMalformed(t *testing.T) {
	ok := Marshal(Advert{Version: 2, TTL: 1, DeviceID: "x"})
	tl := func(typ uint16, v ...byte) []byte {
		b := append([]byte{}, ok...)
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(v)))
		return append(b, v...)
	}
	cases := map[string][]byte{
		"short":       {2, 1},
		"version":     {3, 1, 0, 0},
		"half header": append(append([]byte{}, ok...), 0, 1),
		"length":      append(append([]byte{}, ok...), 0, 1, 0, 2),
		"past end":    append(append([]byte{}, ok...), 0, 1, 0, 9, 1),
		"no device":   {2, 1, 0, 0},
		"caps":        tl(tlvCaps, 1),
		"vlan":        tl(tlvNativeVLAN, 1),
		"duplex":      tl(tlvDuplex),
		"list":        tl(tlvAddresses, 0, 0),
		"addr head":   tl(tlvAddresses, 0, 0, 0, 1, 1),
		"addr body":   tl(tlvAddresses, 0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 192),
	}
	for name, b := range cases {
		if _, err := Parse(b); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Unknown TLVs, protocols and address sizes are skipped.
	b := tl(0x00ff, 1, 2, 3)
	b = append(b, 0, tlvMgmt, 0, 4+4+2+1+2+2, 0, 0, 0, 1, 1, 1, 0xcd, 0, 2, 9, 9)
	got, err := Parse(b)
	if err != nil || got.Mgmt != nil {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestLimitsAndCaps(t *testing.T) {
	long := strings.Repeat("v", 70000)
	got, err := Parse(Marshal(Advert{Version: 2, DeviceID: "d", Software: long}))
	if err != nil || len(got.Software) != 0xffff-4 {
		t.Fatalf("%d %v", len(got.Software), err)
	}
	if got := strings.Join(CapNames(CapSwitch|CapPhone|CapRouter), ","); got != "switch,router,phone" {
		t.Fatal(got)
	}
	if CapNames(0) != nil {
		t.Fatal("no capabilities")
	}
}
