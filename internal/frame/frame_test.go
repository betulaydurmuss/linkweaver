package frame

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/betulaydurmuss/linkweaver/internal/pcap"
)

var sw = MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}

func TestMAC(t *testing.T) {
	for _, s := range []string{"00:00:5e:00:53:01", "00-00-5E-00-53-01", "0000.5e00.5301", "00005e005301"} {
		m, err := ParseMAC(s)
		if err != nil || m != sw {
			t.Fatalf("%s: %v %v", s, m, err)
		}
	}
	for _, s := range []string{"", "00:00:5e:00:53", "zz:00:5e:00:53:01"} {
		if _, err := ParseMAC(s); err == nil {
			t.Fatalf("%q was read", s)
		}
	}
	if sw.String() != "00:00:5e:00:53:01" || sw.IsZero() || !(MAC{}).IsZero() {
		t.Fatal(sw.String())
	}
}

func TestKinds(t *testing.T) {
	names := map[Kind]string{LLDP: "lldp", CDP: "cdp", STP: "stp", PVST: "pvst", Other: "other"}
	for k, want := range names {
		if k.String() != want {
			t.Fatal(k)
		}
	}
}

func TestBuildAndDecode(t *testing.T) {
	payload := []byte("protocol data unit")
	for _, k := range []Kind{LLDP, CDP, STP, PVST} {
		for _, vlan := range []int{0, 30} {
			f, err := Decode(pcap.LinkEthernet, Build(k, sw, vlan, payload))
			if err != nil {
				t.Fatal(err)
			}
			if f.Kind != k || f.Src != sw || f.VLAN != vlan {
				t.Fatalf("%v %d: %+v", k, vlan, f)
			}
			// LLDP keeps the Ethernet padding; LLC payloads are cut at the length.
			if !bytes.HasPrefix(f.Payload, payload) || (k != LLDP && len(f.Payload) != len(payload)) {
				t.Fatalf("%v payload %q", k, f.Payload)
			}
		}
	}
	want := map[Kind]MAC{LLDP: LLDPGroup, STP: STPGroup, CDP: CDPGroup, PVST: PVSTGroup}
	for k, dst := range want {
		f, _ := Decode(pcap.LinkEthernet, Build(k, sw, 0, nil))
		if f.Dst != dst {
			t.Fatalf("%v sent to %v", k, f.Dst)
		}
	}
	f, err := Decode(pcap.LinkEthernet, Build(Other, sw, 0, payload))
	if err != nil || f.Kind != Other || f.Payload != nil {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestOtherLLC(t *testing.T) {
	frame := func(llc ...byte) []byte {
		b := append(append(append([]byte{}, STPGroup[:]...), sw[:]...), 0, byte(len(llc)))
		return append(b, llc...)
	}
	// Another SNAP organisation, another Cisco protocol, plain LLC.
	for _, b := range [][]byte{
		frame(0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0d, 0x20, 0x00),
		frame(0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x04),
		frame(0xf0, 0xf0, 0x03),
	} {
		f, err := Decode(pcap.LinkEthernet, b)
		if err != nil || f.Kind != Other {
			t.Fatalf("%x: %+v %v", b, f, err)
		}
	}
	for _, b := range [][]byte{frame(0x42, 0x42), frame(0xaa, 0xaa, 0x03, 0x00)} {
		if _, err := Decode(pcap.LinkEthernet, b); !errors.Is(err, ErrShort) {
			t.Fatalf("%x: %v", b, err)
		}
	}
}

func TestShortAndQinQ(t *testing.T) {
	if _, err := Decode(pcap.LinkEthernet, make([]byte, 13)); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	b := append(append([]byte{}, LLDPGroup[:]...), sw[:]...)
	if _, err := Decode(pcap.LinkEthernet, append(append([]byte{}, b...), 0x81, 0x00, 0x00)); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	q := append(append([]byte{}, b...), 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x0a, 0x88, 0xcc, 1, 2)
	f, err := Decode(pcap.LinkEthernet, q)
	if err != nil || f.VLAN != 100 || f.Kind != LLDP || !bytes.Equal(f.Payload, []byte{1, 2}) {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := Decode(pcap.LinkRaw, q); !errors.Is(err, ErrLink) {
		t.Fatal(err)
	}
}

func TestCooked(t *testing.T) {
	sll := func(proto uint16, body []byte) []byte {
		h := make([]byte, 16)
		binary.BigEndian.PutUint16(h[4:6], 6)
		copy(h[6:12], sw[:])
		binary.BigEndian.PutUint16(h[14:16], proto)
		return append(h, body...)
	}
	sll2 := func(proto uint16, body []byte) []byte {
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h[0:2], proto)
		h[11] = 6
		copy(h[12:18], sw[:])
		return append(h, body...)
	}
	for _, mk := range []func(uint16, []byte) []byte{sll, sll2} {
		link := pcap.LinkLinuxSLL
		if len(mk(0, nil)) == 20 {
			link = pcap.LinkSLL2
		}
		f, err := Decode(link, mk(TypeLLDP, []byte{9}))
		if err != nil || f.Kind != LLDP || f.Src != sw || f.Payload[0] != 9 {
			t.Fatalf("%+v %v", f, err)
		}
		f, err = Decode(link, mk(4, []byte{0x42, 0x42, 0x03, 0, 0}))
		if err != nil || f.Kind != STP || len(f.Payload) != 2 {
			t.Fatalf("%+v %v", f, err)
		}
		f, err = Decode(link, mk(0x0800, []byte{0x45}))
		if err != nil || f.Kind != Other {
			t.Fatalf("%+v %v", f, err)
		}
		if _, err := Decode(link, mk(0, nil)[:10]); !errors.Is(err, ErrShort) {
			t.Fatal(err)
		}
	}
}
