// Package frame decodes the link layer of a captured frame far enough to
// find the discovery and spanning tree protocols: LLDP by its EtherType,
// and CDP, STP and PVST+ inside 802.2 LLC and SNAP.
package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/linkweaver/internal/pcap"
)

// MAC is an Ethernet address.
type MAC [6]byte

func (m MAC) String() string {
	const hex = "0123456789abcdef"
	b := make([]byte, 0, 17)
	for i, v := range m {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, hex[v>>4], hex[v&15])
	}
	return string(b)
}

// IsZero reports whether the address is all zeros.
func (m MAC) IsZero() bool { return m == MAC{} }

// ParseMAC reads an address written as six hex pairs separated by colons,
// dashes or nothing, or as three groups of four separated by dots.
func ParseMAC(s string) (MAC, error) {
	var m MAC
	t := strings.NewReplacer(":", "", "-", "", ".", "").Replace(s)
	if len(t) != 12 {
		return m, fmt.Errorf("%q is not a MAC address", s)
	}
	for i := range m {
		v, err := strconv.ParseUint(t[2*i:2*i+2], 16, 8)
		if err != nil {
			return m, fmt.Errorf("%q is not a MAC address", s)
		}
		m[i] = byte(v)
	}
	return m, nil
}

// Kind says which protocol a frame carries.
type Kind uint8

// Kinds.
const (
	Other Kind = iota
	LLDP
	CDP
	STP
	PVST
)

func (k Kind) String() string {
	switch k {
	case LLDP:
		return "lldp"
	case CDP:
		return "cdp"
	case STP:
		return "stp"
	case PVST:
		return "pvst"
	}
	return "other"
}

// Well-known destinations.
var (
	LLDPGroup = MAC{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	STPGroup  = MAC{0x01, 0x80, 0xc2, 0x00, 0x00, 0x00}
	CDPGroup  = MAC{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}
	PVSTGroup = MAC{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd}
)

// EtherTypes and SNAP values used here.
const (
	TypeLLDP = 0x88cc
	typeVLAN = 0x8100
	typeQinQ = 0x88a8
	pidCDP   = 0x2000
	pidPVST  = 0x010b
)

var ciscoOUI = [3]byte{0x00, 0x00, 0x0c}

// Frame is the part of a frame linkweaver reads.
type Frame struct {
	Src, Dst MAC
	// VLAN is the outermost 802.1Q tag's VLAN, or 0.
	VLAN int
	Kind Kind
	// Payload is the protocol's own message: the LLDPDU, the CDP packet
	// or the BPDU, without LLC and SNAP headers.
	Payload []byte
}

// Errors.
var (
	ErrLink  = errors.New("link type not decoded")
	ErrShort = errors.New("frame is too short")
)

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Frame, error) {
	switch link {
	case pcap.LinkEthernet:
		return ethernet(b)
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return Frame{}, ErrShort
		}
		var f Frame
		if binary.BigEndian.Uint16(b[4:6]) == 6 {
			copy(f.Src[:], b[6:12])
		}
		return cooked(f, binary.BigEndian.Uint16(b[14:16]), b[16:])
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return Frame{}, ErrShort
		}
		var f Frame
		if b[11] == 6 {
			copy(f.Src[:], b[12:18])
		}
		return cooked(f, binary.BigEndian.Uint16(b[0:2]), b[20:])
	}
	return Frame{}, fmt.Errorf("%w: %v", ErrLink, link)
}

func ethernet(b []byte) (Frame, error) {
	if len(b) < 14 {
		return Frame{}, ErrShort
	}
	var f Frame
	copy(f.Dst[:], b[0:6])
	copy(f.Src[:], b[6:12])
	typ := binary.BigEndian.Uint16(b[12:14])
	b = b[14:]
	for typ == typeVLAN || typ == typeQinQ {
		if len(b) < 4 {
			return Frame{}, ErrShort
		}
		if f.VLAN == 0 {
			f.VLAN = int(binary.BigEndian.Uint16(b[0:2]) & 0x0fff)
		}
		typ = binary.BigEndian.Uint16(b[2:4])
		b = b[4:]
	}
	if typ <= 1500 {
		// An 802.3 length: what follows is LLC, and the rest is padding.
		if int(typ) < len(b) {
			b = b[:typ]
		}
		return llc(f, b)
	}
	if typ == TypeLLDP {
		f.Kind, f.Payload = LLDP, b
	}
	return f, nil
}

// cooked handles Linux cooked captures, where protocol 4 means an 802.2
// LLC frame follows.
func cooked(f Frame, proto uint16, b []byte) (Frame, error) {
	switch proto {
	case 0x0004:
		return llc(f, b)
	case TypeLLDP:
		f.Kind, f.Payload = LLDP, b
	}
	return f, nil
}

func llc(f Frame, b []byte) (Frame, error) {
	if len(b) < 3 {
		return Frame{}, ErrShort
	}
	switch {
	case b[0] == 0x42 && b[1] == 0x42 && b[2] == 0x03:
		f.Kind, f.Payload = STP, b[3:]
	case b[0] == 0xaa && b[1] == 0xaa && b[2] == 0x03:
		if len(b) < 8 {
			return Frame{}, ErrShort
		}
		if [3]byte(b[3:6]) != ciscoOUI {
			return f, nil
		}
		switch binary.BigEndian.Uint16(b[6:8]) {
		case pidCDP:
			f.Kind, f.Payload = CDP, b[8:]
		case pidPVST:
			f.Kind, f.Payload = PVST, b[8:]
		}
	}
	return f, nil
}
