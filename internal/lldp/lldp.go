// Package lldp reads and writes Link Layer Discovery Protocol data units
// (IEEE 802.1AB): the mandatory chassis, port and time to live, the
// optional descriptions, capabilities and management addresses, and the
// IEEE 802.1 and 802.3 extensions for VLANs, link speed and frame size.
package lldp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
)

// TLV types.
const (
	tlvEnd      = 0
	tlvChassis  = 1
	tlvPort     = 2
	tlvTTL      = 3
	tlvPortDesc = 4
	tlvSysName  = 5
	tlvSysDesc  = 6
	tlvCaps     = 7
	tlvMgmt     = 8
	tlvOrg      = 127
)

// Chassis and port ID subtypes that are not plain text.
const (
	ChassisMAC  = 4
	ChassisAddr = 5
	PortMAC     = 3
	PortAddr    = 4
	PortName    = 5
	PortLocal   = 7
	ChassisName = 7
)

// System capabilities.
const (
	CapOther     = 0x01
	CapRepeater  = 0x02
	CapBridge    = 0x04
	CapAP        = 0x08
	CapRouter    = 0x10
	CapPhone     = 0x20
	CapDOCSIS    = 0x40
	CapStation   = 0x80
	CapCVLAN     = 0x100
	CapSVLAN     = 0x200
	CapTwoPortMR = 0x400
)

var capNames = []struct {
	bit  uint16
	name string
}{
	{CapBridge, "bridge"}, {CapRouter, "router"}, {CapAP, "wlan-ap"}, {CapPhone, "telephone"},
	{CapRepeater, "repeater"}, {CapDOCSIS, "docsis"}, {CapStation, "station"}, {CapCVLAN, "c-vlan"},
	{CapSVLAN, "s-vlan"}, {CapTwoPortMR, "tpmr"}, {CapOther, "other"},
}

// CapNames lists the capabilities set in c.
func CapNames(c uint16) []string {
	var out []string
	for _, n := range capNames {
		if c&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

var (
	oui8021 = [3]byte{0x00, 0x80, 0xc2}
	oui8023 = [3]byte{0x00, 0x12, 0x0f}
)

// ID is a chassis or port identifier: its subtype and its value as text.
// MAC and network address subtypes are written the usual way.
type ID struct {
	Subtype uint8  `json:"subtype"`
	Value   string `json:"value"`
}

// VLAN is a VLAN the port names.
type VLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Advert is one LLDPDU.
type Advert struct {
	Chassis ID     `json:"chassis"`
	Port    ID     `json:"port"`
	TTL     uint16 `json:"ttl"`

	PortDesc string       `json:"port_desc,omitempty"`
	SysName  string       `json:"sys_name,omitempty"`
	SysDesc  string       `json:"sys_desc,omitempty"`
	Caps     uint16       `json:"caps"`
	Enabled  uint16       `json:"enabled"`
	Mgmt     []netip.Addr `json:"mgmt,omitempty"`

	// PVID is the port's VLAN for untagged frames, or 0.
	PVID  int    `json:"pvid,omitempty"`
	VLANs []VLAN `json:"vlans,omitempty"`

	// From the 802.3 MAC/PHY TLV.
	AutoNeg bool   `json:"autoneg"`
	MAU     uint16 `json:"mau,omitempty"`
	// MaxFrame is the largest frame the port takes, or 0.
	MaxFrame int `json:"max_frame,omitempty"`
}

// ErrMalformed reports an LLDPDU that cannot be read.
var ErrMalformed = errors.New("malformed LLDPDU")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// Parse reads an LLDPDU. The first three TLVs must be the chassis, the
// port and the time to live; unknown TLVs are skipped.
func Parse(b []byte) (Advert, error) {
	var a Advert
	for n := 0; ; n++ {
		if len(b) == 0 {
			if n < 3 {
				return a, bad("ends after %d TLVs", n)
			}
			return a, nil
		}
		if len(b) < 2 {
			return a, bad("half a TLV header")
		}
		h := binary.BigEndian.Uint16(b)
		typ, l := int(h>>9), int(h&0x1ff)
		if 2+l > len(b) {
			return a, bad("TLV %d of %d bytes runs past the end", typ, l)
		}
		v := b[2 : 2+l]
		b = b[2+l:]
		if n < 3 && typ != n+1 {
			return a, bad("TLV %d where %d belongs", typ, n+1)
		}
		switch typ {
		case tlvEnd:
			if n < 3 {
				return a, bad("ends after %d TLVs", n)
			}
			return a, nil
		case tlvChassis, tlvPort:
			if l < 2 {
				return a, bad("empty identifier")
			}
			id := readID(v[0], v[1:], typ == tlvChassis)
			if typ == tlvChassis {
				a.Chassis = id
			} else {
				a.Port = id
			}
		case tlvTTL:
			if l < 2 {
				return a, bad("short time to live")
			}
			a.TTL = binary.BigEndian.Uint16(v)
		case tlvPortDesc:
			a.PortDesc = Text(v)
		case tlvSysName:
			a.SysName = Text(v)
		case tlvSysDesc:
			a.SysDesc = Text(v)
		case tlvCaps:
			if l < 4 {
				return a, bad("short capabilities")
			}
			a.Caps, a.Enabled = binary.BigEndian.Uint16(v), binary.BigEndian.Uint16(v[2:])
		case tlvMgmt:
			if l < 1 || int(v[0]) < 1 || 1+int(v[0]) > l {
				return a, bad("management address length")
			}
			if ip, ok := addr(v[1], v[2:1+int(v[0])]); ok {
				a.Mgmt = append(a.Mgmt, ip)
			}
		case tlvOrg:
			if l < 4 {
				return a, bad("short organisation TLV")
			}
			a.org([3]byte(v[0:3]), v[3], v[4:])
		}
	}
}

func (a *Advert) org(oui [3]byte, sub byte, v []byte) {
	switch {
	case oui == oui8021 && sub == 1 && len(v) >= 2:
		a.PVID = int(binary.BigEndian.Uint16(v))
	case oui == oui8021 && sub == 3 && len(v) >= 3 && 3+int(v[2]) <= len(v):
		a.VLANs = append(a.VLANs, VLAN{ID: int(binary.BigEndian.Uint16(v)), Name: Text(v[3 : 3+int(v[2])])})
	case oui == oui8023 && sub == 1 && len(v) >= 5:
		a.AutoNeg = v[0]&0x02 != 0
		a.MAU = binary.BigEndian.Uint16(v[3:5])
	case oui == oui8023 && sub == 4 && len(v) >= 2:
		a.MaxFrame = int(binary.BigEndian.Uint16(v))
	}
}

func readID(sub byte, v []byte, chassis bool) ID {
	mac, network := byte(PortMAC), byte(PortAddr)
	if chassis {
		mac, network = ChassisMAC, ChassisAddr
	}
	id := ID{Subtype: sub}
	switch {
	case sub == mac && len(v) == 6:
		id.Value = frame.MAC(v).String()
	case sub == network && len(v) > 1:
		if ip, ok := addr(v[0], v[1:]); ok {
			id.Value = ip.String()
		} else {
			id.Value = fmt.Sprintf("%x", v)
		}
	default:
		id.Value = Text(v)
	}
	return id
}

// addr reads an address of IANA family fam: 1 IPv4, 2 IPv6.
func addr(fam byte, v []byte) (netip.Addr, bool) {
	switch {
	case fam == 1 && len(v) == 4:
		return netip.AddrFrom4([4]byte(v)), true
	case fam == 2 && len(v) == 16:
		return netip.AddrFrom16([16]byte(v)), true
	}
	return netip.Addr{}, false
}

// Text turns bytes from the wire into a single line of printable text.
func Text(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return '.'
		}
		return r
	}, s)
	return strings.TrimRight(strings.TrimSpace(s), "\x00")
}

// Speed returns the link speed in Mb/s and the duplex the MAU type names,
// or 0 and "" for types it does not know.
func Speed(mau uint16) (int, string) {
	switch {
	case mau >= 10 && mau <= 30:
		t := []struct {
			speed int
			half  bool
		}{
			{10, true}, {10, false}, {10, true}, {10, false}, {100, true},
			{100, true}, {100, false}, {100, true}, {100, false}, {100, true}, {100, false},
			{1000, true}, {1000, false}, {1000, true}, {1000, false}, {1000, true}, {1000, false},
			{1000, true}, {1000, false}, {1000, true}, {1000, false},
		}[mau-10]
		if t.half {
			return t.speed, "half"
		}
		return t.speed, "full"
	case mau >= 31 && mau <= 39:
		return 10000, "full"
	}
	return 0, ""
}
