package lldp

import (
	"encoding/binary"
	"net/netip"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
)

// Marshal writes a as an LLDPDU, the reverse of Parse. Tests and the demo
// use it; values too long for a TLV are cut.
func Marshal(a Advert) []byte {
	var b []byte
	b = tlv(b, tlvChassis, writeID(a.Chassis, true))
	b = tlv(b, tlvPort, writeID(a.Port, false))
	b = tlv(b, tlvTTL, binary.BigEndian.AppendUint16(nil, a.TTL))
	if a.PortDesc != "" {
		b = tlv(b, tlvPortDesc, []byte(a.PortDesc))
	}
	if a.SysName != "" {
		b = tlv(b, tlvSysName, []byte(a.SysName))
	}
	if a.SysDesc != "" {
		b = tlv(b, tlvSysDesc, []byte(a.SysDesc))
	}
	if a.Caps != 0 {
		b = tlv(b, tlvCaps, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, a.Caps), a.Enabled))
	}
	for _, ip := range a.Mgmt {
		ab := family(ip)
		v := append([]byte{byte(len(ab))}, ab...)
		v = append(v, 2, 0, 0, 0, 0, 0)
		b = tlv(b, tlvMgmt, v)
	}
	if a.PVID != 0 {
		b = tlv(b, tlvOrg, org(oui8021, 1, binary.BigEndian.AppendUint16(nil, uint16(a.PVID)))) //nolint:gosec // VLANs fit in 16 bits
	}
	for _, v := range a.VLANs {
		name := cut(v.Name, 32)
		vb := binary.BigEndian.AppendUint16(nil, uint16(v.ID)) //nolint:gosec // VLANs fit in 16 bits
		vb = append(append(vb, byte(len(name))), name...)
		b = tlv(b, tlvOrg, org(oui8021, 3, vb))
	}
	if a.MAU != 0 {
		neg := byte(0x01)
		if a.AutoNeg {
			neg |= 0x02
		}
		b = tlv(b, tlvOrg, org(oui8023, 1, binary.BigEndian.AppendUint16([]byte{neg, 0x6c, 0x01}, a.MAU)))
	}
	if a.MaxFrame != 0 {
		b = tlv(b, tlvOrg, org(oui8023, 4, binary.BigEndian.AppendUint16(nil, uint16(a.MaxFrame)))) //nolint:gosec // frame sizes fit in 16 bits
	}
	return tlv(b, tlvEnd, nil)
}

func tlv(b []byte, typ int, v []byte) []byte {
	if len(v) > 511 {
		v = v[:511]
	}
	b = binary.BigEndian.AppendUint16(b, uint16(typ<<9|len(v))) //nolint:gosec // type below 128, length below 512
	return append(b, v...)
}

func org(oui [3]byte, sub byte, v []byte) []byte {
	return append(append(oui[:], sub), v...)
}

func writeID(id ID, chassis bool) []byte {
	mac, network := byte(PortMAC), byte(PortAddr)
	if chassis {
		mac, network = ChassisMAC, ChassisAddr
	}
	v := []byte{id.Subtype}
	switch id.Subtype {
	case mac:
		if m, err := frame.ParseMAC(id.Value); err == nil {
			return append(v, m[:]...)
		}
	case network:
		if ip, err := netip.ParseAddr(id.Value); err == nil {
			return append(v, family(ip)...)
		}
	}
	return append(v, cut(id.Value, 255)...)
}

// family writes an address with its IANA family number in front.
func family(ip netip.Addr) []byte {
	if ip.Is4() {
		a := ip.As4()
		return append([]byte{1}, a[:]...)
	}
	a := ip.As16()
	return append([]byte{2}, a[:]...)
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
