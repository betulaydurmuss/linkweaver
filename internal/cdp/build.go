package cdp

import (
	"encoding/binary"
	"net/netip"
)

// Marshal writes a as a CDP packet with its checksum, the reverse of
// Parse. Tests and the demo use it.
func Marshal(a Advert) []byte {
	b := []byte{a.Version, a.TTL, 0, 0}
	b = text(b, tlvDeviceID, a.DeviceID)
	if len(a.Addresses) > 0 {
		b = tlv(b, tlvAddresses, list(a.Addresses))
	}
	b = text(b, tlvPortID, a.PortID)
	if a.Caps != 0 {
		b = tlv(b, tlvCaps, binary.BigEndian.AppendUint32(nil, a.Caps))
	}
	b = text(b, tlvSoftware, a.Software)
	b = text(b, tlvPlatform, a.Platform)
	b = text(b, tlvVTPDomain, a.VTPDomain)
	if a.NativeVLAN != 0 {
		b = tlv(b, tlvNativeVLAN, binary.BigEndian.AppendUint16(nil, uint16(a.NativeVLAN))) //nolint:gosec // VLANs fit in 16 bits
	}
	switch a.Duplex {
	case "full":
		b = tlv(b, tlvDuplex, []byte{1})
	case "half":
		b = tlv(b, tlvDuplex, []byte{0})
	}
	if len(a.Mgmt) > 0 {
		b = tlv(b, tlvMgmt, list(a.Mgmt))
	}
	binary.BigEndian.PutUint16(b[2:], Checksum(b))
	return b
}

func text(b []byte, typ uint16, s string) []byte {
	if s == "" {
		return b
	}
	return tlv(b, typ, []byte(s))
}

func tlv(b []byte, typ uint16, v []byte) []byte {
	if len(v) > 0xffff-4 {
		v = v[:0xffff-4]
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(v))) //nolint:gosec // cut above
	return append(b, v...)
}

func list(ips []netip.Addr) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(ips))) //nolint:gosec // a handful of addresses
	for _, ip := range ips {
		if ip.Is4() {
			a := ip.As4()
			b = append(b, 1, 1, 0xcc, 0, 4)
			b = append(b, a[:]...)
			continue
		}
		a := ip.As16()
		b = append(append(b, 2, byte(len(ipv6Proto))), ipv6Proto...)
		b = append(b, 0, 16)
		b = append(b, a[:]...)
	}
	return b
}

// Checksum is the Internet checksum of b with its checksum field taken as
// zero; an odd last byte is added as the high byte of a word.
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		if i == 2 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}
