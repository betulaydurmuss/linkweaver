package frame

import "encoding/binary"

// Build returns an Ethernet frame carrying payload as kind k from src, to
// the protocol's group address, tagged with vlan when it is not 0 and
// padded to the 60-byte minimum. Tests and the demo use it.
func Build(k Kind, src MAC, vlan int, payload []byte) []byte {
	var dst MAC
	var body []byte
	typ := uint16(0)
	switch k {
	case LLDP:
		dst, typ, body = LLDPGroup, TypeLLDP, payload
	case STP:
		dst, body = STPGroup, append([]byte{0x42, 0x42, 0x03}, payload...)
	case CDP:
		dst, body = CDPGroup, snap(pidCDP, payload)
	case PVST:
		dst, body = PVSTGroup, snap(pidPVST, payload)
	default:
		dst, typ, body = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0x0800, payload
	}
	if typ == 0 {
		typ = uint16(len(body)) //nolint:gosec // LLC bodies are far below 1500 bytes here
	}
	b := make([]byte, 0, 64+len(body))
	b = append(b, dst[:]...)
	b = append(b, src[:]...)
	if vlan != 0 {
		b = binary.BigEndian.AppendUint16(b, typeVLAN)
		b = binary.BigEndian.AppendUint16(b, uint16(vlan&0x0fff)) //nolint:gosec // masked to 12 bits
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = append(b, body...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

func snap(pid uint16, payload []byte) []byte {
	b := []byte{0xaa, 0xaa, 0x03, ciscoOUI[0], ciscoOUI[1], ciscoOUI[2]}
	b = binary.BigEndian.AppendUint16(b, pid)
	return append(b, payload...)
}
