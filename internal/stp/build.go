package stp

import (
	"encoding/binary"
	"time"
)

// Marshal writes p as a BPDU, the reverse of Parse; with p.VLAN set it
// adds the PVST+ VLAN TLV. Tests and the demo use it.
func Marshal(p BPDU) []byte {
	b := []byte{0, 0, p.Version, p.Type}
	if p.Type == TypeTCN {
		return b
	}
	b = append(b, p.Flags)
	b = writeID(b, p.Root)
	b = binary.BigEndian.AppendUint32(b, p.Cost)
	b = writeID(b, p.Bridge)
	b = binary.BigEndian.AppendUint16(b, p.Port)
	for _, d := range []time.Duration{p.MsgAge, p.MaxAge, p.Hello, p.FwdDelay} {
		b = binary.BigEndian.AppendUint16(b, uint16(d*256/time.Second)) //nolint:gosec // timers are a few seconds
	}
	if p.Type == TypeRST {
		b = append(b, 0)
	}
	if p.Version == VersionMSTP && p.Type == TypeRST {
		name := make([]byte, 32)
		copy(name, p.Region)
		b = binary.BigEndian.AppendUint16(b, 64)
		b = append(b, 0)
		b = append(b, name...)
		b = append(b, make([]byte, 2+16+4+8+1)...)
	}
	if p.VLAN != 0 {
		b = append(b, 0, 0, 0, 2)
		b = binary.BigEndian.AppendUint16(b, uint16(p.VLAN)) //nolint:gosec // VLANs fit in 16 bits
	}
	return b
}

// Flags builds the flags of an RSTP BPDU sent by a port in role, with the
// topology change bit when tc is set.
func Flags(role string, tc bool) uint8 {
	var f uint8
	switch role {
	case "alternate":
		f = 1 << roleShift
	case "root":
		f = 2<<roleShift | FlagLearning | FlagForwarding
	case "designated":
		f = 3<<roleShift | FlagLearning | FlagForwarding
	}
	if tc {
		f |= FlagTC
	}
	return f
}
