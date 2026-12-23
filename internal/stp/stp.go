// Package stp reads and writes spanning tree bridge protocol data units:
// 802.1D configuration and topology change notices, RSTP, the common part
// of MSTP with its region name, and Cisco's per-VLAN PVST+.
package stp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
)

// Versions.
const (
	VersionSTP  = 0
	VersionRSTP = 2
	VersionMSTP = 3
)

// Types.
const (
	TypeConfig = 0x00
	TypeRST    = 0x02
	TypeTCN    = 0x80
)

// Flags.
const (
	FlagTC          = 0x01
	FlagProposal    = 0x02
	FlagLearning    = 0x10
	FlagForwarding  = 0x20
	FlagAgreement   = 0x40
	FlagTCAck       = 0x80
	roleShift       = 2
	roleMask        = 0x0c
	DefaultPriority = 32768
)

// BridgeID is a bridge's priority, its system ID extension (the VLAN or
// instance in PVST+ and MSTP) and its MAC address.
type BridgeID struct {
	Priority uint16    `json:"priority"`
	Ext      uint16    `json:"ext"`
	MAC      frame.MAC `json:"-"`
}

// Value is the bridge ID as the 64-bit number bridges compare.
func (b BridgeID) Value() uint64 {
	var v uint64
	for _, x := range b.MAC {
		v = v<<8 | uint64(x)
	}
	return uint64(b.Priority|b.Ext)<<48 | v
}

func (b BridgeID) String() string {
	return fmt.Sprintf("%d.%s", b.Priority|b.Ext, b.MAC)
}

func readID(v []byte) BridgeID {
	p := binary.BigEndian.Uint16(v)
	return BridgeID{Priority: p & 0xf000, Ext: p & 0x0fff, MAC: frame.MAC(v[2:8])}
}

func writeID(b []byte, id BridgeID) []byte {
	b = binary.BigEndian.AppendUint16(b, id.Priority&0xf000|id.Ext&0x0fff)
	return append(b, id.MAC[:]...)
}

// BPDU is one bridge protocol data unit.
type BPDU struct {
	Version uint8    `json:"version"`
	Type    uint8    `json:"type"`
	Flags   uint8    `json:"flags"`
	Root    BridgeID `json:"root"`
	Cost    uint32   `json:"cost"`
	Bridge  BridgeID `json:"bridge"`
	Port    uint16   `json:"port"`

	MsgAge   time.Duration `json:"msg_age"`
	MaxAge   time.Duration `json:"max_age"`
	Hello    time.Duration `json:"hello"`
	FwdDelay time.Duration `json:"fwd_delay"`

	// VLAN is the VLAN of a PVST+ BPDU, or 0.
	VLAN int `json:"vlan,omitempty"`
	// Region is the MSTP configuration name, or "".
	Region string `json:"region,omitempty"`
}

// TCN reports a topology change notification.
func (b BPDU) TCN() bool { return b.Type == TypeTCN }

// TC reports a topology change: a notification, or the flag set.
func (b BPDU) TC() bool { return b.TCN() || b.Flags&FlagTC != 0 }

// Role is the role the sending port gives itself: in RSTP and MSTP from
// its flags, and "designated" for an 802.1D configuration BPDU, which
// only designated ports send.
func (b BPDU) Role() string {
	switch {
	case b.TCN():
		return "root"
	case b.Type == TypeConfig:
		return "designated"
	}
	return [...]string{"unknown", "alternate", "root", "designated"}[(b.Flags&roleMask)>>roleShift]
}

// Protocol names the protocol: stp, rstp, mstp or pvst.
func (b BPDU) Protocol() string {
	switch {
	case b.VLAN != 0:
		return "pvst"
	case b.Version == VersionMSTP:
		return "mstp"
	case b.Version == VersionRSTP:
		return "rstp"
	}
	return "stp"
}

// PortString writes a port ID as priority.number.
func PortString(p uint16) string { return fmt.Sprintf("%d.%d", p>>12<<4, p&0x0fff) }

// ErrMalformed reports a BPDU that cannot be read.
var ErrMalformed = errors.New("malformed BPDU")

const (
	tcnLen    = 4
	configLen = 35
	rstLen    = 36
	mstName   = rstLen + 2 + 1
)

// Parse reads a BPDU.
func Parse(b []byte) (BPDU, error) {
	var p BPDU
	if len(b) < tcnLen {
		return p, fmt.Errorf("%w: %d bytes", ErrMalformed, len(b))
	}
	if binary.BigEndian.Uint16(b) != 0 {
		return p, fmt.Errorf("%w: protocol %#04x", ErrMalformed, binary.BigEndian.Uint16(b))
	}
	p.Version, p.Type = b[2], b[3]
	switch p.Type {
	case TypeTCN:
		return p, nil
	case TypeConfig, TypeRST:
	default:
		return p, fmt.Errorf("%w: type %#02x", ErrMalformed, p.Type)
	}
	need := configLen
	if p.Type == TypeRST {
		need = rstLen
	}
	if len(b) < need {
		return p, fmt.Errorf("%w: %d bytes for type %#02x", ErrMalformed, len(b), p.Type)
	}
	p.Flags = b[4]
	p.Root = readID(b[5:13])
	p.Cost = binary.BigEndian.Uint32(b[13:17])
	p.Bridge = readID(b[17:25])
	p.Port = binary.BigEndian.Uint16(b[25:27])
	p.MsgAge = timer(b[27:])
	p.MaxAge = timer(b[29:])
	p.Hello = timer(b[31:])
	p.FwdDelay = timer(b[33:])
	if p.Version == VersionMSTP && len(b) >= mstName+32 {
		p.Region = strings.TrimRight(lldp.Text(b[mstName:mstName+32]), ".")
	}
	return p, nil
}

// ParsePVST reads a PVST+ BPDU: an 802.1D or RSTP BPDU followed by a TLV
// that names its VLAN.
func ParsePVST(b []byte) (BPDU, error) {
	p, err := Parse(b)
	if err != nil {
		return p, err
	}
	at := configLen
	if p.Type == TypeRST {
		at = rstLen
	}
	if p.Type != TypeTCN {
		p.VLAN = vlanTLV(b[min(at, len(b)):])
	}
	return p, nil
}

// vlanTLV reads the VLAN TLV that follows a PVST+ BPDU: type 0, length 2,
// then the VLAN. It returns 0 when there is none.
func vlanTLV(t []byte) int {
	if len(t) < 6 || binary.BigEndian.Uint16(t) != 0 || binary.BigEndian.Uint16(t[2:]) != 2 {
		return 0
	}
	return int(binary.BigEndian.Uint16(t[4:]))
}

// timer reads a timer in 256ths of a second.
func timer(b []byte) time.Duration {
	return time.Duration(binary.BigEndian.Uint16(b)) * time.Second / 256
}
