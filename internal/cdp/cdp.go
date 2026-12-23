// Package cdp reads and writes Cisco Discovery Protocol packets, versions
// 1 and 2: the device and port, addresses, capabilities, software and
// platform, and the native VLAN and duplex that make mismatches visible.
package cdp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/betulaydurmuss/linkweaver/internal/lldp"
)

// TLV types.
const (
	tlvDeviceID   = 0x0001
	tlvAddresses  = 0x0002
	tlvPortID     = 0x0003
	tlvCaps       = 0x0004
	tlvSoftware   = 0x0005
	tlvPlatform   = 0x0006
	tlvVTPDomain  = 0x0009
	tlvNativeVLAN = 0x000a
	tlvDuplex     = 0x000b
	tlvMgmt       = 0x0016
)

// Capabilities.
const (
	CapRouter      = 0x01
	CapTransBridge = 0x02
	CapSRBridge    = 0x04
	CapSwitch      = 0x08
	CapHost        = 0x10
	CapIGMP        = 0x20
	CapRepeater    = 0x40
	CapPhone       = 0x80
)

var capNames = []struct {
	bit  uint32
	name string
}{
	{CapSwitch, "switch"}, {CapRouter, "router"}, {CapTransBridge, "bridge"}, {CapSRBridge, "source-route-bridge"},
	{CapPhone, "phone"}, {CapHost, "host"}, {CapIGMP, "igmp"}, {CapRepeater, "repeater"},
}

// CapNames lists the capabilities set in c.
func CapNames(c uint32) []string {
	var out []string
	for _, n := range capNames {
		if c&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

// Advert is one CDP packet.
type Advert struct {
	Version   uint8        `json:"version"`
	TTL       uint8        `json:"ttl"`
	DeviceID  string       `json:"device_id"`
	PortID    string       `json:"port_id,omitempty"`
	Addresses []netip.Addr `json:"addresses,omitempty"`
	Mgmt      []netip.Addr `json:"mgmt,omitempty"`
	Caps      uint32       `json:"caps"`
	Software  string       `json:"software,omitempty"`
	Platform  string       `json:"platform,omitempty"`
	VTPDomain string       `json:"vtp_domain,omitempty"`
	// NativeVLAN is the port's untagged VLAN, or 0 when not sent.
	NativeVLAN int `json:"native_vlan,omitempty"`
	// Duplex is "full", "half" or "" when not sent.
	Duplex string `json:"duplex,omitempty"`
}

// ErrMalformed reports a CDP packet that cannot be read.
var ErrMalformed = errors.New("malformed CDP packet")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

// Parse reads a CDP packet. The checksum is not checked: devices disagree
// on how to sum an odd number of bytes. A packet without a device ID is
// refused.
func Parse(b []byte) (Advert, error) {
	var a Advert
	if len(b) < 4 {
		return a, bad("short header")
	}
	a.Version, a.TTL = b[0], b[1]
	if a.Version != 1 && a.Version != 2 {
		return a, bad("version %d", a.Version)
	}
	for b = b[4:]; len(b) > 0; {
		if len(b) < 4 {
			return a, bad("half a TLV header")
		}
		typ := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if l < 4 || l > len(b) {
			return a, bad("TLV %#04x of %d bytes", typ, l)
		}
		v := b[4:l]
		b = b[l:]
		switch typ {
		case tlvDeviceID:
			a.DeviceID = lldp.Text(v)
		case tlvPortID:
			a.PortID = lldp.Text(v)
		case tlvSoftware:
			a.Software = lldp.Text(v)
		case tlvPlatform:
			a.Platform = lldp.Text(v)
		case tlvVTPDomain:
			a.VTPDomain = lldp.Text(v)
		case tlvCaps:
			if len(v) < 4 {
				return a, bad("short capabilities")
			}
			a.Caps = binary.BigEndian.Uint32(v)
		case tlvNativeVLAN:
			if len(v) < 2 {
				return a, bad("short native VLAN")
			}
			a.NativeVLAN = int(binary.BigEndian.Uint16(v))
		case tlvDuplex:
			if len(v) < 1 {
				return a, bad("short duplex")
			}
			a.Duplex = "half"
			if v[0] == 1 {
				a.Duplex = "full"
			}
		case tlvAddresses, tlvMgmt:
			ips, err := addresses(v)
			if err != nil {
				return a, err
			}
			if typ == tlvAddresses {
				a.Addresses = append(a.Addresses, ips...)
			} else {
				a.Mgmt = append(a.Mgmt, ips...)
			}
		}
	}
	if a.DeviceID == "" {
		return a, bad("no device ID")
	}
	return a, nil
}

var ipv6Proto = []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x86, 0xdd}

// addresses reads an address list: a count, then for each a protocol type
// and protocol, and the address. IPv4 and IPv6 are kept; others skipped.
func addresses(v []byte) ([]netip.Addr, error) {
	if len(v) < 4 {
		return nil, bad("short address list")
	}
	n := binary.BigEndian.Uint32(v)
	v = v[4:]
	var out []netip.Addr
	for i := uint32(0); i < n; i++ {
		if len(v) < 2 || 2+int(v[1])+2 > len(v) {
			return nil, bad("address %d runs past the end", i)
		}
		ptype, plen := v[0], int(v[1])
		proto := v[2 : 2+plen]
		alen := int(binary.BigEndian.Uint16(v[2+plen:]))
		rest := v[4+plen:]
		if alen > len(rest) {
			return nil, bad("address %d runs past the end", i)
		}
		a := rest[:alen]
		switch {
		case ptype == 1 && plen == 1 && proto[0] == 0xcc && alen == 4:
			out = append(out, netip.AddrFrom4([4]byte(a)))
		case ptype == 2 && string(proto) == string(ipv6Proto) && alen == 16:
			out = append(out, netip.AddrFrom16([16]byte(a)))
		}
		v = rest[alen:]
	}
	return out, nil
}
