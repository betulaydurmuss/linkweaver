// Package demo makes up a campus network seen through twelve taps, one
// pcapng interface each: two core switches, three access switches, a
// router, an access point, a phone and a printer behind a hub, a lab of two
// switches that is a network of its own, and a cheap switch somebody plugs
// into a desk port and out again. Every check linkweaver has fires on it.
// Addresses come from the documentation ranges.
package demo

import (
	"context"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/cdp"
	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
	"github.com/betulaydurmuss/linkweaver/internal/pcap"
	"github.com/betulaydurmuss/linkweaver/internal/stp"
)

// Start is when the capture begins.
var Start = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// Length is how long it runs.
const Length = 600 * time.Second

// Taps are the capture interfaces, one per segment.
var Taps = []string{"tap1", "tap2", "tap3", "tap4", "tap5", "tap6", "tap7", "tap8", "tap9", "tap10", "tap11", "tap12"}

// Frame is one frame of the demo, on interface Tap of Taps.
type Frame struct {
	At   time.Duration
	Tap  int
	Data []byte
}

// Policy is the campus's policy.
const Policy = `# The campus: two core switches, three access switches, a router and a lab.
root core-1 core-2 lab-1

device core-* acc-* rtr-* ap-* phone-* lab-*

# Desk ports of the access switches.
edge acc-1 Gi0/*
edge acc-2 Gi0/*
edge acc-3 Fa0/*

stp-version rstp
max-changes 4
`

func mac(n byte) frame.MAC { return frame.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, n} }

func ip(n byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, n}) }

// box is a device of the campus.
type box struct {
	name     string
	mac      frame.MAC
	prio     uint16
	version  uint8
	stp      bool
	cdp      bool
	lcaps    uint16
	ccaps    uint32
	platform string
	software string
	maxFrame int
	present  func(at float64) bool
}

func always(float64) bool { return true }

func (b *box) id() stp.BridgeID { return stp.BridgeID{Priority: b.prio, MAC: b.mac} }

// end is a box's port on one tap.
type end struct {
	box    *box
	short  string
	long   string
	desc   string
	pid    uint16
	cost   uint32
	native int
	duplex string
	mau    uint16
}

// wire is one tap: the ends heard on it.
type wire struct {
	tap  int
	ends []end
}

const (
	te, gi, fa    = 2, 4, 19
	mauTe, mauGi  = 35, 30
	mauGiHalf     = 29
	mauFa         = 16
	switchCaps    = lldp.CapBridge
	l3Caps        = lldp.CapBridge | lldp.CapRouter
	ciscoSwitch   = cdp.CapSwitch | cdp.CapIGMP
	ciscoL3Switch = cdp.CapSwitch | cdp.CapRouter | cdp.CapIGMP
)

// rogueUp is when the cheap switch is plugged in: three times in a minute.
func rogueUp(at float64) bool {
	return at >= 240 && at < 250 || at >= 262 && at < 275 || at >= 290 && at < 300
}

type campus struct {
	boxes []*box
	wires []wire
}

func build() *campus {
	core1 := &box{name: "core-1", mac: mac(0x01), prio: 4096, version: stp.VersionRSTP, stp: true, cdp: true, lcaps: l3Caps, ccaps: ciscoL3Switch,
		platform: "EX-9300-48P", software: "Example Network OS, Version 17.9.4", maxFrame: 9216, present: always}
	core2 := &box{name: "core-2", mac: mac(0x02), prio: 8192, version: stp.VersionRSTP, stp: true, cdp: true, lcaps: l3Caps, ccaps: ciscoL3Switch,
		platform: "EX-9300-48P", software: "Example Network OS, Version 17.9.4", maxFrame: 9216, present: always}
	acc1 := &box{name: "acc-1", mac: mac(0x11), prio: 32768, version: stp.VersionRSTP, stp: true, cdp: true, lcaps: switchCaps, ccaps: ciscoSwitch,
		platform: "EX-2960X-48", software: "Example Switch OS 15.2(7)E4", maxFrame: 9216, present: always}
	acc2 := &box{name: "acc-2", mac: mac(0x12), prio: 32768, version: stp.VersionRSTP, stp: true, cdp: true, lcaps: switchCaps, ccaps: ciscoSwitch,
		platform: "EX-2960X-48", software: "Example Switch OS 15.2(7)E4", maxFrame: 9216, present: always}
	acc3 := &box{name: "acc-3", mac: mac(0x13), prio: 32768, version: stp.VersionSTP, stp: true, cdp: true, lcaps: switchCaps, ccaps: ciscoSwitch,
		platform: "EX-2950-24", software: "Example Switch OS 12.2(55)SE", maxFrame: 1518, present: always}
	rtr := &box{name: "rtr-1", mac: mac(0x21), cdp: true, lcaps: lldp.CapRouter, ccaps: cdp.CapRouter,
		platform: "EX-4331", software: "Example Router OS 16.12.5", maxFrame: 1518, present: always}
	ap := &box{name: "ap-1", mac: mac(0x31), lcaps: lldp.CapAP | lldp.CapBridge, software: "Example AP 8.10.1", present: func(at float64) bool { return at < 360 }}
	phone := &box{name: "phone-7", mac: mac(0x41), lcaps: lldp.CapPhone | lldp.CapBridge, software: "Example Phone 12.8", present: always}
	printer := &box{name: "prn-3f", mac: mac(0x51), lcaps: lldp.CapStation, software: "Example Printer 4.1", present: always}
	rogue := &box{name: "", mac: mac(0x66), prio: 0, version: stp.VersionRSTP, stp: true, present: rogueUp}
	lab1 := &box{name: "lab-1", mac: mac(0x71), prio: 32768, version: stp.VersionRSTP, stp: true, lcaps: switchCaps,
		software: "Example Switch OS 15.2(7)E4", maxFrame: 1518, present: always}
	lab2 := &box{name: "lab-2", mac: mac(0x72), prio: 32768, version: stp.VersionRSTP, stp: true, lcaps: switchCaps,
		software: "Example Switch OS 15.2(7)E4", maxFrame: 1518, present: always}

	trunk := func(b *box, short, long, desc string, pid uint16, native int) end {
		return end{box: b, short: short, long: long, desc: desc, pid: pid, cost: te, native: native, duplex: "full", mau: mauTe}
	}
	access := func(b *box, short, long string, pid uint16, vlan int) end {
		return end{box: b, short: short, long: long, desc: "desk", pid: pid, cost: gi, native: vlan, duplex: "full", mau: mauGi}
	}
	host := func(b *box, port string) end {
		return end{box: b, short: port, desc: "uplink", duplex: "full", mau: mauGi}
	}
	return &campus{
		boxes: []*box{core1, core2, acc1, acc2, acc3, rtr, ap, phone, printer, rogue, lab1, lab2},
		wires: []wire{
			{0, []end{trunk(core1, "Te1/1/1", "TenGigabitEthernet1/1/1", "core-2", 0x8001, 1), trunk(core2, "Te1/1/1", "TenGigabitEthernet1/1/1", "core-1", 0x8001, 1)}},
			{1, []end{trunk(core1, "Te1/0/1", "TenGigabitEthernet1/0/1", "acc-1", 0x8011, 1), trunk(acc1, "Te0/1", "TenGigabitEthernet0/1", "core-1", 0x8031, 1)}},
			{2, []end{trunk(core2, "Te1/0/1", "TenGigabitEthernet1/0/1", "acc-1", 0x8011, 1), trunk(acc1, "Te0/2", "TenGigabitEthernet0/2", "core-2", 0x8032, 1)}},
			{3, []end{trunk(core1, "Te1/0/2", "TenGigabitEthernet1/0/2", "acc-2", 0x8012, 1), trunk(acc2, "Te0/1", "TenGigabitEthernet0/1", "core-1", 0x8031, 1)}},
			{4, []end{trunk(core2, "Te1/0/2", "TenGigabitEthernet1/0/2", "acc-2", 0x8012, 1), trunk(acc2, "Te0/2", "TenGigabitEthernet0/2", "core-2", 0x8032, 10)}},
			{5, []end{
				{box: core1, short: "Gi1/0/48", long: "GigabitEthernet1/0/48", desc: "rtr-1", pid: 0x8030, cost: gi, native: 1, duplex: "full", mau: mauGi},
				{box: rtr, short: "Gi0/0/0", long: "GigabitEthernet0/0/0", desc: "campus", duplex: "half", mau: mauGiHalf},
			}},
			{6, []end{
				{box: core2, short: "Gi1/0/3", long: "GigabitEthernet1/0/3", desc: "acc-3", pid: 0x8003, cost: gi, native: 1, duplex: "full", mau: mauGi},
				{box: acc3, short: "Gi0/1", long: "GigabitEthernet0/1", desc: "core-2", pid: 0x8019, cost: gi, native: 1, duplex: "full", mau: mauGi},
			}},
			{7, []end{access(acc1, "Gi0/5", "GigabitEthernet0/5", 0x8005, 10), {box: rogue, short: "port 1", pid: 0x8001, cost: gi}}},
			{8, []end{
				{box: acc3, short: "Fa0/7", long: "FastEthernet0/7", desc: "room 3F", pid: 0x8007, cost: fa, native: 10, duplex: "full", mau: mauFa},
				host(phone, "port 1"), host(printer, "eth0"),
			}},
			{9, []end{access(acc1, "Gi0/8", "GigabitEthernet0/8", 0x8008, 30), host(ap, "eth0")}},
			{10, []end{access(acc2, "Gi0/12", "GigabitEthernet0/12", 0x800c, 10)}},
			{11, []end{trunk(lab1, "Gi0/1", "GigabitEthernet0/1", "lab-2", 0x8001, 1), trunk(lab2, "Gi0/1", "GigabitEthernet0/1", "lab-1", 0x8001, 1)}},
		},
	}
}

// state is the spanning tree at one moment: each bridge's root and cost.
type state struct {
	root map[*box]*box
	cost map[*box]uint32
}

// solve works the tree out for the bridges present at, the way bridges
// would: the lowest bridge ID of each connected set is its root, and each
// bridge's cost is the cheapest path to it.
func (c *campus) solve(at float64) state {
	s := state{root: map[*box]*box{}, cost: map[*box]uint32{}}
	var bridges []*box
	for _, b := range c.boxes {
		if b.stp && b.present(at) {
			bridges = append(bridges, b)
		}
	}
	slices.SortFunc(bridges, func(x, y *box) int {
		if x.id().Value() < y.id().Value() {
			return -1
		}
		return 1
	})
	for _, r := range bridges {
		if s.root[r] != nil {
			continue
		}
		s.root[r], s.cost[r] = r, 0
		queue := []*box{r}
		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			for _, w := range c.wires {
				for _, a := range w.ends {
					if a.box != u {
						continue
					}
					for _, b := range w.ends {
						if b.box == u || !b.box.stp || !b.box.present(at) {
							continue
						}
						nc := s.cost[u] + b.cost
						if old, seen := s.cost[b.box]; !seen || s.root[b.box] != r || nc < old {
							s.root[b.box], s.cost[b.box] = r, nc
							queue = append(queue, b.box)
						}
					}
				}
			}
		}
	}
	return s
}

// designated returns the end of a wire that sends BPDUs: the bridge with
// the best root, cost, ID and port among those present, or nil.
func (s state) designated(w wire, at float64) *end {
	var best *end
	for i := range w.ends {
		e := &w.ends[i]
		if !e.box.stp || !e.box.present(at) {
			continue
		}
		if best == nil || s.better(e, best) {
			best = e
		}
	}
	return best
}

func (s state) better(a, b *end) bool {
	ra, rb := s.root[a.box].id().Value(), s.root[b.box].id().Value()
	if ra != rb {
		return ra < rb
	}
	if s.cost[a.box] != s.cost[b.box] {
		return s.cost[a.box] < s.cost[b.box]
	}
	if a.box.id().Value() != b.box.id().Value() {
		return a.box.id().Value() < b.box.id().Value()
	}
	return a.pid < b.pid
}

type gen struct {
	c      *campus
	frames []Frame
}

func (g *gen) emit(at float64, tap int, data []byte) {
	g.frames = append(g.frames, Frame{At: time.Duration(at * float64(time.Second)), Tap: tap, Data: data})
}

// Frames returns the demo's frames in time order.
func Frames() []Frame {
	g := &gen{c: build()}
	g.spanningTree()
	g.discovery()
	g.noise()
	slices.SortStableFunc(g.frames, func(a, b Frame) int {
		if a.At != b.At {
			if a.At < b.At {
				return -1
			}
			return 1
		}
		return a.Tap - b.Tap
	})
	return g.frames
}

// changeAt lists the moments the set of bridges changes.
var changeAt = []float64{240, 250, 262, 275, 290, 300}

func (g *gen) spanningTree() {
	for at := 0.0; at < Length.Seconds(); at += 2 {
		s := g.c.solve(at)
		tc := false
		for _, ch := range changeAt {
			if at >= ch && at < ch+4 {
				tc = true
			}
		}
		for _, w := range g.c.wires {
			d := s.designated(w, at)
			if d == nil {
				continue
			}
			version := d.box.version
			for _, e := range w.ends {
				if e.box.stp && e.box.present(at) && e.box.version == stp.VersionSTP {
					version = stp.VersionSTP
				}
			}
			b := stp.BPDU{
				Version: version, Type: stp.TypeRST, Flags: stp.Flags("designated", tc),
				Root: s.root[d.box].id(), Cost: s.cost[d.box], Bridge: d.box.id(), Port: d.pid,
				MaxAge: 20 * time.Second, Hello: 2 * time.Second, FwdDelay: 15 * time.Second,
			}
			if s.cost[d.box] > 0 {
				b.MsgAge = time.Second
			}
			if version == stp.VersionSTP {
				b.Type, b.Flags = stp.TypeConfig, 0
				if tc {
					b.Flags = stp.FlagTC
				}
			}
			g.emit(at+0.01*float64(w.tap), w.tap, frame.Build(frame.STP, d.box.mac, 0, stp.Marshal(b)))
		}
	}
}

func (g *gen) discovery() {
	for _, w := range g.c.wires {
		for i, e := range w.ends {
			if e.box.name == "" {
				continue
			}
			off := float64(w.tap)*1.7 + float64(i)*0.6
			for at := off; at < Length.Seconds(); at += 30 {
				if e.box.present(at) {
					g.emit(at, w.tap, frame.Build(frame.LLDP, e.box.mac, 0, lldp.Marshal(g.lldp(e))))
				}
			}
			if !e.box.cdp {
				continue
			}
			for at := off + 5; at < Length.Seconds(); at += 60 {
				g.emit(at, w.tap, frame.Build(frame.CDP, e.box.mac, 0, cdp.Marshal(g.cdp(e))))
			}
		}
	}
}

func (g *gen) lldp(e end) lldp.Advert {
	b := e.box
	a := lldp.Advert{
		Chassis: lldp.ID{Subtype: lldp.ChassisMAC, Value: b.mac.String()},
		Port:    lldp.ID{Subtype: lldp.PortName, Value: e.short},
		TTL:     120, PortDesc: e.desc, SysName: b.name, SysDesc: b.software,
		Caps: b.lcaps, Enabled: b.lcaps, PVID: e.native, MAU: e.mau, AutoNeg: true, MaxFrame: b.maxFrame,
	}
	if b.stp || b.cdp {
		a.Mgmt = []netip.Addr{ip(b.mac[5])}
	}
	if e.desc == "desk" || e.desc == "room 3F" {
		a.VLANs = []lldp.VLAN{{ID: e.native, Name: map[int]string{10: "staff", 30: "wireless"}[e.native]}}
	}
	return a
}

func (g *gen) cdp(e end) cdp.Advert {
	b := e.box
	return cdp.Advert{
		Version: 2, TTL: 180, DeviceID: b.name + ".campus.example.net", PortID: e.long,
		Addresses: []netip.Addr{ip(b.mac[5])}, Mgmt: []netip.Addr{ip(b.mac[5])},
		Caps: b.ccaps, Software: b.software, Platform: b.platform, VTPDomain: "campus",
		NativeVLAN: e.native, Duplex: e.duplex,
	}
}

// noise adds a host's broadcasts and a fuzzer's broken LLDP on the desk
// port of acc-2.
func (g *gen) noise() {
	for at := 3.0; at < Length.Seconds(); at += 15 {
		g.emit(at, 10, frame.Build(frame.Other, mac(0x98), 0, []byte("who has 192.0.2.1")))
	}
	for i := range 3 {
		g.emit(100+float64(i), 10, frame.Build(frame.LLDP, mac(0x99), 0, []byte{0x02, 0x07, 0x04, 0xff}))
	}
}

// WritePcap writes the demo as a pcapng file with one interface per tap.
func WritePcap(w io.Writer) (int, error) {
	g, err := pcap.NewNGWriter(w)
	if err != nil {
		return 0, err
	}
	for _, name := range Taps {
		if _, err := g.AddInterface(pcap.LinkEthernet, name); err != nil {
			return 0, err
		}
	}
	frames := Frames()
	for _, f := range frames {
		if err := g.Write(f.Tap, Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay calls fn with the demo's frames as they would arrive, speed times
// faster than real time, until they run out or ctx is done.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(Packet(f))
	}
}

// Packet turns a demo frame into a captured packet.
func Packet(f Frame) pcap.Packet {
	return pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet, Interface: f.Tap, IfName: Taps[f.Tap]}
}
