package weave

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/cdp"
	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/stp"
)

// model is everything derived from the speakers. It is rebuilt when
// frames arrived since it was last built.
type model struct {
	devices  []*device
	byID     map[string]*device
	devOf    map[*speaker]*device
	portOf   map[*speaker]*port
	segs     []*segView
	links    []*link
	trees    []*tree
	findings []Finding
}

type device struct {
	id, name   string
	names      []string
	speakers   []*speaker
	ports      []*port
	role       string
	platform   string
	software   string
	chassis    string
	mgmt       []string
	caps       []string
	protocols  map[string]bool
	bridgeMACs []frame.MAC
	first      time.Time
	last       time.Time
}

type port struct {
	dev      *device
	name     string
	alt      string
	desc     string
	key      string
	speakers []*speaker
	segs     []*segView
	role     string
	inferred bool
}

type segView struct {
	seg     *segment
	devices []*device
}

type link struct {
	id       string
	seg      *segView
	a, b     *port
	mismatch []string
	native   bool
	duplex   bool
	mtu      bool
	blocked  *device
}

type tree struct {
	vlan     int
	root     stp.BridgeID
	rootDev  *device
	claims   map[uint64]int
	ids      map[uint64]stp.BridgeID
	bridges  []*bridge
	changes  []Change
	moves    []Change
	versions []string
}

type bridge struct {
	dev     *device
	last    stp.BPDU
	lastAt  time.Time
	ports   []string
	n, tcs  int
	changes int
	vers    map[string]bool
	alive   bool
}

// uf is a union-find over identity keys. A set may hold at most one
// chassis: two sets with different chassis are never joined by a name.
type uf struct {
	parent  map[string]string
	chassis map[string]string
}

func (u *uf) find(k string) string {
	if _, ok := u.parent[k]; !ok {
		u.parent[k] = k
	}
	for u.parent[k] != k {
		u.parent[k] = u.parent[u.parent[k]]
		k = u.parent[k]
	}
	return k
}

func (u *uf) union(a, b string, byName bool) {
	ra, rb := u.find(a), u.find(b)
	if ra == rb {
		return
	}
	ca, cb := u.chassis[ra], u.chassis[rb]
	if byName && ca != "" && cb != "" && ca != cb {
		return
	}
	u.parent[rb] = ra
	if ca == "" {
		u.chassis[ra] = cb
	}
}

// base is the first label of a host name, lower case; addresses are kept.
func base(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if _, err := netip.ParseAddr(n); err == nil {
		return n
	}
	if i := strings.IndexByte(n, '.'); i > 0 {
		return n[:i]
	}
	return n
}

func vlans(sp *speaker) []int {
	vs := make([]int, 0, len(sp.bpdus))
	for v := range sp.bpdus {
		vs = append(vs, v)
	}
	slices.Sort(vs)
	return vs
}

// identity returns a speaker's own keys: its chassis or bridge addresses,
// and its names.
func identity(sp *speaker) (own, names []string, chassis string) {
	if a := sp.lldp; a != nil {
		if a.Chassis.Subtype == lldp.ChassisMAC {
			chassis = "mac:" + a.Chassis.Value
		} else {
			chassis = "chassis:" + strings.ToLower(a.Chassis.Value)
		}
		own = append(own, chassis)
		if a.SysName != "" {
			names = append(names, "name:"+base(a.SysName))
		}
	}
	if a := sp.cdp; a != nil {
		names = append(names, "name:"+base(a.DeviceID))
	}
	for _, v := range vlans(sp) {
		if m := sp.bpdus[v].last.Bridge.MAC; !m.IsZero() {
			own = append(own, "mac:"+m.String())
		}
	}
	if len(own) == 0 {
		own = append(own, "src:"+sp.seg.key+"/"+sp.mac.String())
	}
	return own, names, chassis
}

func (w *Weave) derive() *model {
	if w.model != nil && w.modelVer == w.version {
		return w.model
	}
	m := &model{byID: map[string]*device{}, devOf: map[*speaker]*device{}, portOf: map[*speaker]*port{}}
	var all []*speaker
	for _, s := range w.order {
		all = append(all, s.order...)
	}
	u := &uf{parent: map[string]string{}, chassis: map[string]string{}}
	first := map[*speaker]string{}
	for _, sp := range all {
		own, _, chassis := identity(sp)
		first[sp] = own[0]
		if chassis != "" && u.chassis[u.find(chassis)] == "" {
			u.chassis[u.find(chassis)] = chassis
		}
		for _, k := range own[1:] {
			u.union(own[0], k, false)
		}
	}
	for _, sp := range all {
		_, names, _ := identity(sp)
		for _, k := range names {
			u.union(first[sp], k, true)
		}
	}
	byRoot := map[string]*device{}
	for _, sp := range all {
		r := u.find(first[sp])
		d := byRoot[r]
		if d == nil {
			d = &device{protocols: map[string]bool{}}
			byRoot[r] = d
			m.devices = append(m.devices, d)
		}
		d.speakers = append(d.speakers, sp)
		m.devOf[sp] = d
	}
	for _, d := range m.devices {
		w.describe(d)
		id := d.id
		for n := 2; m.byID[id] != nil; n++ {
			id = fmt.Sprintf("%s-%d", d.id, n)
		}
		d.id = id
		m.byID[id] = d
		w.ports(m, d)
	}
	for _, s := range w.order {
		sv := &segView{seg: s}
		for _, sp := range s.order {
			if d := m.devOf[sp]; !slices.Contains(sv.devices, d) {
				sv.devices = append(sv.devices, d)
			}
			if p := m.portOf[sp]; !slices.Contains(p.segs, sv) {
				p.segs = append(p.segs, sv)
			}
		}
		m.segs = append(m.segs, sv)
	}
	m.linkUp()
	m.treesUp(all, w.last)
	m.roles(w.last)
	m.findings = w.check(m)
	w.model, w.modelVer = m, w.version
	return m
}

// describe fills in a device's names and attributes from its speakers.
func (w *Weave) describe(d *device) {
	var lcaps uint16
	var ccaps uint32
	addName := func(n string) {
		if n != "" && !slices.Contains(d.names, n) {
			d.names = append(d.names, n)
		}
	}
	addMgmt := func(ips []netip.Addr) {
		for _, ip := range ips {
			if s := ip.String(); !slices.Contains(d.mgmt, s) {
				d.mgmt = append(d.mgmt, s)
			}
		}
	}
	for _, sp := range d.speakers {
		if d.first.IsZero() || sp.first.Before(d.first) {
			d.first = sp.first
		}
		if sp.last.After(d.last) {
			d.last = sp.last
		}
		if a := sp.lldp; a != nil {
			d.protocols["lldp"] = true
			if d.name == "" {
				d.name = a.SysName
			}
			if d.chassis == "" {
				d.chassis = a.Chassis.Value
			}
			if d.software == "" {
				d.software = a.SysDesc
			}
			addName(a.SysName)
			addName(base(a.SysName))
			addName(a.Chassis.Value)
			caps := a.Enabled
			if caps == 0 {
				caps = a.Caps
			}
			lcaps |= caps
			addMgmt(a.Mgmt)
		}
		if a := sp.cdp; a != nil {
			d.protocols["cdp"] = true
			if d.name == "" {
				d.name = a.DeviceID
			}
			if a.Software != "" {
				d.software = a.Software
			}
			if d.platform == "" {
				d.platform = a.Platform
			}
			addName(a.DeviceID)
			addName(base(a.DeviceID))
			ccaps |= a.Caps
			addMgmt(a.Mgmt)
			addMgmt(a.Addresses)
		}
		for _, v := range vlans(sp) {
			st := sp.bpdus[v]
			for p := range st.versions {
				d.protocols[p] = true
			}
			if mac := st.last.Bridge.MAC; !mac.IsZero() && !slices.Contains(d.bridgeMACs, mac) {
				d.bridgeMACs = append(d.bridgeMACs, mac)
				addName(mac.String())
			}
		}
		addName(sp.mac.String())
	}
	for _, c := range lldp.CapNames(lcaps) {
		if !slices.Contains(d.caps, c) {
			d.caps = append(d.caps, c)
		}
	}
	for _, c := range cdp.CapNames(ccaps) {
		if c == "switch" {
			c = "bridge"
		}
		if !slices.Contains(d.caps, c) {
			d.caps = append(d.caps, c)
		}
	}
	has := func(c string) bool { return slices.Contains(d.caps, c) }
	switch {
	case has("telephone") || has("phone"):
		d.role = "phone"
	case has("wlan-ap"):
		d.role = "ap"
	case has("bridge") || len(d.bridgeMACs) > 0:
		d.role = "switch"
	case has("router"):
		d.role = "router"
	case has("station") || has("host"):
		d.role = "host"
	default:
		d.role = "device"
	}
	switch {
	case d.name != "":
		d.id = base(d.name)
	case len(d.bridgeMACs) > 0:
		d.id = d.bridgeMACs[0].String()
	default:
		d.id = d.speakers[0].mac.String()
	}
}

// ports groups a device's speakers into ports by port name.
func (w *Weave) ports(m *model, d *device) {
	for _, sp := range d.speakers {
		name, alt, desc := portName(sp)
		key := policy.PortKey(name)
		var p *port
		for _, q := range d.ports {
			if q.key == key {
				p = q
				break
			}
		}
		if p == nil {
			p = &port{dev: d, name: name, alt: alt, desc: desc, key: key}
			d.ports = append(d.ports, p)
		}
		p.speakers = append(p.speakers, sp)
		m.portOf[sp] = p
	}
}

func portName(sp *speaker) (name, alt, desc string) {
	if a := sp.lldp; a != nil {
		desc = a.PortDesc
		name = a.Port.Value
		if (a.Port.Subtype == lldp.PortMAC || a.Port.Subtype == lldp.PortAddr) && a.PortDesc != "" {
			name = a.PortDesc
		}
	}
	if c := sp.cdp; c != nil && c.PortID != "" {
		switch {
		case name == "":
			name = c.PortID
		case policy.PortKey(c.PortID) != policy.PortKey(name):
			alt = c.PortID
		}
	}
	if name == "" {
		for _, v := range vlans(sp) {
			if st := sp.bpdus[v]; st.last.Port != 0 {
				name = "port " + stp.PortString(st.last.Port)
				break
			}
		}
	}
	if name == "" {
		name = sp.mac.String()
	}
	return name, alt, desc
}

// linkUp makes a link of every segment where exactly two devices spoke.
func (m *model) linkUp() {
	seen := map[string]*link{}
	for _, sv := range m.segs {
		if len(sv.devices) != 2 {
			continue
		}
		var pa, pb *port
		for _, sp := range sv.seg.order {
			p := m.portOf[sp]
			switch {
			case p.dev == sv.devices[0] && pa == nil:
				pa = p
			case p.dev == sv.devices[1] && pb == nil:
				pb = p
			}
		}
		key := pa.dev.id + "|" + pa.key + "|" + pb.dev.id + "|" + pb.key
		if seen[key] != nil {
			continue
		}
		l := &link{id: fmt.Sprintf("l%d", len(m.links)+1), seg: sv, a: pa, b: pb}
		seen[key] = l
		na, nb := nativeOf(pa), nativeOf(pb)
		if na != 0 && nb != 0 && na != nb {
			l.native = true
			l.mismatch = append(l.mismatch, fmt.Sprintf("native VLAN %d / %d", na, nb))
		}
		da, db := duplexOf(pa), duplexOf(pb)
		if da != "" && db != "" && da != db {
			l.duplex = true
			l.mismatch = append(l.mismatch, fmt.Sprintf("duplex %s / %s", da, db))
		}
		fa, fb := maxFrameOf(pa), maxFrameOf(pb)
		if fa != 0 && fb != 0 && fa != fb {
			l.mtu = true
			l.mismatch = append(l.mismatch, fmt.Sprintf("max frame %d / %d", fa, fb))
		}
		if sa, sb := speedOf(pa), speedOf(pb); sa != 0 && sb != 0 && sa != sb {
			l.mismatch = append(l.mismatch, fmt.Sprintf("speed %s / %s", speedText(sa), speedText(sb)))
		}
		m.links = append(m.links, l)
	}
}

func (p *port) lldp() *lldp.Advert {
	for _, sp := range p.speakers {
		if sp.lldp != nil {
			return sp.lldp
		}
	}
	return nil
}

func (p *port) cdp() *cdp.Advert {
	for _, sp := range p.speakers {
		if sp.cdp != nil {
			return sp.cdp
		}
	}
	return nil
}

func nativeOf(p *port) int {
	if c := p.cdp(); c != nil && c.NativeVLAN != 0 {
		return c.NativeVLAN
	}
	if a := p.lldp(); a != nil {
		return a.PVID
	}
	return 0
}

func duplexOf(p *port) string {
	if c := p.cdp(); c != nil && c.Duplex != "" {
		return c.Duplex
	}
	if a := p.lldp(); a != nil {
		_, d := lldp.Speed(a.MAU)
		return d
	}
	return ""
}

func speedOf(p *port) int {
	if a := p.lldp(); a != nil {
		s, _ := lldp.Speed(a.MAU)
		return s
	}
	return 0
}

func maxFrameOf(p *port) int {
	if a := p.lldp(); a != nil {
		return a.MaxFrame
	}
	return 0
}

func speedText(mbps int) string {
	if mbps >= 1000 {
		return fmt.Sprintf("%dG", mbps/1000)
	}
	return fmt.Sprintf("%dM", mbps)
}

// treesUp builds one spanning tree for each VLAN BPDUs were heard in.
// A bridge counts toward the root at the end only when it was heard in
// the last half minute.
const alive = 30 * time.Second

func (m *model) treesUp(all []*speaker, end time.Time) {
	byVLAN := map[int]*tree{}
	for _, sp := range all {
		for _, v := range vlans(sp) {
			st := sp.bpdus[v]
			t := byVLAN[v]
			if t == nil {
				t = &tree{vlan: v, claims: map[uint64]int{}, ids: map[uint64]stp.BridgeID{}}
				byVLAN[v] = t
				m.trees = append(m.trees, t)
			}
			d := m.devOf[sp]
			var br *bridge
			for _, b := range t.bridges {
				if b.dev == d {
					br = b
				}
			}
			if br == nil {
				br = &bridge{dev: d, vers: map[string]bool{}}
				t.bridges = append(t.bridges, br)
			}
			if st.last.Type != stp.TypeTCN && st.lastAt.After(br.lastAt) || br.last.Bridge.MAC.IsZero() {
				br.last, br.lastAt = st.last, st.lastAt
			}
			if st.last.Type != stp.TypeTCN && !st.last.Bridge.MAC.IsZero() {
				br.ports = append(br.ports, m.portOf[sp].name)
			}
			br.n += st.n
			br.tcs += st.tcs
			br.changes += len(st.claims)
			for p := range st.versions {
				br.vers[p] = true
			}
			for _, c := range st.claims {
				t.changes = append(t.changes, Change{Time: c.at, Device: d.id, From: c.from.String(), To: c.to.String()})
			}
		}
	}
	slices.SortFunc(m.trees, func(a, b *tree) int { return cmp.Compare(a.vlan, b.vlan) })
	for _, t := range m.trees {
		vers := map[string]bool{}
		for _, br := range t.bridges {
			for p := range br.vers {
				vers[p] = true
			}
			if br.last.Bridge.MAC.IsZero() || br.lastAt.Before(end.Add(-alive)) {
				continue
			}
			br.alive = true
			t.claims[br.last.Root.Value()]++
			t.ids[br.last.Root.Value()] = br.last.Root
		}
		for p := range vers {
			t.versions = append(t.versions, p)
		}
		slices.Sort(t.versions)
		best, bestN := uint64(0), 0
		for v, n := range t.claims {
			if n > bestN || n == bestN && v < best {
				best, bestN = v, n
			}
		}
		for _, br := range t.bridges {
			if br.last.Root.Value() == best && bestN > 0 {
				t.root = br.last.Root
				break
			}
		}
		t.rootDev = m.deviceByMAC(t.root.MAC)
		slices.SortStableFunc(t.changes, func(a, b Change) int { return a.Time.Compare(b.Time) })
		for i := range t.changes {
			t.changes[i].ToDevice = m.nameForBridge(t.changes[i].To)
			t.changes[i].FromDevice = m.nameForBridge(t.changes[i].From)
		}
		t.moves = moves(t.changes)
	}
}

// moves folds root changes heard from many bridges into the moments the
// root moved: a change to the same root within 30 seconds of the last
// belongs to the same move.
func moves(changes []Change) []Change {
	var out []Change
	for _, c := range changes {
		if n := len(out); n > 0 && out[n-1].To == c.To && c.Time.Sub(out[n-1].Time) <= 30*time.Second {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (m *model) deviceByMAC(mac frame.MAC) *device {
	if mac.IsZero() {
		return nil
	}
	for _, d := range m.devices {
		if slices.Contains(d.bridgeMACs, mac) {
			return d
		}
		if d.chassis == mac.String() {
			return d
		}
	}
	return nil
}

// nameForBridge returns the device id behind a bridge ID written as
// priority.mac, or "".
func (m *model) nameForBridge(id string) string {
	_, mac, ok := strings.Cut(id, ".")
	if !ok {
		return ""
	}
	a, err := frame.ParseMAC(mac)
	if err != nil {
		return ""
	}
	if d := m.deviceByMAC(a); d != nil {
		return d.id
	}
	return ""
}

// roles gives each port its spanning tree role in the first tree: the
// role its BPDUs claim, or for a silent port on a link to a designated
// port, root for the best such link of its bridge and alternate for the
// others.
func (m *model) roles(end time.Time) {
	if len(m.trees) == 0 {
		return
	}
	t := m.trees[0]
	state := func(p *port) *bpduState {
		for _, sp := range p.speakers {
			if st := sp.bpdus[t.vlan]; st != nil && st.last.Type != stp.TypeTCN && !st.last.Bridge.MAC.IsZero() && !st.lastAt.Before(end.Add(-alive)) {
				return st
			}
		}
		return nil
	}
	for _, d := range m.devices {
		for _, p := range d.ports {
			if st := state(p); st != nil {
				p.role = st.last.Role()
			}
		}
	}
	type cand struct {
		l    *link
		p    *port
		peer *bpduState
	}
	silent := map[*device][]cand{}
	for _, l := range m.links {
		sa, sb := state(l.a), state(l.b)
		switch {
		case sa != nil && sb == nil && sa.last.Root == t.root:
			silent[l.b.dev] = append(silent[l.b.dev], cand{l, l.b, sa})
		case sb != nil && sa == nil && sb.last.Root == t.root:
			silent[l.a.dev] = append(silent[l.a.dev], cand{l, l.a, sb})
		}
		switch {
		case l.a.role == "alternate":
			l.blocked = l.a.dev
		case l.b.role == "alternate":
			l.blocked = l.b.dev
		}
	}
	isBridge := map[*device]bool{}
	for _, br := range t.bridges {
		isBridge[br.dev] = true
	}
	for d, cs := range silent {
		if t.rootDev == d || !isBridge[d] {
			continue
		}
		slices.SortFunc(cs, func(x, y cand) int {
			return cmp.Or(cmp.Compare(x.peer.last.Cost, y.peer.last.Cost),
				cmp.Compare(x.peer.last.Bridge.Value(), y.peer.last.Bridge.Value()),
				cmp.Compare(x.peer.last.Port, y.peer.last.Port))
		})
		for i, c := range cs {
			c.p.inferred = true
			if i == 0 {
				c.p.role = "root"
				continue
			}
			c.p.role = "alternate"
			c.l.blocked = d
		}
	}
}

// names returns what a device may be called in a policy.
func (d *device) policyNames() []string { return d.names }

func (p *port) label() string { return p.dev.id + " " + p.name }

func (l *link) label() string { return l.a.label() + " - " + l.b.label() }

func (t *tree) label() string {
	if t.vlan == 0 {
		return "spanning tree"
	}
	return fmt.Sprintf("VLAN %d tree", t.vlan)
}
