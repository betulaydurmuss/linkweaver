package weave

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
)

// Change is a bridge naming a new root.
type Change struct {
	Time time.Time `json:"time"`
	// Device is the bridge that changed its mind.
	Device     string `json:"device"`
	From       string `json:"from"`
	To         string `json:"to"`
	FromDevice string `json:"from_device"`
	ToDevice   string `json:"to_device"`
}

// Summary is the capture in numbers.
type Summary struct {
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Duration   float64   `json:"duration"`
	Frames     int       `json:"frames"`
	LLDP       int       `json:"lldp"`
	CDP        int       `json:"cdp"`
	BPDUs      int       `json:"bpdus"`
	Other      int       `json:"other"`
	Segments   int       `json:"segments"`
	Devices    int       `json:"devices"`
	Switches   int       `json:"switches"`
	Links      int       `json:"links"`
	Blocked    int       `json:"blocked"`
	Trees      int       `json:"trees"`
	Root       string    `json:"root"`
	RootDevice string    `json:"root_device"`
	RootMoves  int       `json:"root_moves"`
	Changes    int       `json:"changes"`
	Malformed  int       `json:"malformed"`
	Dropped    int       `json:"dropped"`
	Bad        int       `json:"bad"`
	Warn       int       `json:"warn"`
	Info       int       `json:"info"`
}

// Device is one box, however many ports and protocols it was heard on.
type Device struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	Platform  string    `json:"platform"`
	Software  string    `json:"software"`
	Chassis   string    `json:"chassis"`
	Mgmt      []string  `json:"mgmt"`
	Caps      []string  `json:"caps"`
	Protocols []string  `json:"protocols"`
	Ports     int       `json:"ports"`
	Neighbors []string  `json:"neighbors"`
	Bridge    string    `json:"bridge"`
	Priority  int       `json:"priority"`
	Root      bool      `json:"root"`
	Level     string    `json:"level"`
	Findings  int       `json:"findings"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

// End is one end of a link: a device and its port.
type End struct {
	Device string `json:"device"`
	Port   string `json:"port"`
}

// Port is one port of a device, as it was heard.
type Port struct {
	Name        string      `json:"name"`
	Alt         string      `json:"alt,omitempty"`
	Desc        string      `json:"desc,omitempty"`
	Segments    []string    `json:"segments"`
	SegmentKeys []string    `json:"segment_keys"`
	Neighbors   []End       `json:"neighbors"`
	Protocols   []string    `json:"protocols"`
	Native      int         `json:"native"`
	Duplex      string      `json:"duplex"`
	Speed       int         `json:"speed"`
	MaxFrame    int         `json:"max_frame"`
	VLANs       []lldp.VLAN `json:"vlans"`
	Role        string      `json:"role"`
	Inferred    bool        `json:"inferred"`
	Edge        bool        `json:"edge"`
	TTL         int         `json:"ttl"`
	Last        time.Time   `json:"last"`
	Level       string      `json:"level"`
}

// Bridge is what one device said in one spanning tree.
type Bridge struct {
	Device      string   `json:"device"`
	ID          string   `json:"id"`
	Priority    int      `json:"priority"`
	Root        string   `json:"root"`
	RootDevice  string   `json:"root_device"`
	Cost        uint32   `json:"cost"`
	Versions    []string `json:"versions"`
	Ports       []string `json:"ports"`
	BPDUs       int      `json:"bpdus"`
	TCs         int      `json:"tcs"`
	RootChanges int      `json:"root_changes"`
	IsRoot      bool     `json:"is_root"`
	Hello       float64  `json:"hello"`
	Level       string   `json:"level"`
}

// DeviceDetail is one device in full.
type DeviceDetail struct {
	Device
	Names    []string  `json:"names"`
	PortList []Port    `json:"port_list"`
	Bridges  []Tree    `json:"trees"`
	Findings []Finding `json:"findings"`
}

// Link joins two devices that were heard on one segment.
type Link struct {
	ID         string    `json:"id"`
	Segment    string    `json:"segment"`
	SegmentKey string    `json:"segment_key"`
	A          End       `json:"a"`
	B          End       `json:"b"`
	Protocols  []string  `json:"protocols"`
	Mismatch   []string  `json:"mismatch"`
	Speed      int       `json:"speed"`
	Blocked    string    `json:"blocked"`
	Level      string    `json:"level"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
}

// Segment is one capture point.
type Segment struct {
	Key       string    `json:"key"`
	Label     string    `json:"label"`
	Kind      string    `json:"kind"`
	Frames    int       `json:"frames"`
	Devices   []string  `json:"devices"`
	Speakers  int       `json:"speakers"`
	Protocols []string  `json:"protocols"`
	Level     string    `json:"level"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

// Tree is one spanning tree: the plain one, or one VLAN's in PVST+.
type Tree struct {
	VLAN         int      `json:"vlan"`
	Label        string   `json:"label"`
	Root         string   `json:"root"`
	RootDevice   string   `json:"root_device"`
	RootPriority int      `json:"root_priority"`
	Versions     []string `json:"versions"`
	Bridges      []Bridge `json:"bridges"`
	Changes      []Change `json:"changes"`
	Moves        []Change `json:"moves"`
	Level        string   `json:"level"`
}

// Activity is the capture over time, in equal steps.
type Activity struct {
	Start time.Time `json:"start"`
	Step  float64   `json:"step"`
	LLDP  []int     `json:"lldp"`
	CDP   []int     `json:"cdp"`
	BPDU  []int     `json:"bpdu"`
	TC    []int     `json:"tc"`
}

// worst returns the worst level of the findings ok picks.
func worst(fs []Finding, ok func(Finding) bool) (string, int) {
	level, n := "", 0
	for _, f := range fs {
		if ok(f) {
			n++
			if Rank(f.Level) > Rank(level) {
				level = f.Level
			}
		}
	}
	return level, n
}

// deviceLevel is the worst finding about the device itself, one of its
// ports or one of its links; findings it only took part in do not count.
func (m *model) deviceLevel(id string) (string, int) {
	return worst(m.findings, func(f Finding) bool {
		switch f.Kind {
		case KindDevice, KindPort:
			return f.Ref == id
		case KindLink:
			return slices.Contains(f.Devices, id)
		}
		return false
	})
}

func protocols(sp *speaker) []string {
	var out []string
	if sp.lldp != nil {
		out = append(out, "lldp")
	}
	if sp.cdp != nil {
		out = append(out, "cdp")
	}
	vers := map[string]bool{}
	for _, st := range sp.bpdus {
		for v := range st.versions {
			vers[v] = true
		}
	}
	return append(out, slices.Sorted(maps.Keys(vers))...)
}

func addAll(dst []string, src ...string) []string {
	for _, s := range src {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// Summary returns the capture in numbers.
func (w *Weave) Summary() Summary {
	m := w.derive()
	s := Summary{
		Start: w.first, End: w.last, Frames: w.frames,
		LLDP: w.counts[frame.LLDP], CDP: w.counts[frame.CDP], BPDUs: w.counts[frame.STP] + w.counts[frame.PVST], Other: w.counts[frame.Other],
		Segments: len(m.segs), Devices: len(m.devices), Links: len(m.links), Trees: len(m.trees), Dropped: w.dropped,
	}
	if !w.first.IsZero() {
		s.Duration = w.last.Sub(w.first).Seconds()
	}
	for _, d := range m.devices {
		if d.role == "switch" {
			s.Switches++
		}
	}
	for _, l := range m.links {
		if l.blocked != nil {
			s.Blocked++
		}
	}
	if len(m.trees) > 0 {
		t := m.trees[0]
		if !t.root.MAC.IsZero() {
			s.Root = t.root.String()
		}
		s.RootDevice = devID(t.rootDev)
		s.RootMoves = len(t.moves)
	}
	for _, sec := range w.seconds {
		s.Changes += sec.tc
	}
	for _, mf := range w.malformed {
		s.Malformed += mf.n
	}
	for _, f := range m.findings {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		case Info:
			s.Info++
		}
	}
	return s
}

func (m *model) device(d *device) Device {
	v := Device{
		ID: d.id, Name: d.name, Role: d.role, Platform: d.platform, Software: d.software, Chassis: d.chassis,
		Mgmt: append([]string{}, d.mgmt...), Caps: append([]string{}, d.caps...), Ports: len(d.ports),
		Neighbors: []string{}, First: d.first, Last: d.last,
	}
	for _, p := range []string{"lldp", "cdp", "stp", "rstp", "mstp", "pvst"} {
		if d.protocols[p] {
			v.Protocols = append(v.Protocols, p)
		}
	}
	for _, sv := range m.segs {
		if !slices.Contains(sv.devices, d) {
			continue
		}
		for _, o := range sv.devices {
			if o != d {
				v.Neighbors = addAll(v.Neighbors, o.id)
			}
		}
	}
	for _, t := range m.trees {
		for _, br := range t.bridges {
			if br.dev == d && !br.last.Bridge.MAC.IsZero() && v.Bridge == "" {
				v.Bridge = br.last.Bridge.String()
				v.Priority = int(br.last.Bridge.Priority)
			}
		}
		if t.rootDev == d {
			v.Root = true
		}
	}
	v.Level, v.Findings = m.deviceLevel(d.id)
	return v
}

// Devices lists every device, switches first, then by name.
func (w *Weave) Devices() []Device {
	m := w.derive()
	out := make([]Device, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, m.device(d))
	}
	rank := map[string]int{"switch": 0, "router": 1, "ap": 2, "phone": 3, "host": 4, "device": 5}
	slices.SortStableFunc(out, func(a, b Device) int {
		return cmp.Or(cmp.Compare(rank[a.Role], rank[b.Role]), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func (m *model) port(p *port) Port {
	v := Port{
		Name: p.name, Alt: p.alt, Desc: p.desc, Segments: []string{}, SegmentKeys: []string{}, Neighbors: []End{},
		Native: nativeOf(p), Duplex: duplexOf(p), Speed: speedOf(p), MaxFrame: maxFrameOf(p),
		Role: p.role, Inferred: p.inferred,
	}
	for _, sp := range p.speakers {
		v.Protocols = addAll(v.Protocols, protocols(sp)...)
		if sp.last.After(v.Last) {
			v.Last = sp.last
		}
		if sp.lldp != nil {
			v.TTL = int(sp.lldp.TTL)
			v.VLANs = sp.lldp.VLANs
		} else if sp.cdp != nil {
			v.TTL = int(sp.cdp.TTL)
		}
	}
	for _, sv := range p.segs {
		v.Segments = append(v.Segments, sv.seg.label)
		v.SegmentKeys = append(v.SegmentKeys, sv.seg.key)
		for _, sp := range sv.seg.order {
			if o := m.portOf[sp]; o.dev != p.dev {
				e := End{Device: o.dev.id, Port: o.name}
				if !slices.Contains(v.Neighbors, e) {
					v.Neighbors = append(v.Neighbors, e)
				}
			}
		}
	}
	v.Level, _ = worst(m.findings, func(f Finding) bool { return f.Kind == KindPort && f.Subject == p.label() })
	return v
}

func (m *model) bridge(t *tree, br *bridge) Bridge {
	b := Bridge{
		Device: br.dev.id, Root: br.last.Root.String(), RootDevice: devID(m.deviceByMAC(br.last.Root.MAC)),
		Cost: br.last.Cost, Ports: br.ports, BPDUs: br.n, TCs: br.tcs, RootChanges: br.changes,
		Hello: br.last.Hello.Seconds(), Versions: slices.Sorted(maps.Keys(br.vers)),
	}
	if b.Ports == nil {
		b.Ports = []string{}
	}
	if !br.last.Bridge.MAC.IsZero() {
		b.ID, b.Priority = br.last.Bridge.String(), int(br.last.Bridge.Priority)
		b.IsRoot = br.last.Bridge.MAC == t.root.MAC
	} else {
		b.Root, b.RootDevice = "", ""
	}
	b.Level, _ = m.deviceLevel(br.dev.id)
	return b
}

func (m *model) tree(t *tree) Tree {
	v := Tree{
		VLAN: t.vlan, Label: t.label(), RootDevice: devID(t.rootDev), Versions: t.versions,
		Changes: append([]Change{}, t.changes...), Moves: append([]Change{}, t.moves...), Bridges: []Bridge{},
	}
	if !t.root.MAC.IsZero() {
		v.Root, v.RootPriority = t.root.String(), int(t.root.Priority)
	}
	for _, br := range t.bridges {
		v.Bridges = append(v.Bridges, m.bridge(t, br))
	}
	slices.SortStableFunc(v.Bridges, func(a, b Bridge) int {
		return cmp.Or(-cmp.Compare(boolInt(a.IsRoot), boolInt(b.IsRoot)), cmp.Compare(a.Cost, b.Cost), cmp.Compare(a.Device, b.Device))
	})
	v.Level, _ = worst(m.findings, func(f Finding) bool { return f.Kind == KindTree && f.Ref == strconv.Itoa(t.vlan) })
	return v
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Device returns one device in full.
func (w *Weave) Device(id string) (DeviceDetail, bool) {
	m := w.derive()
	d := m.byID[id]
	if d == nil {
		return DeviceDetail{}, false
	}
	v := DeviceDetail{Device: m.device(d), Names: append([]string{}, d.names...), PortList: []Port{}, Bridges: []Tree{}, Findings: []Finding{}}
	for _, p := range d.ports {
		pv := m.port(p)
		pv.Edge = w.opts.Policy.IsEdge(d.names, p.name) || w.opts.Policy.IsEdge(d.names, p.alt)
		v.PortList = append(v.PortList, pv)
	}
	for _, t := range m.trees {
		for _, br := range t.bridges {
			if br.dev == d {
				tv := m.tree(t)
				tv.Bridges = []Bridge{m.bridge(t, br)}
				tv.Changes = nil
				for _, c := range t.changes {
					if c.Device == d.id {
						tv.Changes = append(tv.Changes, c)
					}
				}
				if tv.Changes == nil {
					tv.Changes = []Change{}
				}
				v.Bridges = append(v.Bridges, tv)
			}
		}
	}
	for _, f := range m.findings {
		if slices.Contains(f.Devices, id) {
			v.Findings = append(v.Findings, f)
		}
	}
	return v, true
}

// Links lists the links in the order their segments were first heard.
func (w *Weave) Links() []Link {
	m := w.derive()
	out := make([]Link, 0, len(m.links))
	for _, l := range m.links {
		v := Link{
			ID: l.id, Segment: l.seg.seg.label, SegmentKey: l.seg.seg.key,
			A: End{Device: l.a.dev.id, Port: l.a.name}, B: End{Device: l.b.dev.id, Port: l.b.name},
			Mismatch: append([]string{}, l.mismatch...), First: l.seg.seg.first, Last: l.seg.seg.last,
		}
		for _, sp := range l.seg.seg.order {
			v.Protocols = addAll(v.Protocols, protocols(sp)...)
		}
		if sa, sb := speedOf(l.a), speedOf(l.b); sa != 0 {
			v.Speed = min(sa, cmp.Or(sb, sa))
		} else {
			v.Speed = sb
		}
		if l.blocked != nil {
			v.Blocked = l.blocked.id
		}
		v.Level, _ = worst(m.findings, func(f Finding) bool {
			return f.Kind == KindLink && f.Ref == l.id || f.Kind == KindPort && (f.Subject == l.a.label() || f.Subject == l.b.label())
		})
		out = append(out, v)
	}
	return out
}

// Segments lists the capture points in the order they were first heard.
func (w *Weave) Segments() []Segment {
	m := w.derive()
	out := make([]Segment, 0, len(m.segs))
	for _, sv := range m.segs {
		v := Segment{
			Key: sv.seg.key, Label: sv.seg.label, Frames: sv.seg.frames, Devices: []string{}, Protocols: []string{},
			Speakers: len(sv.seg.order), First: sv.seg.first, Last: sv.seg.last,
		}
		for _, d := range sv.devices {
			v.Devices = append(v.Devices, d.id)
		}
		for _, sp := range sv.seg.order {
			v.Protocols = addAll(v.Protocols, protocols(sp)...)
		}
		switch len(sv.devices) {
		case 0:
			v.Kind = "quiet"
		case 1:
			v.Kind = "stub"
		case 2:
			v.Kind = "link"
		default:
			v.Kind = "shared"
		}
		v.Level, _ = worst(m.findings, func(f Finding) bool { return f.Kind == KindSegment && f.Ref == sv.seg.key })
		out = append(out, v)
	}
	return out
}

// Trees lists the spanning trees, the plain one first, then by VLAN.
func (w *Weave) Trees() []Tree {
	m := w.derive()
	out := make([]Tree, 0, len(m.trees))
	for _, t := range m.trees {
		out = append(out, m.tree(t))
	}
	return out
}

// Findings lists the findings, worst checks first.
func (w *Weave) Findings() []Finding {
	return append([]Finding{}, w.derive().findings...)
}

// maxSteps is how many steps an activity has at most.
const maxSteps = 120

// Activity returns discovery, BPDUs and topology changes over time.
func (w *Weave) Activity() Activity {
	a := Activity{Start: w.first, Step: 1, LLDP: []int{}, CDP: []int{}, BPDU: []int{}, TC: []int{}}
	secs := w.sortedSeconds()
	if len(secs) == 0 {
		return a
	}
	span := secs[len(secs)-1] - secs[0] + 1
	step := (span + maxSteps - 1) / maxSteps
	n := int((span + step - 1) / step)
	a.Start, a.Step = time.Unix(secs[0], 0).UTC(), float64(step)
	a.LLDP, a.CDP, a.BPDU, a.TC = make([]int, n), make([]int, n), make([]int, n), make([]int, n)
	for _, k := range secs {
		i := int((k - secs[0]) / step)
		s := w.seconds[k]
		a.LLDP[i] += s.lldp
		a.CDP[i] += s.cdp
		a.BPDU[i] += s.bpdu
		a.TC[i] += s.tc
	}
	return a
}
