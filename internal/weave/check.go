package weave

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/stp"
)

// Finding is one problem found, about one subject.
type Finding struct {
	Code    string `json:"code"`
	Level   string `json:"level"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	// Ref is what the panel links to: a device id, a link id, a segment
	// key or a tree's VLAN.
	Ref     string    `json:"ref"`
	Detail  string    `json:"detail"`
	Devices []string  `json:"devices"`
	Count   int       `json:"count"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

type checker struct {
	w   *Weave
	m   *model
	out []Finding
}

func (c *checker) add(code, kind, subject, ref, detail string, devs []*device, count int, first, last time.Time) {
	ch := CheckFor(code)
	ids := []string{}
	for _, d := range devs {
		if d != nil && !slices.Contains(ids, d.id) {
			ids = append(ids, d.id)
		}
	}
	c.out = append(c.out, Finding{
		Code: code, Level: ch.Level, Title: ch.Title, Kind: kind, Subject: subject, Ref: ref,
		Detail: detail, Devices: ids, Count: count, First: first, Last: last,
	})
}

func (w *Weave) check(m *model) []Finding {
	c := &checker{w: w, m: m}
	p := w.opts.Policy
	for _, t := range m.trees {
		c.roots(t)
	}
	c.edges()
	for _, l := range m.links {
		devs := []*device{l.a.dev, l.b.dev}
		first, last := linkTimes(l)
		if l.native {
			c.add("native-vlan-mismatch", KindLink, l.label(), l.id,
				fmt.Sprintf("%s carries VLAN %d untagged and %s VLAN %d", l.a.label(), nativeOf(l.a), l.b.label(), nativeOf(l.b)), devs, 1, first, last)
		}
	}
	if p.HasDevices() {
		for _, d := range m.devices {
			if !p.Known(d.policyNames()) {
				c.add("unknown-device", KindDevice, d.id, d.id,
					fmt.Sprintf("%s (%s) seen on %s, which the policy's device lines do not name", d.id, d.role, segList(m, d)), []*device{d}, len(d.speakers), d.first, d.last)
			}
		}
	}
	for _, t := range m.trees {
		if len(t.moves) > 0 {
			var parts []string
			for _, mv := range t.moves {
				parts = append(parts, fmt.Sprintf("to %s at %s", bridgeText(mv.To, mv.ToDevice), mv.Time.Format("15:04:05")))
			}
			devs := []*device{}
			for _, ch := range t.changes {
				devs = append(devs, m.byID[ch.Device])
			}
			c.add("root-change", KindTree, t.label(), fmt.Sprint(t.vlan),
				fmt.Sprintf("the root moved %s: %s", times(len(t.moves)), strings.Join(parts, ", ")), devs, len(t.moves), t.moves[0].Time, t.moves[len(t.moves)-1].Time)
		}
	}
	c.churn()
	for _, t := range m.trees {
		if len(t.claims) > 1 {
			var roots []string
			for _, br := range t.bridges {
				if !br.alive || br.last.Root == t.root {
					continue
				}
				r := bridgeText(br.last.Root.String(), devID(m.deviceByMAC(br.last.Root.MAC)))
				roots = append(roots, br.dev.id+" names "+r)
			}
			c.add("split-root", KindTree, t.label(), fmt.Sprint(t.vlan),
				fmt.Sprintf("most bridges name %s as the root; %s", bridgeText(t.root.String(), devID(t.rootDev)), strings.Join(roots, "; ")),
				bridgeDevs(t), len(t.claims), time.Time{}, time.Time{})
		}
	}
	for _, t := range m.trees {
		c.versions(t)
	}
	for _, sv := range m.segs {
		if len(sv.devices) > 2 {
			var ids []string
			for _, d := range sv.devices {
				ids = append(ids, d.id)
			}
			c.add("shared-segment", KindSegment, sv.seg.label, sv.seg.key,
				fmt.Sprintf("%d devices advertised on %s: %s", len(sv.devices), sv.seg.label, strings.Join(ids, ", ")), sv.devices, len(sv.devices), sv.seg.first, sv.seg.last)
		}
	}
	for _, l := range m.links {
		devs := []*device{l.a.dev, l.b.dev}
		first, last := linkTimes(l)
		if l.duplex {
			c.add("duplex-mismatch", KindLink, l.label(), l.id,
				fmt.Sprintf("%s runs %s duplex and %s %s", l.a.label(), duplexOf(l.a), l.b.label(), duplexOf(l.b)), devs, 1, first, last)
		}
	}
	for _, l := range m.links {
		devs := []*device{l.a.dev, l.b.dev}
		first, last := linkTimes(l)
		if l.mtu {
			c.add("mtu-mismatch", KindLink, l.label(), l.id,
				fmt.Sprintf("%s takes frames up to %d bytes and %s up to %d", l.a.label(), maxFrameOf(l.a), l.b.label(), maxFrameOf(l.b)), devs, 1, first, last)
		}
	}
	c.lost()
	for _, t := range m.trees {
		for _, v := range slices.Sorted(maps.Keys(t.ids)) {
			id := t.ids[v]
			if id.Priority != stp.DefaultPriority {
				continue
			}
			rd := m.deviceByMAC(id.MAC)
			c.add("default-priority", KindTree, t.label(), fmt.Sprint(t.vlan),
				fmt.Sprintf("%s is named root by %s with the default priority %d", bridgeText(id.String(), devID(rd)), plural(t.claims[v], "bridge"), stp.DefaultPriority),
				[]*device{rd}, t.claims[v], time.Time{}, time.Time{})
		}
	}
	for _, k := range w.malOrder {
		mf := w.malformed[k]
		c.add("malformed", KindSegment, mf.label, k.seg,
			fmt.Sprintf("%d unreadable %s from %s on %s: %s", mf.n, k.proto, k.mac, mf.label, mf.err), nil, mf.n, mf.first, mf.last)
	}
	for _, sv := range m.segs {
		if len(sv.devices) != 1 {
			continue
		}
		d := sv.devices[0]
		if v := versionText(d); v != "" && (d.role == "switch" || d.role == "router") {
			c.add("version-exposed", KindDevice, d.id, d.id,
				fmt.Sprintf("told %q on %s, where it was the only device", v, sv.seg.label), []*device{d}, 1, sv.seg.first, sv.seg.last)
		}
	}
	order := map[string]int{}
	for i, ch := range Checks {
		order[ch.Code] = i
	}
	slices.SortStableFunc(c.out, func(a, b Finding) int { return cmp.Compare(order[a.Code], order[b.Code]) })
	if len(c.out) > w.opts.MaxFindings {
		c.out = c.out[:w.opts.MaxFindings]
	}
	return c.out
}

// roots raises rogue-root for every root a policy does not allow that
// any bridge named during the capture.
func (c *checker) roots(t *tree) {
	p := c.w.opts.Policy
	if !p.HasRoots() {
		return
	}
	type seen struct {
		id          stp.BridgeID
		by          []*device
		n           int
		first, last time.Time
	}
	var list []*seen
	note := func(id stp.BridgeID, d *device, at time.Time) {
		if id.MAC.IsZero() {
			return
		}
		for _, s := range list {
			if s.id == id {
				if !slices.Contains(s.by, d) {
					s.by = append(s.by, d)
				}
				s.n++
				if at.After(s.last) {
					s.last = at
				}
				return
			}
		}
		list = append(list, &seen{id: id, by: []*device{d}, n: 1, first: at, last: at})
	}
	for _, sp := range c.speakersIn(t) {
		st := sp.bpdus[t.vlan]
		d := c.m.devOf[sp]
		for _, cl := range st.claims {
			note(cl.to, d, cl.at)
		}
		if len(st.claims) == 0 {
			note(st.last.Root, d, st.first)
		} else {
			note(st.claims[0].from, d, st.first)
		}
	}
	for _, s := range list {
		rd := c.m.deviceByMAC(s.id.MAC)
		names := []string{s.id.MAC.String()}
		if rd != nil {
			names = append(names, rd.policyNames()...)
		}
		if p.RootAllowed(names) {
			continue
		}
		by := make([]string, 0, len(s.by))
		for _, d := range s.by {
			by = append(by, d.id)
		}
		subject, ref := s.id.String(), fmt.Sprint(t.vlan)
		kind := KindTree
		if rd != nil {
			subject, ref, kind = rd.id, rd.id, KindDevice
		}
		c.add("rogue-root", kind, subject, ref,
			fmt.Sprintf("%s was named root of the %s by %s", bridgeText(s.id.String(), devID(rd)), t.label(), strings.Join(by, ", ")),
			append([]*device{rd}, s.by...), len(s.by), s.first, s.last)
	}
}

func (c *checker) speakersIn(t *tree) []*speaker {
	var out []*speaker
	for _, s := range c.w.order {
		for _, sp := range s.order {
			if sp.bpdus[t.vlan] != nil {
				out = append(out, sp)
			}
		}
	}
	return out
}

// edges raises bpdu-on-edge when another device sends BPDUs on a segment
// where a device's port is an edge port.
func (c *checker) edges() {
	p := c.w.opts.Policy
	if p == nil {
		return
	}
	for _, sv := range c.m.segs {
		for _, sp := range sv.seg.order {
			pt := c.m.portOf[sp]
			if !p.IsEdge(pt.dev.policyNames(), pt.name) && !p.IsEdge(pt.dev.policyNames(), pt.alt) {
				continue
			}
			n := 0
			var from []*device
			var first, last time.Time
			for _, other := range sv.seg.order {
				od := c.m.devOf[other]
				if od == pt.dev {
					continue
				}
				for _, v := range vlans(other) {
					st := other.bpdus[v]
					n += st.n
					if !slices.Contains(from, od) {
						from = append(from, od)
					}
					if first.IsZero() || st.first.Before(first) {
						first = st.first
					}
					if st.lastAt.After(last) {
						last = st.lastAt
					}
				}
			}
			if n == 0 {
				continue
			}
			ids := make([]string, 0, len(from))
			for _, d := range from {
				ids = append(ids, d.id)
			}
			c.add("bpdu-on-edge", KindPort, pt.label(), pt.dev.id,
				fmt.Sprintf("%d BPDUs from %s on %s, an edge port", n, strings.Join(ids, ", "), pt.label()),
				append([]*device{pt.dev}, from...), n, first, last)
		}
	}
}

// churn raises topology-churn when any minute held more topology changes
// than allowed.
func (c *checker) churn() {
	limit := c.w.opts.Policy.Limits().MaxChanges
	secs := c.w.sortedSeconds()
	peak, at := 0, int64(0)
	j, sum := 0, 0
	for _, k := range secs {
		sum += c.w.seconds[k].tc
		for secs[j] <= k-60 {
			sum -= c.w.seconds[secs[j]].tc
			j++
		}
		if sum > peak {
			peak, at = sum, k
		}
	}
	if peak <= limit {
		return
	}
	var top []*bridge
	var total int
	for _, t := range c.m.trees {
		for _, br := range t.bridges {
			total += br.tcs
			if br.tcs > 0 {
				top = append(top, br)
			}
		}
	}
	slices.SortStableFunc(top, func(a, b *bridge) int { return cmp.Compare(b.tcs, a.tcs) })
	var parts []string
	devs := []*device{}
	for _, br := range top[:min(3, len(top))] {
		parts = append(parts, fmt.Sprintf("%s %d", br.dev.id, br.tcs))
		devs = append(devs, br.dev)
	}
	end := time.Unix(at, 0).UTC()
	c.add("topology-churn", KindTree, "spanning tree", "0",
		fmt.Sprintf("%d topology changes in the minute before %s, more than %d; most from %s", peak, end.Format("15:04:05"), limit, strings.Join(parts, ", ")),
		devs, total, end.Add(-time.Minute), end)
}

func (c *checker) versions(t *tree) {
	want := c.w.opts.Policy.Limits().Version
	has := func(v string) bool { return slices.Contains(t.versions, v) }
	var why string
	switch {
	case want != "" && (len(t.versions) > 1 || !has(want)):
		why = fmt.Sprintf("the policy expects %s, and the %s runs %s", want, t.label(), strings.Join(t.versions, ", "))
	case has("stp") && (has("rstp") || has("mstp")):
		why = fmt.Sprintf("the %s runs %s", t.label(), strings.Join(t.versions, ", "))
	default:
		return
	}
	var odd []*device
	for _, br := range t.bridges {
		for v := range br.vers {
			if (want != "" && v != want) || (want == "" && v == "stp") {
				odd = append(odd, br.dev)
				break
			}
		}
	}
	ids := make([]string, 0, len(odd))
	for _, d := range odd {
		ids = append(ids, d.id)
	}
	c.add("stp-mix", KindTree, t.label(), fmt.Sprint(t.vlan),
		fmt.Sprintf("%s; odd ones out: %s", why, strings.Join(ids, ", ")), odd, len(odd), time.Time{}, time.Time{})
}

// lost raises neighbor-lost for speakers whose last advertisement ran out
// before the capture ended, or that said they were shutting down.
func (c *checker) lost() {
	end := c.w.last
	for _, s := range c.w.order {
		for _, sp := range s.order {
			last, ttl, proto := sp.lldpLast, time.Duration(0), "LLDP"
			if sp.lldp != nil {
				ttl = time.Duration(sp.lldp.TTL) * time.Second
			}
			if sp.cdp != nil && sp.cdpLast.After(last) {
				last, ttl, proto = sp.cdpLast, time.Duration(sp.cdp.TTL)*time.Second, "CDP"
			}
			if last.IsZero() {
				continue
			}
			d := c.m.devOf[sp]
			p := c.m.portOf[sp]
			switch {
			case proto == "LLDP" && ttl == 0:
				c.add("neighbor-lost", KindDevice, d.id, d.id,
					fmt.Sprintf("said it was shutting down LLDP on %s (%s) at %s", p.name, s.label, last.Format("15:04:05")), []*device{d}, 1, last, last)
			case last.Add(ttl).Before(end):
				c.add("neighbor-lost", KindDevice, d.id, d.id,
					fmt.Sprintf("last advertised %s on %s (%s) at %s, time to live %s, and was not heard again", proto, p.name, s.label, last.Format("15:04:05"), ttl),
					[]*device{d}, 1, last, last)
			}
		}
	}
}

func linkTimes(l *link) (time.Time, time.Time) { return l.seg.seg.first, l.seg.seg.last }

func segList(m *model, d *device) string {
	var out []string
	for _, sv := range m.segs {
		if slices.Contains(sv.devices, d) {
			out = append(out, sv.seg.label)
		}
	}
	return strings.Join(out, ", ")
}

func bridgeDevs(t *tree) []*device {
	out := make([]*device, 0, len(t.bridges))
	for _, br := range t.bridges {
		out = append(out, br.dev)
	}
	return out
}

func devID(d *device) string {
	if d == nil {
		return ""
	}
	return d.id
}

// bridgeText writes a bridge ID with the device behind it, if known.
func bridgeText(id, dev string) string {
	if dev == "" {
		return id
	}
	return dev + " (" + id + ")"
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// versionText returns the software a device advertised when it names a
// version: text with a digit in it.
func versionText(d *device) string {
	if !strings.ContainsAny(d.software, "0123456789") {
		return ""
	}
	return d.software
}
