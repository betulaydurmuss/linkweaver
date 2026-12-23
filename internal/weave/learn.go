package weave

import (
	"fmt"
	"slices"
	"strings"

	"github.com/betulaydurmuss/linkweaver/internal/policy"
)

// Skip is something a draft leaves out, and why.
type Skip struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Draft is a policy learned from a capture, with what it left out.
type Draft struct {
	Policy  *policy.Policy `json:"policy"`
	Skipped []Skip         `json:"skipped"`
}

// Learn drafts a policy from a capture of a healthy network: the root of
// the plain spanning tree, every named device, the switch ports that only
// face phones, access points and hosts as edge ports, the spanning tree
// version most heard and a change rate with room to spare. Devices with a
// serious finding and bridges without a name are left out.
func (w *Weave) Learn() Draft {
	m := w.derive()
	p := &policy.Policy{Roots: []string{}, Devices: []string{}, Edges: []policy.Edge{}}
	d := Draft{Policy: p, Skipped: []Skip{}}
	bad := map[string]string{}
	for _, f := range m.findings {
		for _, id := range blame(f) {
			if _, ok := bad[id]; !ok {
				bad[id] = f.Code
			}
		}
	}
	if len(m.trees) > 0 {
		t := m.trees[0]
		switch {
		case t.rootDev != nil && bad[t.rootDev.id] == "" && t.rootDev.name != "":
			p.Roots = append(p.Roots, t.rootDev.id)
		case !t.root.MAC.IsZero():
			p.Roots = append(p.Roots, t.root.MAC.String())
		}
		if len(t.moves) > 0 {
			d.Skipped = append(d.Skipped, Skip{What: "root " + strings.Join(p.Roots, " "), Why: fmt.Sprintf("the root moved %s during the capture; check that this is the intended root", times(len(t.moves)))})
		}
	}
	for _, dv := range m.devices {
		switch {
		case bad[dv.id] != "":
			d.Skipped = append(d.Skipped, Skip{What: dv.id, Why: "has a " + bad[dv.id] + " finding"})
		case dv.name == "":
			d.Skipped = append(d.Skipped, Skip{What: dv.id, Why: "advertised no name; add it by MAC address if it belongs"})
		default:
			p.Devices = append(p.Devices, dv.id)
		}
	}
	for _, dv := range m.devices {
		if dv.role != "switch" || bad[dv.id] != "" || dv.name == "" {
			continue
		}
		var ports []string
		for _, pt := range dv.ports {
			if edgeLike(m, pt) {
				ports = append(ports, pt.name)
			}
		}
		if len(ports) > 0 {
			p.Edges = append(p.Edges, policy.Edge{Device: dv.id, Ports: ports})
		}
	}
	count := map[string]int{}
	for _, t := range m.trees {
		for _, br := range t.bridges {
			for v := range br.vers {
				count[v] += br.n
			}
		}
	}
	best := 0
	for _, v := range policy.Versions {
		if count[v] > best {
			p.Version, best = v, count[v]
		}
	}
	if len(count) > 1 {
		d.Skipped = append(d.Skipped, Skip{What: "stp-version " + p.Version, Why: "more than one version was heard; the draft names the one most heard"})
	}
	peak := 0
	secs := w.sortedSeconds()
	for i, k := range secs {
		sum := 0
		for j := i; j < len(secs) && secs[j] < k+60; j++ {
			sum += w.seconds[secs[j]].tc
		}
		peak = max(peak, sum)
	}
	p.MaxChanges = max(policy.DefaultMaxChanges, 2*peak)
	for _, f := range m.findings {
		if f.Code == "topology-churn" {
			p.MaxChanges = 0
			d.Skipped = append(d.Skipped, Skip{What: "max-changes", Why: "the topology churned during the capture; the draft keeps the default"})
			break
		}
	}
	return d
}

// blame returns the devices a serious finding holds against: the subject
// of a device finding, and the bridges heard on an edge port.
func blame(f Finding) []string {
	switch {
	case f.Level != Bad:
		return nil
	case f.Kind == KindDevice:
		return []string{f.Ref}
	case f.Code == "bpdu-on-edge" && len(f.Devices) > 1:
		return f.Devices[1:]
	}
	return nil
}

// edgeLike reports whether a switch port only ever had phones, access
// points or hosts beside it, or nothing at all, and heard no other bridge.
func edgeLike(m *model, pt *port) bool {
	for _, sv := range pt.segs {
		for _, o := range sv.devices {
			if o == pt.dev {
				continue
			}
			if !slices.Contains([]string{"phone", "ap", "host", "device"}, o.role) {
				return false
			}
		}
	}
	return true
}

// Text writes the draft as a policy file.
func (d Draft) Text(source string) string {
	var sb strings.Builder
	comment := fmt.Sprintf("Drafted by linkweaver from %s.\nEvery root, device and edge port listed was seen in the capture: check each one before you rely on it.", source)
	if len(d.Skipped) > 0 {
		comment += "\nLeft out or worth a look:"
		for _, s := range d.Skipped {
			comment += fmt.Sprintf("\n  %s: %s", s.What, s.Why)
		}
	}
	_ = policy.Format(&sb, d.Policy, comment)
	return sb.String()
}
