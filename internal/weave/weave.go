// Package weave turns discovery and spanning tree messages into a picture
// of a switched network. Every capture point is a segment; whatever speaks
// on a segment is a speaker, and speakers that turn out to be the same box
// become one device. Devices heard together on a segment are linked, and
// the BPDUs give the spanning tree: its root, its versions, who blocks and
// how often it changed. Findings come from comparing that picture with a
// policy.
package weave

import (
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/cdp"
	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/lldp"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/stp"
)

// Options bound the analysis and name the policy to check against.
type Options struct {
	Policy *policy.Policy
	// Limits on what is kept; zero means the default.
	MaxSegments, MaxSpeakers, MaxFindings, MaxSeconds int
}

func (o *Options) defaults() {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.MaxSegments, 4096)
	def(&o.MaxSpeakers, 16384)
	def(&o.MaxFindings, 2048)
	def(&o.MaxSeconds, 4*3600)
}

// maxClaims bounds the root changes kept for one speaker.
const maxClaims = 64

// maxMalformed bounds the senders of unreadable frames kept; past it
// they are only counted as dropped.
const maxMalformed = 1024

// Weave is the analysis of one capture. It is not safe for concurrent use.
type Weave struct {
	opts        Options
	first, last time.Time
	frames      int
	counts      map[frame.Kind]int
	segs        map[string]*segment
	order       []*segment
	speakers    int
	dropped     int
	malformed   map[malKey]*malformed
	malOrder    []malKey
	seconds     map[int64]*second
	version     uint64
	model       *model
	modelVer    uint64
}

type segment struct {
	key, label  string
	first, last time.Time
	frames      int
	speakers    map[frame.MAC]*speaker
	order       []*speaker
}

// speaker is one source address heard on one segment.
type speaker struct {
	seg         *segment
	mac         frame.MAC
	vlan        int
	first, last time.Time

	lldp     *lldp.Advert
	lldpN    int
	lldpLast time.Time
	cdp      *cdp.Advert
	cdpN     int
	cdpLast  time.Time

	bpdus map[int]*bpduState
}

// bpduState is what one speaker said in one tree: the plain tree is 0 and
// a PVST+ VLAN its number.
type bpduState struct {
	last     stp.BPDU
	n        int
	tcs      int
	tcOn     bool
	first    time.Time
	lastAt   time.Time
	versions map[string]bool
	claims   []claim
}

type claim struct {
	at   time.Time
	from stp.BridgeID
	to   stp.BridgeID
}

type malKey struct {
	seg   string
	mac   frame.MAC
	proto string
}

type malformed struct {
	label       string
	n           int
	err         string
	first, last time.Time
}

type second struct {
	lldp, cdp, bpdu, tc int
}

// New returns an empty analysis.
func New(opt Options) *Weave {
	opt.defaults()
	return &Weave{
		opts:      opt,
		counts:    map[frame.Kind]int{},
		segs:      map[string]*segment{},
		malformed: map[malKey]*malformed{},
		seconds:   map[int64]*second{},
	}
}

// Policy returns the policy the analysis checks against, or nil.
func (w *Weave) Policy() *policy.Policy { return w.opts.Policy }

// Add feeds one decoded frame heard at the capture point segKey, shown as
// label.
func (w *Weave) Add(segKey, label string, f frame.Frame, t time.Time) {
	w.version++
	w.frames++
	if w.first.IsZero() || t.Before(w.first) {
		w.first = t
	}
	if t.After(w.last) {
		w.last = t
	}
	w.counts[f.Kind]++
	seg := w.segment(segKey, label, t)
	if seg == nil {
		return
	}
	seg.frames++
	var (
		la  *lldp.Advert
		ca  *cdp.Advert
		bp  stp.BPDU
		err error
	)
	switch f.Kind {
	case frame.LLDP:
		var a lldp.Advert
		a, err = lldp.Parse(f.Payload)
		la = &a
	case frame.CDP:
		var a cdp.Advert
		a, err = cdp.Parse(f.Payload)
		ca = &a
	case frame.STP:
		bp, err = stp.Parse(f.Payload)
	case frame.PVST:
		bp, err = stp.ParsePVST(f.Payload)
	default:
		return
	}
	if err != nil {
		w.bad(seg, f.Src, protoName(f.Kind), err, t)
		return
	}
	sp := w.speaker(seg, f.Src, t)
	if sp == nil {
		return
	}
	if f.VLAN != 0 {
		sp.vlan = f.VLAN
	}
	sec := w.second(t)
	if sec == nil {
		sec = &second{}
	}
	switch {
	case la != nil:
		sp.lldp, sp.lldpLast = la, t
		sp.lldpN++
		sec.lldp++
	case ca != nil:
		sp.cdp, sp.cdpLast = ca, t
		sp.cdpN++
		sec.cdp++
	default:
		sec.bpdu++
		if sp.bpdu(bp, t) {
			sec.tc++
		}
	}
}

func protoName(k frame.Kind) string {
	switch k {
	case frame.LLDP:
		return "LLDP"
	case frame.CDP:
		return "CDP"
	}
	return "BPDU"
}

func (w *Weave) segment(key, label string, t time.Time) *segment {
	s := w.segs[key]
	if s == nil {
		if len(w.segs) >= w.opts.MaxSegments {
			w.dropped++
			return nil
		}
		s = &segment{key: key, label: label, first: t, speakers: map[frame.MAC]*speaker{}}
		w.segs[key] = s
		w.order = append(w.order, s)
	}
	if t.Before(s.first) {
		s.first = t
	}
	if t.After(s.last) {
		s.last = t
	}
	return s
}

func (w *Weave) speaker(seg *segment, mac frame.MAC, t time.Time) *speaker {
	sp := seg.speakers[mac]
	if sp == nil {
		if w.speakers >= w.opts.MaxSpeakers {
			w.dropped++
			return nil
		}
		w.speakers++
		sp = &speaker{seg: seg, mac: mac, first: t, bpdus: map[int]*bpduState{}}
		seg.speakers[mac] = sp
		seg.order = append(seg.order, sp)
	}
	if t.After(sp.last) {
		sp.last = t
	}
	return sp
}

// bpdu records a BPDU and reports whether it starts a topology change: a
// notification, or the change flag going up.
func (sp *speaker) bpdu(b stp.BPDU, t time.Time) bool {
	st := sp.bpdus[b.VLAN]
	if st == nil {
		st = &bpduState{first: t, versions: map[string]bool{}}
		sp.bpdus[b.VLAN] = st
	}
	st.n++
	st.lastAt = t
	st.versions[b.Protocol()] = true
	if b.TCN() {
		st.tcs++
		return true
	}
	if st.n > 1 && st.last.Root != b.Root && len(st.claims) < maxClaims {
		st.claims = append(st.claims, claim{at: t, from: st.last.Root, to: b.Root})
	}
	started := b.TC() && !st.tcOn
	st.tcOn = b.TC()
	if started {
		st.tcs++
	}
	st.last = b
	return started
}

func (w *Weave) second(t time.Time) *second {
	k := t.Unix()
	s := w.seconds[k]
	if s == nil {
		if len(w.seconds) >= w.opts.MaxSeconds {
			return nil
		}
		s = &second{}
		w.seconds[k] = s
	}
	return s
}

func (w *Weave) bad(seg *segment, mac frame.MAC, proto string, err error, t time.Time) {
	k := malKey{seg: seg.key, mac: mac, proto: proto}
	m := w.malformed[k]
	if m == nil {
		if len(w.malformed) >= maxMalformed {
			w.dropped++
			return
		}
		m = &malformed{label: seg.label, first: t}
		w.malformed[k] = m
		w.malOrder = append(w.malOrder, k)
	}
	m.n++
	m.last = t
	// Keep what follows the package's "malformed ...: " prefix.
	m.err = err.Error()
	if _, rest, ok := strings.Cut(m.err, ": "); ok {
		m.err = rest
	}
}

// sortedSeconds returns the seconds with traffic in order.
func (w *Weave) sortedSeconds() []int64 {
	ks := make([]int64, 0, len(w.seconds))
	for k := range w.seconds {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}
