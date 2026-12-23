// Package report writes what the analysis found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/capture"
	"github.com/betulaydurmuss/linkweaver/internal/weave"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", weave.Info, weave.Warn, weave.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && weave.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see linkweaver checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []weave.Finding, o Options) []weave.Finding {
	out := []weave.Finding{}
	for _, f := range fs {
		if o.Level != "" && weave.Rank(f.Level) < weave.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows under a header, aligned for the terminal or as a
// Markdown table. Markdown cells are escaped.
func table(b *strings.Builder, md bool, head []string, rows [][]string) error {
	if md {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
		b.WriteString(strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			cells := make([]string, len(r))
			for i, c := range r {
				cells[i] = mdEscape(c)
			}
			b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

func flush(w io.Writer, b *strings.Builder, err error) error {
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info    `json:"info"`
			Summary  weave.Summary   `json:"summary"`
			Findings []weave.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, policyName, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		return flush(w, &b, nil)
	}
	rows := make([][]string, 0, len(fs))
	for _, f := range fs {
		rows = append(rows, []string{f.Level, f.Code, subject(f), strconv.Itoa(f.Count), clockTime(f.Last), f.Detail})
	}
	return flush(w, &b, table(&b, false, []string{"level", "finding", "subject", "seen", "last", "detail"}, rows))
}

// subject names what a finding is about, with its kind.
func subject(f weave.Finding) string { return f.Kind + " " + f.Subject }

// Worst is the worst level among a summary's findings, or "".
func Worst(s weave.Summary) string {
	switch {
	case s.Bad > 0:
		return weave.Bad
	case s.Warn > 0:
		return weave.Warn
	case s.Info > 0:
		return weave.Info
	}
	return ""
}

// Verdict sums up a summary in a few words.
func Verdict(s weave.Summary) string {
	switch Worst(s) {
	case weave.Bad:
		return "at risk: the wrong box can reshape or split the network"
	case weave.Warn:
		return "needs attention"
	}
	return "clean"
}

func headline(v capture.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, orDash(v.Info.Link), plural(v.Info.Frames, "frame"),
		Dur(time.Duration(v.Summary.Duration*float64(time.Second))), pol, Verdict(v.Summary))
}

// Root writes the root of the plain tree with its device, or a dash.
func Root(s weave.Summary) string {
	switch {
	case s.Root == "":
		return "-"
	case s.RootDevice == "":
		return s.Root
	}
	return s.RootDevice + " (" + s.Root + ")"
}

func counts(v capture.View) string {
	s := v.Summary
	line := fmt.Sprintf("%s (%s) on %s, %s (%d blocked); %d LLDP, %d CDP, %s",
		plural(s.Devices, "device"), plural(s.Switches, "switch"), plural(s.Segments, "segment"), plural(s.Links, "link"), s.Blocked,
		s.LLDP, s.CDP, plural(s.BPDUs, "BPDU"))
	if s.Malformed > 0 {
		line += fmt.Sprintf("; %d unreadable", s.Malformed)
	}
	if s.Dropped > 0 {
		line += fmt.Sprintf("; %d over the limits", s.Dropped)
	}
	if s.Trees > 0 {
		line += fmt.Sprintf("\nroot %s, moved %s, %s", Root(s), times(s.RootMoves), plural(s.Changes, "topology change"))
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info)
}

func times(n int) string {
	switch n {
	case 0:
		return "never"
	case 1:
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func auditMarkdown(w io.Writer, v capture.View, policyName string, fs []weave.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Switched network audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v, policyName)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Devices) > 0 {
		b.WriteString("\n## Devices\n\n")
		if err := table(&b, true, deviceHead, deviceRows(v.Devices)); err != nil {
			return err
		}
	}
	if len(v.Links) > 0 {
		b.WriteString("\n## Links\n\n")
		if err := table(&b, true, linkHead, linkRows(v.Links)); err != nil {
			return err
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := weave.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** %s, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(subject(f)), f.Count, clockTime(f.Last), mdEscape(f.Detail), mdEscape(c.Why), mdEscape(c.Fix))
	}
	return flush(w, &b, nil)
}

// list joins at most n items and counts the rest.
func list(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" +%d", len(xs)-n)
}

// rows writes a list in the given format.
func rows(w io.Writer, format string, v any, head []string, r [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	return flush(w, &b, table(&b, format == Markdown, head, r))
}

var deviceHead = []string{"Device", "Role", "Platform", "Ports", "Neighbors", "Bridge", "Protocols", "Worst"}

func deviceRows(ds []weave.Device) [][]string {
	out := make([][]string, 0, len(ds))
	for _, d := range ds {
		br := d.Bridge
		if d.Root {
			br += " (root)"
		}
		out = append(out, []string{d.ID, d.Role, orDash(d.Platform), strconv.Itoa(d.Ports), orDash(list(d.Neighbors, 3)), orDash(br),
			orDash(strings.Join(d.Protocols, " ")), orDash(d.Level)})
	}
	return out
}

// Devices writes one line per device.
func Devices(w io.Writer, ds []weave.Device, format string) error {
	return rows(w, format, ds, deviceHead, deviceRows(ds))
}

var linkHead = []string{"Link", "End A", "End B", "Segment", "Speed", "Mismatch", "Blocked at", "Worst"}

func speed(mbps int) string {
	switch {
	case mbps == 0:
		return "-"
	case mbps >= 1000:
		return fmt.Sprintf("%dG", mbps/1000)
	}
	return fmt.Sprintf("%dM", mbps)
}

func linkRows(ls []weave.Link) [][]string {
	out := make([][]string, 0, len(ls))
	for _, l := range ls {
		out = append(out, []string{l.ID, l.A.Device + " " + l.A.Port, l.B.Device + " " + l.B.Port, l.Segment, speed(l.Speed),
			orDash(strings.Join(l.Mismatch, ", ")), orDash(l.Blocked), orDash(l.Level)})
	}
	return out
}

// Links writes one line per link.
func Links(w io.Writer, ls []weave.Link, format string) error {
	return rows(w, format, ls, linkHead, linkRows(ls))
}

var segmentHead = []string{"Segment", "Kind", "Devices", "Protocols", "Frames", "Worst"}

// Segments writes one line per capture point.
func Segments(w io.Writer, ss []weave.Segment, format string) error {
	out := make([][]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, []string{s.Label, s.Kind, orDash(list(s.Devices, 4)), orDash(strings.Join(s.Protocols, " ")), strconv.Itoa(s.Frames), orDash(s.Level)})
	}
	return rows(w, format, ss, segmentHead, out)
}

// doc writes a detail page: a title, a table of settings, sections and
// the findings.
type doc struct {
	b  strings.Builder
	md bool
}

func (d *doc) title(kind, name string) {
	if d.md {
		fmt.Fprintf(&d.b, "# %s %s\n\n", kind, mdEscape(name))
	} else {
		fmt.Fprintf(&d.b, "%s %s\n\n", strings.ToLower(kind), name)
	}
}

func (d *doc) head(s string) {
	if d.md {
		fmt.Fprintf(&d.b, "\n## %s\n\n", s)
	} else {
		fmt.Fprintf(&d.b, "\n%s\n", strings.ToUpper(s))
	}
}

// table writes into a strings.Builder, which cannot fail.
func (d *doc) table(head []string, rows [][]string) { _ = table(&d.b, d.md, head, rows) }

func (d *doc) findings(fs []weave.Finding) {
	d.head("Findings")
	if len(fs) == 0 {
		d.b.WriteString("None.\n")
	}
	for _, f := range fs {
		if d.md {
			fmt.Fprintf(&d.b, "- **%s** %s: %s\n", f.Level, mdEscape(f.Title), mdEscape(f.Detail))
		} else {
			fmt.Fprintf(&d.b, "%-4s  %s: %s\n", f.Level, f.Code, f.Detail)
		}
	}
}

func detail(w io.Writer, format string, v any, fill func(d *doc)) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	d := &doc{md: format == Markdown}
	fill(d)
	return flush(w, &d.b, nil)
}

var bridgeHead = []string{"Bridge", "Device", "Root it names", "Cost", "Versions", "Sends on", "BPDUs", "Changes", "Worst"}

func bridgeRows(bs []weave.Bridge) [][]string {
	out := make([][]string, 0, len(bs))
	for _, b := range bs {
		id := orDash(b.ID)
		if b.IsRoot {
			id += " (root)"
		}
		root := b.Root
		if b.RootDevice != "" {
			root = b.RootDevice
		}
		out = append(out, []string{id, b.Device, orDash(root), strconv.FormatUint(uint64(b.Cost), 10), orDash(strings.Join(b.Versions, " ")),
			orDash(list(b.Ports, 3)), strconv.Itoa(b.BPDUs), strconv.Itoa(b.TCs), orDash(b.Level)})
	}
	return out
}

func (d *doc) changes(cs []weave.Change) {
	if len(cs) == 0 {
		return
	}
	r := make([][]string, 0, len(cs))
	for _, c := range cs {
		to := c.To
		if c.ToDevice != "" {
			to = c.ToDevice + " (" + c.To + ")"
		}
		r = append(r, []string{clockTime(c.Time), c.Device, to})
	}
	d.table([]string{"time", "bridge", "new root"}, r)
}

// Trees writes each spanning tree: its root, versions and bridges, and
// the moments its root moved.
func Trees(w io.Writer, ts []weave.Tree, format string) error {
	return detail(w, format, ts, func(d *doc) {
		if len(ts) == 0 {
			d.b.WriteString("No BPDUs in the capture.\n")
		}
		for i, t := range ts {
			if i > 0 {
				d.b.WriteString("\n")
			}
			d.title("Tree", t.Label)
			root := t.Root
			if t.RootDevice != "" {
				root = t.RootDevice + " (" + t.Root + ")"
			}
			d.table([]string{"setting", "value"}, [][]string{
				{"root", orDash(root)},
				{"versions", orDash(strings.Join(t.Versions, ", "))},
				{"root moved", times(len(t.Moves))},
			})
			d.head("Bridges")
			d.table(bridgeHead, bridgeRows(t.Bridges))
			if len(t.Moves) > 0 {
				d.head("Root moves")
				d.changes(t.Moves)
			}
		}
	})
}

// DeviceDetail writes one device in full: what it said about itself, its
// ports and neighbors, its part in the spanning tree and its findings.
func DeviceDetail(w io.Writer, v weave.DeviceDetail, format string) error {
	return detail(w, format, v, func(d *doc) {
		d.title("Device", v.ID)
		br := v.Bridge
		if v.Root {
			br += ", the root"
		}
		d.table([]string{"setting", "value"}, [][]string{
			{"name", orDash(v.Name)},
			{"role", v.Role + ", " + orDash(strings.Join(v.Caps, " "))},
			{"platform", orDash(v.Platform)},
			{"software", orDash(v.Software)},
			{"chassis", orDash(v.Chassis)},
			{"management", orDash(strings.Join(v.Mgmt, ", "))},
			{"protocols", orDash(strings.Join(v.Protocols, " "))},
			{"bridge", orDash(br)},
			{"seen", clockTime(v.First) + " to " + clockTime(v.Last)},
		})
		if len(v.PortList) > 0 {
			d.head("Ports")
			r := make([][]string, 0, len(v.PortList))
			for _, p := range v.PortList {
				var nb []string
				for _, e := range p.Neighbors {
					nb = append(nb, e.Device+" "+e.Port)
				}
				role := p.Role
				if p.Inferred && role != "" {
					role += " (inferred)"
				}
				if p.Edge {
					role = strings.TrimPrefix(role+", edge", ", ")
				}
				native := "-"
				if p.Native != 0 {
					native = strconv.Itoa(p.Native)
				}
				frame := "-"
				if p.MaxFrame != 0 {
					frame = strconv.Itoa(p.MaxFrame)
				}
				r = append(r, []string{p.Name, strings.Join(p.Segments, ", "), orDash(list(nb, 3)), native, orDash(p.Duplex), speed(p.Speed), frame, orDash(role), orDash(p.Level)})
			}
			d.table([]string{"port", "segment", "neighbors", "native", "duplex", "speed", "max frame", "stp role", "worst"}, r)
		}
		for _, t := range v.Bridges {
			d.head("In the " + t.Label)
			d.table(bridgeHead, bridgeRows(t.Bridges))
			if len(t.Changes) > 0 {
				d.b.WriteString("\n")
				d.changes(t.Changes)
			}
		}
		d.findings(v.Findings)
	})
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, weave.Checks)
	case Markdown:
		var b strings.Builder
		for _, c := range weave.Checks {
			pol := ""
			if c.Policy {
				pol = ", needs a policy"
			}
			fmt.Fprintf(&b, "## %s (%s%s)\n\n**%s.** %s\n\n*What to do:* %s\n\n", c.Code, c.Level, pol, mdEscape(c.Title), mdEscape(c.Why), mdEscape(c.Fix))
		}
		return flush(w, &b, nil)
	}
	out := make([][]string, 0, len(weave.Checks))
	for _, c := range weave.Checks {
		pol := ""
		if c.Policy {
			pol = "policy"
		}
		out = append(out, []string{c.Level, c.Code, c.Title, pol})
	}
	var b strings.Builder
	return flush(w, &b, table(&b, false, []string{"level", "code", "title", "needs"}, out))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// mdEscape keeps text from being read as Markdown or breaking a table.
func mdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "<", "&lt;", "\n", " ").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "ch") || strings.HasSuffix(noun, "sh") || strings.HasSuffix(noun, "x") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	if strings.HasSuffix(noun, "y") {
		return fmt.Sprintf("%d %sies", n, strings.TrimSuffix(noun, "y"))
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// clockTime writes a time of day, or a dash for none.
func clockTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("15:04:05")
}

// Dur writes a duration rounded for reading.
func Dur(d time.Duration) string {
	switch {
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}
