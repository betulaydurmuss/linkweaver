// Package policy reads the rules of a switched network: the bridges that
// may be the root of the spanning tree, the devices that belong, the
// ports where no other bridge should ever be heard, the spanning tree
// version in use and how often the topology may change.
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
)

// Defaults for limits a policy does not set.
const (
	DefaultMaxChanges = 4
)

// Versions a policy may name.
var Versions = []string{"stp", "rstp", "mstp", "pvst"}

// Edge names ports of one device that face hosts.
type Edge struct {
	Device string   `json:"device"`
	Ports  []string `json:"ports"`
}

// Limits are the numbers the checks compare against.
type Limits struct {
	// MaxChanges is the most topology changes a minute across the network.
	MaxChanges int `json:"max_changes"`
	// Version is the spanning tree protocol expected, or "".
	Version string `json:"version"`
}

// Policy is a parsed policy file.
type Policy struct {
	Source     string   `json:"source"`
	Roots      []string `json:"roots"`
	Devices    []string `json:"devices"`
	Edges      []Edge   `json:"edges"`
	Version    string   `json:"version,omitempty"`
	MaxChanges int      `json:"max_changes,omitempty"`
}

// Limits returns the limits with defaults filled in. A nil policy has
// only defaults.
func (p *Policy) Limits() Limits {
	l := Limits{MaxChanges: DefaultMaxChanges}
	if p == nil {
		return l
	}
	if p.MaxChanges > 0 {
		l.MaxChanges = p.MaxChanges
	}
	l.Version = p.Version
	return l
}

// Match reports whether name matches pattern: equal ignoring case, or
// starting with what comes before a trailing "*". MAC addresses match in
// any of their spellings.
func Match(pattern, name string) bool {
	if pattern == "" || name == "" {
		return false
	}
	if a, err := frame.ParseMAC(pattern); err == nil {
		b, err := frame.ParseMAC(name)
		return err == nil && a == b
	}
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return len(name) >= len(p) && strings.EqualFold(name[:len(p)], p)
	}
	return strings.EqualFold(pattern, name)
}

func matchAny(patterns, names []string) bool {
	for _, p := range patterns {
		for _, n := range names {
			if Match(p, n) {
				return true
			}
		}
	}
	return false
}

// RootAllowed reports whether a bridge known by names may be the root.
// Without root lines any bridge may.
func (p *Policy) RootAllowed(names []string) bool {
	if p == nil || len(p.Roots) == 0 {
		return true
	}
	return matchAny(p.Roots, names)
}

// HasRoots reports whether the policy names the root bridges.
func (p *Policy) HasRoots() bool { return p != nil && len(p.Roots) > 0 }

// Known reports whether a device known by names belongs. Without device
// lines every device does.
func (p *Policy) Known(names []string) bool {
	if p == nil || len(p.Devices) == 0 {
		return true
	}
	return matchAny(p.Devices, names)
}

// HasDevices reports whether the policy lists the devices.
func (p *Policy) HasDevices() bool { return p != nil && len(p.Devices) > 0 }

// IsEdge reports whether port of a device known by names faces hosts.
func (p *Policy) IsEdge(names []string, port string) bool {
	if p == nil || port == "" {
		return false
	}
	key := PortKey(port)
	for _, e := range p.Edges {
		if !matchAny([]string{e.Device}, names) {
			continue
		}
		for _, pp := range e.Ports {
			if Match(PortKey(strings.TrimSuffix(pp, "*"))+suffix(pp), key) {
				return true
			}
		}
	}
	return false
}

func suffix(p string) string {
	if strings.HasSuffix(p, "*") {
		return "*"
	}
	return ""
}

var longNames = []struct{ long, short string }{
	{"hundredgigabitethernet", "hu"}, {"hundredgige", "hu"}, {"fortygigabitethernet", "fo"}, {"twentyfivegige", "twe"},
	{"tengigabitethernet", "te"}, {"gigabitethernet", "gi"}, {"fastethernet", "fa"}, {"port-channel", "po"},
	{"ethernet", "eth"},
}

// PortKey writes a port name in a form that compares equal for the long
// and short spellings switches use, so GigabitEthernet1/0/5 and Gi1/0/5
// are the same port.
func PortKey(s string) string {
	k := strings.ToLower(strings.ReplaceAll(s, " ", ""))
	for _, n := range longNames {
		if rest, ok := strings.CutPrefix(k, n.long); ok {
			return n.short + rest
		}
	}
	return k
}

const maxLine = 64 * 1024

// Load reads a policy. Errors name the source and the line.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Roots: []string{}, Devices: []string{}, Edges: []Edge{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), maxLine)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(text), "#") {
			continue
		}
		if i := strings.Index(text, " #"); i >= 0 {
			text = text[:i]
		}
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, line, err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%s:%d: line longer than %d bytes", source, line+1, maxLine)
		}
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string) error {
	args := f[1:]
	switch f[0] {
	case "root":
		if len(args) == 0 {
			return errors.New("root: want one or more bridges, by MAC address or device name")
		}
		p.Roots = append(p.Roots, args...)
	case "device":
		if len(args) == 0 {
			return errors.New("device: want one or more device names")
		}
		p.Devices = append(p.Devices, args...)
	case "edge":
		if len(args) < 2 {
			return errors.New("edge: want a device and one or more ports")
		}
		p.Edges = append(p.Edges, Edge{Device: args[0], Ports: args[1:]})
	case "stp-version":
		if len(args) != 1 || !slices.Contains(Versions, args[0]) {
			return fmt.Errorf("stp-version: want one of %s", strings.Join(Versions, ", "))
		}
		p.Version = args[0]
	case "max-changes":
		if len(args) != 1 {
			return errors.New("max-changes: want a number")
		}
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 || n > 100000 {
			return fmt.Errorf("max-changes: %q is not a number from 1 to 100000", args[0])
		}
		p.MaxChanges = n
	default:
		return fmt.Errorf("unknown statement %q", f[0])
	}
	return nil
}

// Format writes p back as a policy file, after a comment.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(comment), "\n") {
		if line != "" {
			fmt.Fprintf(&b, "# %s\n", line)
		}
	}
	if len(p.Roots) > 0 {
		fmt.Fprintf(&b, "root %s\n", strings.Join(p.Roots, " "))
	}
	for i := 0; i < len(p.Devices); i += 6 {
		fmt.Fprintf(&b, "device %s\n", strings.Join(p.Devices[i:min(i+6, len(p.Devices))], " "))
	}
	for _, e := range p.Edges {
		fmt.Fprintf(&b, "edge %s %s\n", e.Device, strings.Join(e.Ports, " "))
	}
	if p.Version != "" {
		fmt.Fprintf(&b, "stp-version %s\n", p.Version)
	}
	if p.MaxChanges > 0 {
		fmt.Fprintf(&b, "max-changes %d\n", p.MaxChanges)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
