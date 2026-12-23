package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/linkweaver/internal/capture"
	"github.com/betulaydurmuss/linkweaver/internal/demo"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/report"
	"github.com/betulaydurmuss/linkweaver/internal/weave"
)

func init() {
	register(command{"audit", "check the switched network in captures, against a policy if given", auditCmd})
	register(command{"devices", "list the switches and other devices that advertised themselves", devicesCmd})
	register(command{"device", "show one device: its identity, ports, neighbors, bridge and findings", deviceCmd})
	register(command{"links", "list the links between devices, port to port", linksCmd})
	register(command{"segments", "list the capture points and what was heard on each", segmentsCmd})
	register(command{"tree", "show the spanning tree: root, bridges and root moves", treeCmd})
	register(command{"learn", "write a policy from a capture of a healthy network", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings linkweaver can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt weave.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c, its name being the capture point. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	point := "stdin"
	if name != "-" {
		point = filepath.Base(name)
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r, point); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming the roots, devices and edge ports allowed")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, *policy.Policy, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, nil, err
	}
	c, err := load(context.Background(), names, weave.Options{Policy: p}, os.Stdin)
	if err != nil {
		return nil, nil, err
	}
	in := c.Info()
	if in.Error != "" {
		fmt.Fprintf(stderr, "linkweaver: stopped early: %s\n", in.Error)
	}
	if s := c.View().Summary; in.Frames > 0 && s.LLDP+s.CDP+s.BPDUs == 0 {
		fmt.Fprintln(stderr, "linkweaver: no LLDP, CDP or BPDUs in the capture: capture on a switch port with no filter, or with \"ether proto 0x88cc or llc\"")
	}
	return c, p, nil
}

// files checks that a command was given capture files.
func files(fs *flag.FlagSet) error {
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as linkweaver checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != weave.Warn && *failOn != weave.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, p, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	pol := ""
	if p != nil {
		pol = p.Source
	}
	if err := report.Audit(stdout, v, pol, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

// listCmd is a command that lists one part of the view.
func listCmd(name string, write func(io.Writer, capture.View, string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if err := files(fs); err != nil {
			return err
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return write(stdout, c.View(), *format)
	}
}

var (
	devicesCmd  = listCmd("devices", func(w io.Writer, v capture.View, f string) error { return report.Devices(w, v.Devices, f) })
	linksCmd    = listCmd("links", func(w io.Writer, v capture.View, f string) error { return report.Links(w, v.Links, f) })
	segmentsCmd = listCmd("segments", func(w io.Writer, v capture.View, f string) error { return report.Segments(w, v.Segments, f) })
	treeCmd     = listCmd("tree", func(w io.Writer, v capture.View, f string) error { return report.Trees(w, v.Trees, f) })
)

// detailCmd is a command that shows one thing of a capture, named by a
// flag.
func detailCmd(name, flagName, flagHelp string, show func(c *capture.Capture, key string, w io.Writer, format string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, "-"+flagName+" "+flagName+" capture.pcap[ng]...")
		cf := addCaptureFlags(fs)
		key := fs.String(flagName, "", flagHelp)
		format := fs.String("format", "table", "output: table, json or markdown")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 || *key == "" {
			fs.Usage()
			return errUsage
		}
		c, _, err := cf.open(fs.Args(), stderr)
		if err != nil {
			return err
		}
		return show(c, *key, stdout, *format)
	}
}

var deviceCmd = detailCmd("device", "id", "device, as devices lists it, such as core-1", func(c *capture.Capture, id string, w io.Writer, f string) error {
	d, ok := c.Device(id)
	if !ok {
		return errors.New("no device by that name; run devices to list them")
	}
	return report.DeviceDetail(w, d, f)
})

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := files(fs); err != nil {
		return err
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, weave.Options{}, os.Stdin)
	if err != nil {
		return err
	}
	d := c.Learn()
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "linkweaver: check %s: %s\n", s.What, s.Why)
	}
	p := d.Policy
	if len(p.Roots) == 0 && len(p.Devices) == 0 {
		return errors.New("no device in this capture that could be trusted: nothing to learn")
	}
	text := d.Text(c.Info().Name)
	if *out == "" {
		_, err := io.WriteString(stdout, text)
		return err
	}
	if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Roots), "root"), count(len(p.Devices), "device pattern"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as linkweaver reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		l := p.Limits()
		version := l.Version
		if version == "" {
			version = "any spanning tree version"
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s; %s; at most %d topology changes a minute.",
			p.Source, count(len(p.Roots), "root"), count(len(p.Devices), "device pattern"), count(len(p.Edges), "edge line"), version, l.MaxChanges))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
