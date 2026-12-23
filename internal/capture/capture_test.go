package capture

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/demo"
	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/pcap"
	"github.com/betulaydurmuss/linkweaver/internal/policy"
	"github.com/betulaydurmuss/linkweaver/internal/weave"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func demoOptions(t *testing.T) weave.Options {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	return weave.Options{Policy: p}
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("demo.pcapng", "demo.pcapng")
	if err := c.ReadFrom(context.Background(), demoFile(t), "demo.pcapng"); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcapng" || v.Info.Link != "ethernet" || v.Info.Frames != len(demo.Frames()) || len(v.Info.Skipped) != 0 {
		t.Fatalf("info %+v", v.Info)
	}
	if len(v.Devices) != v.Summary.Devices || len(v.Links) != v.Summary.Links || len(v.Segments) != len(demo.Taps) ||
		len(v.Trees) != 1 || len(v.Findings) == 0 || len(v.Activity.BPDU) == 0 {
		t.Fatalf("summary %+v", v.Summary)
	}
	if v.Segments[0].Label != "demo.pcapng/tap1" || v.Segments[0].Key != "demo.pcapng#0" {
		t.Fatalf("segment %+v", v.Segments[0])
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Devices[0] != &v.Devices[0] {
		t.Fatal("view not cached between calls")
	}
	d, ok := c.Device("core-1")
	if !ok || !d.Root || len(d.PortList) == 0 {
		t.Fatalf("device %+v", d.Device)
	}
	if _, ok := c.Device("nope"); ok {
		t.Fatal("unknown device")
	}
	dr := c.Learn()
	if len(dr.Policy.Roots) == 0 || len(dr.Skipped) == 0 {
		t.Fatal(dr)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.Policy() == nil {
		t.Fatal("set lookup")
	}
}

func TestSegmentNames(t *testing.T) {
	cases := []struct {
		point string
		p     pcap.Packet
		key   string
		label string
	}{
		{"a.pcap", pcap.Packet{}, "a.pcap#0", "a.pcap"},
		{"a.pcapng", pcap.Packet{Interface: 2}, "a.pcapng#2", "a.pcapng/if2"},
		{"a.pcapng", pcap.Packet{Interface: 0, IfName: "eth1"}, "a.pcapng#0", "a.pcapng/eth1"},
		{"", pcap.Packet{Interface: 3, IfName: "tap4"}, "#3", "tap4"},
		{"", pcap.Packet{}, "#0", "if0"},
	}
	for _, c := range cases {
		k, l := Segment(c.point, c.p)
		if k != c.key || l != c.label {
			t.Errorf("%q %+v: %s %s", c.point, c.p, k, l)
		}
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", weave.Options{})
	sw := frame.MAC{0, 0, 0x5e, 0, 0x53, 1}
	good := frame.Build(frame.Other, sw, 0, []byte("x"))
	for i, p := range []pcap.Packet{
		{Data: good, Link: pcap.LinkEthernet},
		{Data: good[:10], Link: pcap.LinkEthernet},
		{Data: good, Link: pcap.LinkType(105)},
	} {
		p.Time = time.Unix(int64(i+1), 0)
		p.OrigLen = len(p.Data)
		c.Add(p)
	}
	in := c.Info()
	if in.Frames != 3 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Link != "ethernet" {
		t.Fatalf("%+v", in)
	}
	if v := c.View(); v.Summary.Frames != 1 || v.Summary.Other != 1 || v.Summary.Devices != 0 {
		t.Fatalf("%+v", v.Summary)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", weave.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry")), "x"); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", weave.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2]), "x"); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Frames == 0 {
		t.Fatal("frames before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(weave.Options{})
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 400, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		for _, x := range v.Devices {
			c.Device(x.ID)
		}
		c.Learn()
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
