package pcap

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestNGWriterRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	g, err := NewNGWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	a, err := g.AddInterface(LinkEthernet, "tap-core")
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.AddInterface(LinkLinuxSLL, "")
	if err != nil || a != 0 || b != 1 {
		t.Fatalf("%d %d %v", a, b, err)
	}
	t0 := time.Date(2026, 3, 2, 9, 0, 0, 123456789, time.UTC)
	frames := []struct {
		id   int
		data string
	}{{0, "abc"}, {1, "defgh"}, {0, strings.Repeat("x", 61)}}
	for n, f := range frames {
		if err := g.Write(f.id, t0.Add(time.Duration(n)*time.Second), []byte(f.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Write(2, t0, nil); err == nil {
		t.Fatal("an interface that was not added was accepted")
	}
	if err := g.Write(0, t0, make([]byte, maxPacket+1)); err == nil {
		t.Fatal("an oversized packet was accepted")
	}
	r, err := NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for n, f := range frames {
		p, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if string(p.Data) != f.data || p.Interface != f.id || !p.Time.Equal(t0.Add(time.Duration(n)*time.Second)) {
			t.Fatalf("frame %d: %+v", n, p)
		}
		want := map[int]string{0: "tap-core", 1: ""}[f.id]
		if p.IfName != want {
			t.Fatalf("frame %d: interface name %q", n, p.IfName)
		}
		if f.id == 1 && p.Link != LinkLinuxSLL {
			t.Fatalf("link %v", p.Link)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestNGWriterErrors(t *testing.T) {
	if _, err := NewNGWriter(failWriter{}); err == nil {
		t.Fatal("a failing writer was accepted")
	}
	var buf bytes.Buffer
	g, _ := NewNGWriter(&buf)
	if _, err := g.AddInterface(LinkEthernet, strings.Repeat("n", 0xfff1)); err == nil {
		t.Fatal("a huge name was accepted")
	}
	g.w = failWriter{}
	if _, err := g.AddInterface(LinkEthernet, "x"); err == nil {
		t.Fatal("a failing writer was accepted")
	}
}

func TestInterfacesAcrossSections(t *testing.T) {
	var buf bytes.Buffer
	for range 2 {
		g, _ := NewNGWriter(&buf)
		_, _ = g.AddInterface(LinkEthernet, "a")
		_, _ = g.AddInterface(LinkEthernet, "b")
		_ = g.Write(1, time.Unix(1, 0), []byte("x"))
	}
	r, err := NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{1, 3} {
		p, err := r.Next()
		if err != nil || p.Interface != want || p.IfName != "b" {
			t.Fatalf("%+v %v", p, err)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }
