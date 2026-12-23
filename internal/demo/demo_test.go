package demo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/linkweaver/internal/frame"
	"github.com/betulaydurmuss/linkweaver/internal/pcap"
)

func TestFramesAreSteady(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != 4275 || len(a) != len(b) {
		t.Fatalf("%d frames", len(a))
	}
	kinds := map[frame.Kind]int{}
	for i, f := range a {
		if f.At != b[i].At || f.Tap != b[i].Tap || !bytes.Equal(f.Data, b[i].Data) {
			t.Fatalf("frame %d differs between runs", i)
		}
		if i > 0 && f.At < a[i-1].At {
			t.Fatalf("frame %d out of order", i)
		}
		if f.At > Length || f.Tap < 0 || f.Tap >= len(Taps) {
			t.Fatalf("frame %d: at %v tap %d", i, f.At, f.Tap)
		}
		fr, err := frame.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		kinds[fr.Kind]++
	}
	if kinds[frame.LLDP] != 455 || kinds[frame.CDP] != 180 || kinds[frame.STP] != 3600 || kinds[frame.Other] != 40 {
		t.Fatalf("%v", kinds)
	}
}

func TestWritePcap(t *testing.T) {
	var b bytes.Buffer
	n, err := WritePcap(&b)
	if err != nil || n != 4275 {
		t.Fatal(n, err)
	}
	r, err := pcap.NewReader(&b)
	if err != nil || r.Format() != pcap.FormatPcapNG {
		t.Fatal(err)
	}
	var names []string
	count := 0
	for {
		p, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		count++
		if !slices.Contains(names, p.IfName) {
			names = append(names, p.IfName)
		}
		if p.Time.Before(Start) {
			t.Fatal(p.Time)
		}
	}
	slices.Sort(names)
	want := slices.Clone(Taps)
	slices.Sort(want)
	if count != n || !slices.Equal(names, want) {
		t.Fatalf("%d packets on %v", count, names)
	}
}

type failWriter struct{ after int }

func (w *failWriter) Write(p []byte) (int, error) {
	if w.after <= 0 {
		return 0, errors.New("disk full")
	}
	w.after--
	return len(p), nil
}

func TestWritePcapErrors(t *testing.T) {
	for _, after := range []int{0, 1, 5, 40} {
		if _, err := WritePcap(&failWriter{after: after}); err == nil {
			t.Errorf("after %d writes: no error", after)
		}
	}
}

func TestReplay(t *testing.T) {
	var got []pcap.Packet
	Replay(context.Background(), 1e9, func(p pcap.Packet) { got = append(got, p) })
	if len(got) != 4275 || got[0].IfName == "" || got[0].Link != pcap.LinkEthernet {
		t.Fatalf("%d packets", len(got))
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	start := time.Now()
	Replay(ctx, 0, func(pcap.Packet) {
		n++
		cancel()
	})
	if n != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("%d packets after cancel", n)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	n = 0
	Replay(ctx, 1e9, func(pcap.Packet) { n++ })
	if n != 0 {
		t.Fatalf("%d packets from a done context", n)
	}
}

func TestPolicyNamesTheCampus(t *testing.T) {
	for _, s := range []string{"root core-1 core-2 lab-1", "edge acc-1 Gi0/*", "stp-version rstp"} {
		if !strings.Contains(Policy, s) {
			t.Errorf("policy lacks %q", s)
		}
	}
}
