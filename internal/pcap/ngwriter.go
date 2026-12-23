package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// NGWriter writes a pcapng file with one section and any number of
// interfaces, timestamps in nanoseconds.
type NGWriter struct {
	w      io.Writer
	ifaces int
}

// NewNGWriter writes the section header.
func NewNGWriter(w io.Writer) (*NGWriter, error) {
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body[0:], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(body[4:], 1)
	binary.LittleEndian.PutUint64(body[8:], 0xffffffffffffffff)
	if err := writeBlock(w, blockSHB, body); err != nil {
		return nil, err
	}
	return &NGWriter{w: w}, nil
}

// AddInterface describes an interface and returns its number.
func (g *NGWriter) AddInterface(link LinkType, name string) (int, error) {
	if len(name) > 0xfff0 {
		return 0, errors.New("interface name is too long")
	}
	body := make([]byte, 8, 32+len(name))
	binary.LittleEndian.PutUint16(body[0:], uint16(link)) //nolint:gosec // link types fit in 16 bits
	binary.LittleEndian.PutUint32(body[4:], maxPacket)
	if name != "" {
		body = option(body, 2, []byte(name))
	}
	body = option(body, 9, []byte{9})
	body = option(body, 0, nil)
	if err := writeBlock(g.w, blockIDB, body); err != nil {
		return 0, err
	}
	g.ifaces++
	return g.ifaces - 1, nil
}

// Write appends one packet captured whole on interface id.
func (g *NGWriter) Write(id int, t time.Time, data []byte) error {
	if id < 0 || id >= g.ifaces {
		return fmt.Errorf("interface %d was not added", id)
	}
	if len(data) > maxPacket {
		return fmt.Errorf("packet of %d bytes does not fit in %d", len(data), maxPacket)
	}
	ns := uint64(t.UnixNano()) //nolint:gosec // capture times are after 1970
	body := make([]byte, 20, 24+len(data))
	binary.LittleEndian.PutUint32(body[0:], uint32(id)) //nolint:gosec // bounded by g.ifaces
	// The timestamp is two 32-bit words, the high one first.
	var ts [8]byte
	binary.LittleEndian.PutUint64(ts[:], ns)
	copy(body[4:8], ts[4:])
	copy(body[8:12], ts[:4])
	binary.LittleEndian.PutUint32(body[12:], uint32(len(data))) //nolint:gosec // bounded by maxPacket
	binary.LittleEndian.PutUint32(body[16:], uint32(len(data))) //nolint:gosec // bounded by maxPacket
	return writeBlock(g.w, blockEPB, pad(append(body, data...)))
}

func option(b []byte, code uint16, v []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(v))) //nolint:gosec // checked by the callers
	return pad(append(b, v...))
}

func pad(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func writeBlock(w io.Writer, typ uint32, body []byte) error {
	total := uint32(12 + len(body)) //nolint:gosec // bodies are bounded by maxPacket
	out := make([]byte, 0, total)
	out = binary.LittleEndian.AppendUint32(out, typ)
	out = binary.LittleEndian.AppendUint32(out, total)
	out = append(out, body...)
	out = binary.LittleEndian.AppendUint32(out, total)
	_, err := w.Write(out)
	return err
}
