package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// The largest non-jumbo UDP payload fits in a uint16 length. Zero is a valid
// datagram, not an end marker.
const maxDatagram = 65527

var errDatagramSize = errors.New("invalid UDP datagram size")

type framedConn struct{ *tls.Conn }

func (c framedConn) Read(p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n > maxDatagram || n > len(p) {
		return 0, errDatagramSize
	}
	return io.ReadFull(c.Conn, p[:n])
}

func (c framedConn) Write(p []byte) (int, error) {
	if len(p) > maxDatagram {
		return 0, errDatagramSize
	}
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(p)))
	if err := writeAll(c.Conn, header[:]); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	return c.Conn.Write(p)
}

// Close aborts a packet tunnel; there is no UDP half-close.
func (c framedConn) Close() error { return c.NetConn().Close() }

type udpSession struct {
	ctx    context.Context
	cancel context.CancelFunc
	b      *binding
	from   netip.AddrPort
	queue  chan []byte
}

func (s *udpSession) Read(p []byte) (int, error) {
	select {
	case <-s.ctx.Done():
		return 0, s.ctx.Err()
	case packet := <-s.queue:
		if err := s.ctx.Err(); err != nil {
			return 0, err
		}
		if len(packet) > len(p) {
			return 0, errDatagramSize
		}
		return copy(p, packet), nil
	}
}

func (s *udpSession) Write(p []byte) (int, error) {
	s.b.writeMu.Lock()
	defer s.b.writeMu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	// Replies share the listening socket, so serialize changes to the write
	// deadline. Reads and other listeners are unaffected.
	if err := s.b.udp.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return 0, err
	}
	return s.b.udp.WriteToUDPAddrPort(p, s.from)
}

func (s *udpSession) Close() error {
	s.cancel()
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	return writeStream(w, b, nil)
}

func writeStream(w io.Writer, b []byte, counter *atomic.Uint64) error {
	for len(b) != 0 {
		n, err := w.Write(b)
		if counter != nil && n > 0 {
			counter.Add(uint64(n))
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func abortStream(c io.Closer) {
	if tlsConn, ok := c.(*tls.Conn); ok {
		_ = tlsConn.NetConn().Close()
	} else {
		_ = c.Close()
	}
}

// a is the client side for entry bridges. Peer-only bridges pass nil traffic.
func bridge(ctx context.Context, a, b io.ReadWriteCloser, datagrams bool, idle time.Duration, traffic *trafficCounters) {
	activity := make(chan struct{}, 1)
	done := make(chan error, 2)
	pump := func(dst io.Writer, src io.Reader, counter *atomic.Uint64) {
		size := 32 * 1024
		if datagrams {
			size = maxDatagram + 1
		}
		buf := make([]byte, size)
		for {
			n, err := src.Read(buf)
			if datagrams {
				// Some kernels report an oversized UDP datagram as truncated.
				// Drop it rather than emitting a partial packet.
				if err == nil && n <= maxDatagram {
					var written int
					written, err = dst.Write(buf[:n])
					if err == nil && written != n {
						err = io.ErrShortWrite
					}
					// A datagram only counts if the entire payload was written.
					if err == nil && counter != nil && written > 0 {
						counter.Add(uint64(written))
					}
				}
			} else if n > 0 {
				if writeErr := writeStream(dst, buf[:n], counter); writeErr != nil {
					done <- writeErr
					return
				}
			}
			if err == nil && (n > 0 || datagrams) {
				select {
				case activity <- struct{}{}:
				default:
				}
			}
			if err != nil {
				if !datagrams && errors.Is(err, io.EOF) {
					// Propagate EOF while allowing the reverse stream to drain.
					if half, ok := dst.(interface{ CloseWrite() error }); ok {
						err = half.CloseWrite()
					}
				}
				done <- err
				return
			}
		}
	}
	var upload, download *atomic.Uint64
	if traffic != nil {
		upload, download = &traffic.upload, &traffic.download
	}
	go pump(a, b, download)
	go pump(b, a, upload)
	timer := time.NewTimer(idle)
	defer timer.Stop()
	remaining := 2
running:
	for remaining > 0 {
		select {
		case err := <-done:
			remaining--
			if err != nil || datagrams {
				break running
			}
		case <-activity:
			timer.Reset(idle)
		case <-timer.C:
			select {
			case <-activity:
				timer.Reset(idle)
			default:
				break running
			}
		case <-ctx.Done():
			break running
		}
	}
	abortStream(a)
	abortStream(b)
	for ; remaining > 0; remaining-- {
		<-done
	}
}

var _ io.ReadWriteCloser = (*udpSession)(nil)
var _ net.Conn = framedConn{}
