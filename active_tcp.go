// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/transport/v5/packetio"
)

const (
	// RFC 6544, section 4.5: active candidates, which accept no connections, use the discard port.
	activeTCPCandidatePort = 9

	activeTCPRedialWindow   = 30 * time.Second
	activeTCPMinRedialDelay = 100 * time.Millisecond
	activeTCPMaxRedialDelay = time.Second
)

type activeTCPConn struct {
	readBuffer, writeBuffer *packetio.Buffer
	localAddr, remoteAddr   atomic.Value
	conn                    atomic.Value // stores net.Conn
	closed                  atomic.Bool
	cancel                  context.CancelFunc
	redial                  bool
	unanswered              []byte // last packet written before the remote answered
}

// newActiveTCPConn dials remoteAddress once, from localAddress or, if that is empty, from any address.
func newActiveTCPConn(
	ctx context.Context,
	localAddress string,
	remoteAddress netip.AddrPort,
	log logging.LeveledLogger,
) *activeTCPConn {
	return startActiveTCPConn(ctx, localAddress, remoteAddress, 0, log)
}

// newRedialingActiveTCPConn keeps dialing until the remote answers. A TURN server drops our
// connections to a TCP relay until the peer that owns the relay has permitted our address.
func newRedialingActiveTCPConn(
	ctx context.Context,
	localAddress string,
	remoteAddress netip.AddrPort,
	log logging.LeveledLogger,
) *activeTCPConn {
	return startActiveTCPConn(ctx, localAddress, remoteAddress, activeTCPRedialWindow, log)
}

func startActiveTCPConn(
	ctx context.Context,
	localAddress string,
	remoteAddress netip.AddrPort,
	redialWindow time.Duration,
	log logging.LeveledLogger,
) *activeTCPConn {
	ctx, cancel := context.WithCancel(ctx)
	conn := &activeTCPConn{
		readBuffer:  packetio.NewBuffer(),
		writeBuffer: packetio.NewBuffer(),
		cancel:      cancel,
		redial:      redialWindow > 0,
	}

	var laddr *net.TCPAddr
	if localAddress != "" {
		var err error
		if laddr, err = getTCPAddrOnInterface(localAddress); err != nil {
			cancel()
			conn.closed.Store(true)
			log.Infof("Failed to dial TCP address %s: %v", remoteAddress, err)

			return conn
		}
		conn.localAddr.Store(laddr)
	}

	go func() {
		defer cancel()
		defer conn.closed.Store(true)

		giveUpAt := time.Now().Add(redialWindow)
		delay := activeTCPMinRedialDelay
		for !conn.run(ctx, laddr, remoteAddress, log) && !conn.closed.Load() && time.Now().Before(giveUpAt) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(2*delay, activeTCPMaxRedialDelay)
			if laddr != nil {
				// The previous connection can still hold the port.
				laddr = &net.TCPAddr{IP: laddr.IP, Zone: laddr.Zone}
			}
		}
	}()

	return conn
}

// run dials and then writes until the connection ends. It returns whether the remote ever answered.
func (a *activeTCPConn) run(
	ctx context.Context, laddr *net.TCPAddr, remoteAddress netip.AddrPort, log logging.LeveledLogger,
) bool {
	dialer := &net.Dialer{}
	if laddr != nil {
		dialer.LocalAddr = laddr
	}
	conn, err := dialer.DialContext(ctx, "tcp", remoteAddress.String())
	if err != nil {
		log.Infof("Failed to dial TCP address %s: %v", remoteAddress, err)

		return false
	}
	a.conn.Store(conn)
	a.remoteAddr.Store(conn.RemoteAddr())

	var answered atomic.Bool
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		a.readLoop(conn, &answered, log)
		if a.redial && !answered.Load() {
			// Wake up the write loop so that it stops using this connection.
			_ = a.writeBuffer.SetReadDeadline(time.Now())
		}
	}()

	a.writeLoop(conn, &answered, log)

	if err := conn.Close(); err != nil {
		log.Infof("Failed to close connection: %s", err)
	}
	if a.redial {
		<-readerDone
		_ = a.writeBuffer.SetReadDeadline(time.Time{})
	}

	return answered.Load()
}

func (a *activeTCPConn) readLoop(conn net.Conn, answered *atomic.Bool, log logging.LeveledLogger) {
	buff := make([]byte, receiveMTU)

	for !a.closed.Load() {
		n, err := readStreamingPacket(conn, buff)
		if err != nil {
			log.Infof("Failed to read streaming packet: %s", err)

			return
		}
		answered.Store(true)

		if _, err := a.readBuffer.Write(buff[:n], nil); err != nil {
			log.Infof("Failed to write to buffer: %s", err)

			return
		}
	}
}

func (a *activeTCPConn) writeLoop(conn net.Conn, answered *atomic.Bool, log logging.LeveledLogger) {
	// A connection that the remote drops swallows what was written to it, and by the time the
	// remote accepts one the agent may have stopped sending checks.
	if a.unanswered != nil {
		if _, err := writeStreamingPacket(conn, a.unanswered); err != nil {
			log.Infof("Failed to write streaming packet: %s", err)

			return
		}
	}

	buff := make([]byte, receiveMTU)

	for !a.closed.Load() {
		n, _, err := a.writeBuffer.Read(buff, nil)
		if err != nil {
			log.Infof("Failed to read from buffer: %s", err)

			return
		}
		if a.redial && !answered.Load() {
			a.unanswered = append(a.unanswered[:0], buff[:n]...)
		}

		if _, err = writeStreamingPacket(conn, buff[:n]); err != nil {
			log.Infof("Failed to write streaming packet: %s", err)

			return
		}
	}
}

func (a *activeTCPConn) ReadFrom(buff []byte) (n int, srcAddr net.Addr, err error) {
	if a.closed.Load() {
		return 0, nil, io.ErrClosedPipe
	}

	n, _, err = a.readBuffer.Read(buff, nil)
	// RemoteAddr is assuredly set *after* we can read from the buffer
	srcAddr = a.RemoteAddr()

	return
}

func (a *activeTCPConn) WriteTo(buff []byte, _ net.Addr) (n int, err error) {
	if a.closed.Load() {
		return 0, io.ErrClosedPipe
	}

	return a.writeBuffer.Write(buff, nil)
}

func (a *activeTCPConn) Close() error {
	a.closed.Store(true)
	a.cancel()
	_ = a.readBuffer.Close()
	_ = a.writeBuffer.Close()
	if c, ok := a.conn.Load().(net.Conn); ok {
		_ = c.Close()
	}

	return nil
}

func (a *activeTCPConn) LocalAddr() net.Addr {
	if v, ok := a.localAddr.Load().(*net.TCPAddr); ok {
		return v
	}

	return &net.TCPAddr{}
}

// RemoteAddr returns the remote address of the connection which is only
// set once a background goroutine has successfully dialed. That means
// this may return ":0" for the address prior to that happening. If this
// becomes an issue, we can introduce a synchronization point between Dial
// and these methods.
func (a *activeTCPConn) RemoteAddr() net.Addr {
	if v, ok := a.remoteAddr.Load().(*net.TCPAddr); ok {
		return v
	}

	return &net.TCPAddr{}
}

func (a *activeTCPConn) SetDeadline(t time.Time) error {
	if a.closed.Load() {
		return io.EOF
	}
	if c, ok := a.conn.Load().(net.Conn); ok {
		return c.SetDeadline(t)
	}

	return io.EOF
}

func (a *activeTCPConn) SetReadDeadline(t time.Time) error {
	if a.closed.Load() {
		return io.EOF
	}
	if c, ok := a.conn.Load().(net.Conn); ok {
		return c.SetReadDeadline(t)
	}

	return io.EOF
}

func (a *activeTCPConn) SetWriteDeadline(t time.Time) error {
	if a.closed.Load() {
		return io.EOF
	}
	if c, ok := a.conn.Load().(net.Conn); ok {
		return c.SetWriteDeadline(t)
	}

	return io.EOF
}

func getTCPAddrOnInterface(address string) (*net.TCPAddr, error) {
	addr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}

	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = l.Close()
	}()

	tcpAddr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return nil, errInvalidAddress
	}

	return tcpAddr, nil
}
