// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package ice

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/turn/v5"
	stunx "github.com/viamrobotics/ice/v4/internal/stun"
)

const (
	tcpRelayReadBufferPackets  = 1024
	tcpRelayWriteBufferBytes   = 4 * 1024 * 1024
	tcpRelayBindTimeout        = 10 * time.Second
	tcpRelayPermissionAttempts = 3
)

type tcpRelayAllocation interface {
	Addr() net.Addr
	SetDeadline(time.Time) error
	Close() error
}

// tcpRelayConn is the packet conn of a relay candidate backed by a TURN TCP allocation (RFC 6062).
// Each peer that dials the relayed address gets its own data connection to the TURN server.
type tcpRelayConn struct {
	*tcpPacketConn

	log              logging.LeveledLogger
	allocation       tcpRelayAllocation
	dial             func() (transport.TCPConn, error)
	accept           func(net.Conn) (net.Conn, error)
	createPermission func(...net.Addr) error

	mu        sync.Mutex
	permitted map[netip.Addr]struct{}
	nextConn  *lazyTCPConn
}

func newTCPRelayConn(
	client *turn.Client,
	allocation tcpRelayAllocation,
	accept func(net.Conn) (net.Conn, error),
	dial func() (transport.TCPConn, error),
	log logging.LeveledLogger,
) *tcpRelayConn {
	conn := &tcpRelayConn{
		tcpPacketConn: newTCPPacketConn(tcpPacketParams{
			ReadBuffer:  tcpRelayReadBufferPackets,
			LocalAddr:   allocation.Addr(),
			Logger:      log,
			WriteBuffer: tcpRelayWriteBufferBytes,
		}),
		log:              log,
		allocation:       allocation,
		dial:             dial,
		accept:           accept,
		createPermission: client.CreatePermission,
		permitted:        make(map[netip.Addr]struct{}),
	}
	go conn.acceptLoop()

	return conn
}

func (c *tcpRelayConn) acceptLoop() {
	for {
		conn := &lazyTCPConn{dial: c.dial}
		if !c.setNextConn(conn) {
			return
		}

		dataConn, err := c.accept(conn)
		if err == nil {
			err = conn.SetDeadline(time.Time{})
		}
		if err == nil {
			err = c.AddConn(dataConn, nil)
		}
		if err != nil {
			_ = conn.Close()
			if c.isClosed() {
				return
			}
			c.log.Warnf("Failed to accept connection on TCP relay %s: %v", c.LocalAddr(), err)
		}
	}
}

func (c *tcpRelayConn) setNextConn(conn *lazyTCPConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.isClosed() {
		return false
	}
	c.nextConn = conn

	return true
}

// ReadFrom skips the errors of individual peer connections: the relayed address keeps accepting
// new ones, so only closing the relay ends the reads.
func (c *tcpRelayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.tcpPacketConn.ReadFrom(b)
		if err == nil || c.isClosed() {
			return n, addr, err
		}
		c.log.Debugf("Failed to read from peer %s of TCP relay %s: %v", addr, c.LocalAddr(), err)
	}
}

// permit asks the TURN server, without blocking, to accept connections from ip. A TURN server
// refuses peers that have no permission.
func (c *tcpRelayConn) permit(ip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.permitted[ip]; ok || c.isClosed() {
		return
	}
	c.permitted[ip] = struct{}{}

	go func() {
		var err error
		// The first attempt can fail only because the nonce expired.
		for range tcpRelayPermissionAttempts {
			if err = c.createPermission(&net.TCPAddr{IP: ip.AsSlice(), Zone: ip.Zone()}); err == nil || c.isClosed() {
				return
			}
		}
		c.log.Infof("Failed to permit %s on TCP relay %s: %v", ip, c.LocalAddr(), err)

		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.permitted, ip)
	}()
}

func (c *tcpRelayConn) Close() error {
	if c.isClosed() {
		return nil
	}
	err := c.tcpPacketConn.Close()

	// Expiring the deadline is what unblocks a pending accept, closing the allocation does not.
	_ = c.allocation.SetDeadline(time.Now())
	c.mu.Lock()
	if c.nextConn != nil {
		_ = c.nextConn.Close()
	}
	c.mu.Unlock()

	if closeErr := c.allocation.Close(); err == nil {
		err = closeErr
	}

	return err
}

// lazyTCPConn dials on the first write. The TURN client wants a connection before it waits for a
// peer, and TURN servers drop connections that stay idle until one shows up.
type lazyTCPConn struct {
	transport.TCPConn

	dial   func() (transport.TCPConn, error)
	mu     sync.Mutex
	closed bool
}

func (c *lazyTCPConn) Write(b []byte) (int, error) {
	if c.TCPConn == nil {
		if err := c.connect(); err != nil {
			return 0, err
		}
	}

	return c.TCPConn.Write(b)
}

func (c *lazyTCPConn) connect() error {
	conn, err := c.dial()
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = conn.Close()

		return net.ErrClosed
	}
	c.TCPConn = conn

	return conn.SetDeadline(time.Now().Add(tcpRelayBindTimeout))
}

func (c *lazyTCPConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	if c.TCPConn == nil {
		return nil
	}

	return c.TCPConn.Close()
}

// gatherTCPRelayCandidate allocates a TCP relayed address over locConn, which is a connection to
// serverAddr, and takes ownership of locConn.
func (a *Agent) gatherTCPRelayCandidate(
	ctx context.Context,
	generation uint64,
	url stun.URI,
	network string,
	serverAddr *net.TCPAddr,
	locConn net.PacketConn,
	ep relayEndpoint,
) {
	client, err := turn.NewClient(&turn.ClientConfig{
		Conn:                   locConn,
		Username:               url.Username,
		Password:               url.Password,
		LoggerFactory:          a.loggerFactory,
		Net:                    a.net,
		RequestedAddressFamily: requestedRelayAddressFamily(tcpRelayNetworkTypes(a.networkTypes)),
	})
	if err != nil {
		closeConnAndLog(locConn, a.log, "failed to create new TURN client %s %s", serverAddr, err)

		return
	}

	if err = client.Listen(); err != nil {
		client.Close()
		closeConnAndLog(locConn, a.log, "failed to listen on TURN client %s %s", serverAddr, err)

		return
	}

	allocation, err := client.AllocateTCPWithContext(ctx)
	if err != nil {
		client.Close()
		closeConnAndLog(locConn, a.log, "failed to allocate TCP on TURN client %s %s", serverAddr, err)

		return
	}

	conn := newTCPRelayConn(
		client,
		allocation,
		func(conn net.Conn) (net.Conn, error) { return allocation.AcceptTCPWithConn(conn) },
		func() (transport.TCPConn, error) { return a.net.DialTCP(network, nil, serverAddr) },
		a.loggerFactory.NewLogger("tcprelay"),
	)
	ep.network = tcp
	ep.protocol = tcp
	ep.conn = conn
	ep.onClose = func() error {
		client.Close()

		return locConn.Close()
	}
	ep.closeConn = func() {
		if closeErr := conn.Close(); closeErr != nil {
			a.log.Warnf("Failed to close relay %v", closeErr)
		}
	}

	relayAddr, ok := allocation.Addr().(*net.TCPAddr)
	if !ok || shouldFilterLocationTracked(relayAddr.IP) {
		a.log.Warnf("TURN address %s can't be used for a relay candidate", allocation.Addr())
		a.closeRelayEndpoint(ep)

		return
	}
	ep.address = relayAddr.IP
	ep.port = relayAddr.Port

	a.addRelayCandidates(ctx, generation, ep)
}

// tcpRelayNetworkTypes returns the TCP network types of the configured IP families. TCP relays are
// opted into on their own, so a configuration that lists only UDP types still gets them.
func tcpRelayNetworkTypes(networkTypes []NetworkType) []NetworkType {
	var ipv4, ipv6 bool
	for _, networkType := range configuredNetworkTypes(networkTypes) {
		ipv4 = ipv4 || networkType.IsIPv4()
		ipv6 = ipv6 || networkType.IsIPv6()
	}

	res := []NetworkType{}
	if ipv4 {
		res = append(res, NetworkTypeTCP4)
	}
	if ipv6 {
		res = append(res, NetworkTypeTCP6)
	}

	return res
}

func tcpRelayConnOf(cand Candidate) *tcpRelayConn {
	relay, ok := cand.(*CandidateRelay)
	if !ok {
		return nil
	}
	conn, _ := relay.conn.(*tcpRelayConn)

	return conn
}

// addRemoteActiveTCPCandidate lets a remote active candidate connect to the local TCP relays. The
// candidate isn't paired: the remote side connects and then shows up as peer reflexive.
// Note: the caller should hold the agent lock.
func (a *Agent) addRemoteActiveTCPCandidate(cand Candidate) {
	ip := cand.addrPort().Addr().Unmap()
	if !ip.IsValid() {
		return
	}

	a.remoteActiveTCPAddrs = append(a.remoteActiveTCPAddrs, ip)
	for _, locals := range a.localCandidates {
		for _, local := range locals {
			a.permitRemoteActiveTCP(local)
		}
	}
}

func (a *Agent) permitRemoteActiveTCP(local Candidate) {
	conn := tcpRelayConnOf(local)
	if conn == nil {
		return
	}
	for _, ip := range a.remoteActiveTCPAddrs {
		if ip.Is4() == local.NetworkType().IsIPv4() {
			conn.permit(ip)
		}
	}
}

// addActiveTCPSrflxCandidate adds an active candidate with our external address, so that the
// remote learns which address to permit on its TCP relay.
func (a *Agent) addActiveTCPSrflxCandidate(remoteCandidate Candidate, generation uint64) {
	ip, err := a.reflexiveIP(remoteCandidate.NetworkType())
	if err != nil {
		a.log.Infof("Failed to get external address to reach TCP relay %s: %v", remoteCandidate, err)

		return
	}

	if err = a.loop.Run(a.loop, func(context.Context) {
		if generation != a.remoteCandidateGeneration {
			return
		}

		conn := newRedialingActiveTCPConn(a.loop, "", remoteCandidate.addrPort(), a.log) //nolint:contextcheck
		relAddr, relPort := a.relatedAddress(ip.AsSlice(), "", 0)
		localCandidate, candErr := NewCandidateServerReflexive(&CandidateServerReflexiveConfig{
			Network:   remoteCandidate.NetworkType().String(),
			Address:   ip.String(),
			Port:      activeTCPCandidatePort,
			Component: ComponentRTP,
			RelAddr:   relAddr,
			RelPort:   relPort,
			TCPType:   TCPTypeActive,
		})
		if candErr != nil {
			closeConnAndLog(conn, a.log, "Failed to create Active ICE-TCP Candidate: %v", candErr)

			return
		}

		a.addLocalActiveTCPCandidate(localCandidate, conn, remoteCandidate)
		a.requestConnectivityCheck()
	}); err != nil {
		a.log.Warnf("Failed to add active TCP candidate for %s: %v", remoteCandidate, err)
	}
}

// reflexiveIP returns our external address according to the first STUN or TURN server that answers.
func (a *Agent) reflexiveIP(networkType NetworkType) (netip.Addr, error) {
	err := errNoReflexiveServer
	for _, url := range a.urls {
		var ip netip.Addr
		if ip, err = a.reflexiveIPFromServer(url, networkType); err == nil {
			return ip, nil
		}
		a.log.Debugf("Failed to get external address from %s: %v", url, err)
	}

	return netip.Addr{}, err
}

func (a *Agent) reflexiveIPFromServer(url *stun.URI, networkType NetworkType) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(a.loop, a.stunGatherTimeout)
	defer cancel()

	conn, serverAddr, err := a.dialReflexiveServer(ctx, url, networkType)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close() //nolint:errcheck

	transaction, err := stunx.NewXORMappedAddrTransaction()
	if err != nil {
		return netip.Addr{}, err
	}
	mapped, err := transaction.RunPacketConn(ctx, conn, serverAddr, a.stunGatherTimeout)
	if err != nil {
		return netip.Addr{}, err
	}

	ip, ok := netip.AddrFromSlice(mapped.IP)
	ip = ip.Unmap()
	if !ok || ip.Is4() != networkType.IsIPv4() || shouldFilterLocationTrackedIP(ip) {
		return netip.Addr{}, errInvalidAddress
	}

	return ip, nil
}

func (a *Agent) dialReflexiveServer(
	ctx context.Context, url *stun.URI, networkType NetworkType,
) (net.PacketConn, net.Addr, error) {
	address := net.JoinHostPort(url.Host, strconv.Itoa(url.Port))
	secure := url.Scheme == stun.SchemeTypeSTUNS || url.Scheme == stun.SchemeTypeTURNS

	if effectiveURLProtoType(*url) == stun.ProtoTypeUDP {
		if secure {
			return nil, nil, errReflexiveServerUnsupported
		}
		network := udp4
		if networkType.IsIPv6() {
			network = udp6
		}
		serverAddr, err := a.net.ResolveUDPAddr(network, address)
		if err != nil {
			return nil, nil, err
		}
		conn, err := a.net.ListenUDP(network, nil)

		return conn, serverAddr, err
	}

	serverAddr, err := a.net.ResolveTCPAddr(networkType.String(), address)
	if err != nil {
		return nil, nil, err
	}
	tcpConn, err := a.net.DialTCP(networkType.String(), nil, serverAddr)
	if err != nil {
		return nil, nil, err
	}
	if !secure {
		return turn.NewSTUNConn(tcpConn), serverAddr, nil
	}

	tlsConn := tls.Client(tcpConn, &tls.Config{
		ServerName:         url.Host,
		InsecureSkipVerify: a.insecureSkipVerify, //nolint:gosec
	})
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, errors.Join(err, tcpConn.Close())
	}

	return turn.NewSTUNConn(tlsConn), serverAddr, nil
}
