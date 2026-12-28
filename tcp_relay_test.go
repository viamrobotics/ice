// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

package ice

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5/test"
	"github.com/pion/turn/v5"
	"github.com/stretchr/testify/require"
)

// startTCPRelayServer returns the TURN over TCP and STUN over UDP URLs of a local server.
func startTCPRelayServer(t *testing.T) (turnURL, stunURL *stun.URI) {
	t.Helper()

	listener, err := net.Listen("tcp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port                                        //nolint:forcetypeassert
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) //nolint:noctx
	require.NoError(t, err)
	stunPort := packetConn.LocalAddr().(*net.UDPAddr).Port //nolint:forcetypeassert

	generator := &turn.RelayAddressGeneratorNone{Address: localhostIPStr}
	allowPeer := func(net.Addr, net.IP) bool { return true }
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:             "pion.ly", //nolint:goconst
		AuthHandler:       optimisticAuthHandler,
		ListenerConfigs:   []turn.ListenerConfig{{Listener: listener, RelayAddressGenerator: generator, PermissionHandler: allowPeer}},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: packetConn, RelayAddressGenerator: generator, PermissionHandler: allowPeer}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, server.Close()) })

	turnURL = &stun.URI{
		Scheme: stun.SchemeTypeTURN, Host: localhostIPStr, Port: port, Proto: stun.ProtoTypeTCP,
		Username: "username", Password: "password", //nolint:goconst
	}
	stunURL = &stun.URI{
		Scheme: stun.SchemeTypeSTUN, Host: localhostIPStr, Port: stunPort,
		Proto: stun.ProtoTypeUDP,
	}

	return turnURL, stunURL
}

func newTCPRelayTestAgent(t *testing.T, opts ...AgentOption) *Agent {
	t.Helper()

	agent, err := NewAgentWithOptions(append([]AgentOption{
		WithIncludeLoopback(),
		WithIPFilter(net.IP.IsLoopback),
		WithMulticastDNSMode(MulticastDNSModeDisabled),
		WithRelayAcceptanceMinWait(0),
	}, opts...)...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, agent.Close()) })

	return agent
}

func gatherTestCandidates(t *testing.T, agent *Agent) []Candidate {
	t.Helper()

	gathered := make(chan struct{})
	require.NoError(t, agent.OnCandidate(func(cand Candidate) {
		if cand == nil {
			close(gathered)
		}
	}))
	require.NoError(t, agent.GatherCandidates())
	<-gathered
	candidates, err := agent.GetLocalCandidates()
	require.NoError(t, err)

	return candidates
}

// signalCandidate hands cand to the remote agent the way it arrives over signaling.
func signalCandidate(t *testing.T, cand Candidate, remote *Agent) {
	t.Helper()

	copied, err := UnmarshalCandidate(cand.Marshal())
	require.NoError(t, err)
	require.NoError(t, remote.AddRemoteCandidate(copied))
}

func TestCandidateTCPTypeRoundTrip(t *testing.T) {
	for _, raw := range []string{
		"1 1 tcp 1 192.0.2.1 9 typ srflx raddr 0.0.0.0 rport 9 tcptype active",
		"1 1 tcp 1 192.0.2.1 5000 typ relay raddr 0.0.0.0 rport 9 tcptype passive",
	} {
		cand, err := UnmarshalCandidate(raw)
		require.NoError(t, err)
		require.Equal(t, raw, cand.Marshal())
		require.IsType(t, &net.TCPAddr{}, cand.addr())
	}
}

func TestTCPRelayGather(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	defer test.TimeOut(20 * time.Second).Stop()

	for _, tc := range []struct {
		name     string
		enabled  bool
		types    []NetworkType
		network  NetworkType
		tcpType  TCPType
		expected int
	}{
		{"enabled", true, nil, NetworkTypeTCP4, TCPTypePassive, 1},
		{"enabled with only UDP network types", true, []NetworkType{NetworkTypeUDP4}, NetworkTypeTCP4, TCPTypePassive, 1},
		{"enabled with only TCP network types", true, []NetworkType{NetworkTypeTCP4}, NetworkTypeTCP4, TCPTypePassive, 1},
		{"enabled for another IP family", true, []NetworkType{NetworkTypeUDP6}, 0, 0, 0},
		{"disabled", false, []NetworkType{NetworkTypeUDP4}, NetworkTypeUDP4, TCPTypeUnspecified, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turnURL, _ := startTCPRelayServer(t)
			opts := []AgentOption{
				WithUrls([]*stun.URI{turnURL}),
				WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
				WithNetworkTypes(tc.types),
			}
			if tc.enabled {
				opts = append(opts, WithTCPAllocationsForLocalRelayCandidates())
			}

			candidates := gatherTestCandidates(t, newTCPRelayTestAgent(t, opts...))
			require.Len(t, candidates, tc.expected)
			for _, cand := range candidates {
				require.Equal(t, CandidateTypeRelay, cand.Type())
				require.Equal(t, tc.network, cand.NetworkType())
				require.Equal(t, tc.tcpType, cand.TCPType())
			}
		})
	}
}

func TestTCPRelayConnection(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	defer test.TimeOut(40 * time.Second).Stop()

	for _, tc := range []struct {
		name         string
		signaledType CandidateType
		useTURNURL   bool
		delay        time.Duration
	}{
		{name: "host candidate", signaledType: CandidateTypeHost},
		{name: "external address over UDP", signaledType: CandidateTypeServerReflexive},
		{name: "external address over TCP", signaledType: CandidateTypeServerReflexive, useTURNURL: true},
		// By then the peer has used up the checks of its pairs.
		{name: "late signaling", signaledType: CandidateTypeServerReflexive, delay: 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turnURL, stunURL := startTCPRelayServer(t)
			relayAgent := newTCPRelayTestAgent(t,
				WithUrls([]*stun.URI{turnURL}),
				WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
				WithNetworkTypes([]NetworkType{NetworkTypeTCP4}),
				WithTCPAllocationsForLocalRelayCandidates(),
			)
			peerURL := stunURL
			if tc.useTURNURL {
				peerURL = turnURL
			}
			peerAgent := newTCPRelayTestAgent(t,
				WithUrls([]*stun.URI{peerURL}),
				WithNetworkTypes([]NetworkType{NetworkTypeTCP4}),
			)

			// signalCandidate can't run in the callback, since it can fail the test.
			peerCandidates := make(chan Candidate, 10)
			require.NoError(t, peerAgent.OnCandidate(func(cand Candidate) {
				if cand != nil && cand.TCPType() == TCPTypeActive && cand.Type() == tc.signaledType {
					peerCandidates <- cand
				}
			}))

			relayCandidates := gatherTestCandidates(t, relayAgent)
			require.Len(t, relayCandidates, 1)
			signalCandidate(t, relayCandidates[0], peerAgent)

			type result struct {
				conn *Conn
				err  error
			}
			accepted := make(chan result, 1)
			peerUfrag, peerPwd, err := peerAgent.GetLocalUserCredentials()
			require.NoError(t, err)
			relayUfrag, relayPwd, err := relayAgent.GetLocalUserCredentials()
			require.NoError(t, err)
			go func() {
				conn, acceptErr := relayAgent.Accept(context.Background(), peerUfrag, peerPwd)
				accepted <- result{conn, acceptErr}
			}()
			go func() {
				_, _ = peerAgent.Dial(context.Background(), relayUfrag, relayPwd)
			}()

			peerCandidate := <-peerCandidates
			require.Equal(t, activeTCPCandidatePort, peerCandidate.Port())
			time.Sleep(tc.delay)
			signalCandidate(t, peerCandidate, relayAgent)

			res := <-accepted
			require.NoError(t, res.err)
			pair := relayAgent.getSelectedPair()
			require.NotNil(t, pair)
			require.Equal(t, CandidateTypeRelay, pair.Local.Type())
			require.Equal(t, NetworkTypeTCP4, pair.Local.NetworkType())

			require.Eventually(t, func() bool { return peerAgent.getSelectedPair() != nil }, 5*time.Second, 10*time.Millisecond)
			peerConn := &Conn{agent: peerAgent}
			buf := make([]byte, 16)
			for _, conns := range [][2]*Conn{{res.conn, peerConn}, {peerConn, res.conn}} {
				_, err = conns[0].Write([]byte("hello"))
				require.NoError(t, err)
				n, readErr := conns[1].Read(buf)
				require.NoError(t, readErr)
				require.Equal(t, "hello", string(buf[:n]))
			}
		})
	}
}

func TestRemoteActiveTCPCandidate(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	defer test.TimeOut(20 * time.Second).Stop()

	turnURL, _ := startTCPRelayServer(t)
	agent := newTCPRelayTestAgent(t,
		WithUrls([]*stun.URI{turnURL}),
		WithCandidateTypes([]CandidateType{CandidateTypeRelay}),
		WithTCPAllocationsForLocalRelayCandidates(),
		WithRemoteIPFilter(func(ip net.IP) bool { return !ip.Equal(net.IPv4(127, 0, 0, 3)) }),
	)
	permitted := func(conn *tcpRelayConn) []netip.Addr {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		addrs := []netip.Addr{}
		for ip := range conn.permitted {
			addrs = append(addrs, ip)
		}

		return addrs
	}
	addRemote := func(address string) {
		cand, err := NewCandidateHost(&CandidateHostConfig{
			Network: tcp, Address: address, Port: activeTCPCandidatePort, Component: 1, TCPType: TCPTypeActive,
		})
		require.NoError(t, err)
		signalCandidate(t, cand, agent)
	}

	// The remote candidate can arrive before the relay exists.
	addRemote("127.0.0.2")
	require.Eventually(t, func() bool {
		var known int
		require.NoError(t, agent.loop.Run(agent.loop, func(context.Context) { known = len(agent.remoteActiveTCPAddrs) }))

		return known == 1
	}, 5*time.Second, 10*time.Millisecond)
	conn := tcpRelayConnOf(gatherTestCandidates(t, agent)[0])
	require.NotNil(t, conn)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("127.0.0.2")}, permitted(conn))

	addRemote("127.0.0.3")
	addRemote("::1")
	addRemote("abc.local")
	addRemote("127.0.0.4")
	require.Eventually(t, func() bool { return len(permitted(conn)) == 2 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.ElementsMatch(t, []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.4")}, permitted(conn))

	require.NoError(t, agent.Restart("", ""))
	require.True(t, conn.isClosed())
	require.Empty(t, agent.remoteActiveTCPAddrs)
}

func TestRedialingActiveTCPConn(t *testing.T) {
	t.Cleanup(test.CheckRoutines(t))
	defer test.TimeOut(20 * time.Second).Stop()

	listener, err := net.Listen("tcp4", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	defer listener.Close() //nolint:errcheck

	conn := newRedialingActiveTCPConn(
		t.Context(), "127.0.0.1:0", netAddrToAddrPort(listener.Addr()), logging.NewDefaultLoggerFactory().NewLogger("ice"),
	)
	_, err = conn.WriteTo([]byte("check"), nil)
	require.NoError(t, err)

	buf := make([]byte, 16)
	for range 3 {
		dropped, acceptErr := listener.Accept()
		require.NoError(t, acceptErr)
		n, readErr := readStreamingPacket(dropped, buf)
		require.NoError(t, readErr)
		require.Equal(t, "check", string(buf[:n]))
		require.NoError(t, dropped.Close())
	}

	kept, err := listener.Accept()
	require.NoError(t, err)
	defer kept.Close() //nolint:errcheck
	_, err = writeStreamingPacket(kept, []byte("answer"))
	require.NoError(t, err)
	n, addr, err := conn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "answer", string(buf[:n]))
	require.Equal(t, listener.Addr().String(), addr.String())

	require.NoError(t, conn.Close())
}
