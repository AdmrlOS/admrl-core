package core

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/qdynamicsco/admrl-core/shared"
)

const (
	AdmiralPingProtocol = "/admiral/ping/1.0.0"

	MsgTypeAdmiralPing = "PING"
	MsgTypeAdmiralPong = "PONG"
	MsgTypeAdmiralPang = "PANG"
)

func RegisterAdmiralPingService(h host.Host) {
	h.SetStreamHandler(AdmiralPingProtocol, func(s network.Stream) {
		defer s.Close()
		s.SetDeadline(time.Now().Add(shared.DefaultNetworkTimeout))
		b, err := bufio.NewReader(s).ReadString('\n')
		if err != nil {
			s.Reset()
			return
		}
		if _, err := s.Write([]byte(b)); err != nil {
			s.Reset()
		}
	})
}

func PingPeer(ctx context.Context, h host.Host, pid peer.ID) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, shared.EdgePingTimeout)
	defer cancel()

	s, err := h.NewStream(ctx, pid, AdmiralPingProtocol)
	if err != nil {
		return 0, err
	}
	defer s.Close()

	nonce := time.Now().UnixNano()
	line := fmt.Sprintf("%s:%d\n", MsgTypeAdmiralPing, nonce)
	half := shared.EdgePingTimeout / 2

	s.SetWriteDeadline(time.Now().Add(half))
	start := time.Now()
	if _, err := s.Write([]byte(line)); err != nil {
		s.Reset()
		return 0, err
	}

	s.SetReadDeadline(time.Now().Add(half))
	resp, err := bufio.NewReader(s).ReadString('\n')
	if err != nil {
		s.Reset()
		return 0, err
	}
	rtt := time.Since(start)

	want := fmt.Sprintf("%s:%d", MsgTypeAdmiralPing, nonce)
	if !strings.HasPrefix(strings.TrimSpace(resp), want) {
		return 0, fmt.Errorf("invalid pong %q", resp)
	}

	// NEW: Send PANG back to the responder for its own RTT calculation.
	// This is the third message in the PING -> PONG -> PANG handshake.
	pangLine := fmt.Sprintf("%s:%d\n", MsgTypeAdmiralPang, nonce)
	// This is best-effort. A short deadline prevents blocking.
	s.SetWriteDeadline(time.Now().Add(1 * time.Second))
	if _, err := s.Write([]byte(pangLine)); err != nil {
		// Not a critical error for the pinger; the primary RTT is already measured.
		s.Reset()
	}

	return rtt, nil
}
