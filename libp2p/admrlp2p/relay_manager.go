package admrlp2p

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"math/rand/v2"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"go.uber.org/zap"
)

const (
	HeartbeatProtocol          = "/heartbeat/1.0.0"
	HeartbeatInterval          = 10 * time.Second
	HeartbeatTimeout           = 30 * time.Second
	MaxRetryAttempts           = 3
	RetryInterval              = 5 * time.Second
	ReservationRefreshInterval = 45 * time.Second
)

type RelayManager struct {
	host        host.Host
	info        *peer.AddrInfo
	isConnected atomic.Bool
	hbState     *heartbeatState
	resvState   *reservationState
	reconnectCh chan struct{}
	cancelHB    context.CancelFunc
	logger      *zap.Logger
}

type heartbeatState struct {
	last time.Time
	ok   bool
}

type reservationState struct {
	r    *circuit.Reservation
	last time.Time
}

func NewRelayManager(
	h host.Host,
	addr string,
	logger *zap.Logger,
) (*RelayManager, error) {
	ai, err := peer.AddrInfoFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid relay addr: %w", err)
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &RelayManager{
		host:        h,
		info:        ai,
		reconnectCh: make(chan struct{}, 1),
		hbState:     &heartbeatState{last: time.Now(), ok: true},
		resvState:   &reservationState{},
		logger:      logger.Named("RelayManager").With(zap.String("peer", ai.ID.String())),
	}, nil
}

// ConnectAndMeasureLatency ensures a connection/reservation, then runs 3–5 heartbeats.
func (rm *RelayManager) ConnectAndMeasureLatency(ctx context.Context) (*LatencyStats, error) {
	if err := rm.connect(ctx); err != nil {
		return nil, err
	}
	return rm.measure(ctx)
}

func (rm *RelayManager) measure(ctx context.Context) (*LatencyStats, error) {
	n := 3 + rand.IntN(3)
	samples := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		d, err := rm.sendHeartbeat(ctx)
		if err != nil {
			return nil, err
		}
		samples = append(samples, d)
	}
	stats := calculateStats(samples)
	rm.logger.Debug("measured latency",
		zap.Duration("avg", stats.Average),
		zap.Duration("stddev", stats.StdDev),
	)
	return stats, nil
}

func (rm *RelayManager) connect(ctx context.Context) error {
	backoff := RetryInterval
	for i := 0; i < MaxRetryAttempts; i++ {
		if err := rm.host.Connect(ctx, *rm.info); err == nil {
			// got a streamable connection, now reserve
			rv, err := circuit.Reserve(ctx, rm.host, *rm.info)
			if err != nil {
				rm.logger.Error("initial reservation failed", zap.Error(err))
				return err
			}
			rm.resvState.r = rv
			rm.resvState.last = time.Now()
			rm.isConnected.Store(true)
			rm.logger.Info("initial reservation obtained",
				zap.String("expires", rv.Expiration.Format(time.RFC3339)),
			)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			backoff *= 2
		}
	}
	return fmt.Errorf("max retry attempts reached")
}

// Start spins up the heartbeat, reservation‐refresh and reconnect loops.
func (rm *RelayManager) Start(ctx context.Context) {
	if rm.cancelHB != nil {
		return // already running
	}
	ctx, cancel := context.WithCancel(ctx)
	rm.cancelHB = cancel

	// watch for disconnections
	rm.host.Network().Notify(&network.NotifyBundle{
		DisconnectedF: func(_ network.Network, c network.Conn) {
			if c.RemotePeer() == rm.info.ID {
				rm.logger.Warn("network reported disconnect")
				rm.hbState.ok = false
				select {
				case rm.reconnectCh <- struct{}{}:
				default:
				}
			}
		},
	})

	go rm.handleReconnections(ctx)
	go rm.runHeartbeat(ctx)
	go rm.runRefresh(ctx)
}

// Stop terminates all background loops and closes connections.
func (rm *RelayManager) Stop() {
	if rm.cancelHB != nil {
		rm.cancelHB()
		rm.cancelHB = nil
	}
	rm.host.Network().ClosePeer(rm.info.ID)
	rm.isConnected.Store(false)
	rm.logger.Info("stopped")
}

// handleReconnections does an immediate reconnect whenever triggered.
func (rm *RelayManager) handleReconnections(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-rm.reconnectCh:
			rm.logger.Info("reconnect triggered")
			if err := rm.connect(ctx); err != nil {
				rm.logger.Error("reconnection failed", zap.Error(err))
			} else {
				rm.logger.Info("reconnected successfully")
			}
		}
	}
}

// runHeartbeat sends periodic pings, fires reconnectCh on timeout/failure.
func (rm *RelayManager) runHeartbeat(ctx context.Context) {
	t := time.NewTicker(HeartbeatInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if rm.hbState.ok && time.Since(rm.hbState.last) > HeartbeatTimeout {
				rm.logger.Warn("heartbeat timeout")
				rm.hbState.ok = false
				select {
				case rm.reconnectCh <- struct{}{}:
				default:
				}
				continue
			}
			if _, err := rm.sendHeartbeat(ctx); err != nil {
				rm.logger.Warn("heartbeat failed", zap.Error(err))
				if rm.hbState.ok {
					rm.hbState.ok = false
					select {
					case rm.reconnectCh <- struct{}{}:
					default:
					}
				}
			}
		}
	}
}

// runRefresh periodically re‑reserves the circuit. reconnectCh on error.
func (rm *RelayManager) runRefresh(ctx context.Context) {
	t := time.NewTicker(ReservationRefreshInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rv, err := circuit.Reserve(ctx, rm.host, *rm.info)
			if err != nil {
				rm.logger.Error("reservation refresh failed", zap.Error(err))
				select {
				case rm.reconnectCh <- struct{}{}:
				default:
				}
				continue
			}
			rm.resvState.r = rv
			rm.resvState.last = time.Now()
			rm.logger.Info("reservation refreshed",
				zap.String("expires", rv.Expiration.Format(time.RFC3339)),
			)
		}
	}
}

// sendHeartbeat streams “ping”→“pong” and returns RTT.
func (rm *RelayManager) sendHeartbeat(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	s, err := rm.host.NewStream(ctx, rm.info.ID, protocol.ID(HeartbeatProtocol))
	if err != nil {
		return 0, err
	}
	defer s.Close()

	if _, err := s.Write([]byte("ping")); err != nil {
		return 0, err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(s, buf); err != nil {
		return 0, err
	}
	if string(buf) != "pong" {
		return 0, fmt.Errorf("bad pong: %q", buf)
	}
	d := time.Since(start)
	rm.hbState.last = time.Now()
	rm.hbState.ok = true
	rm.logger.Debug("heartbeat success", zap.Duration("rtt", d))
	return d, nil
}
