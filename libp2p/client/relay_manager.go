package client

import (
	"context"
	"fmt"
	"io"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"golang.org/x/exp/rand"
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
	host             host.Host
	relayInfo        *peer.AddrInfo
	reconnectChan    chan struct{}
	heartbeatState   *HeartbeatState
	heartbeatCancel  context.CancelFunc
	isConnected      atomic.Bool
	lock             sync.RWMutex
	reservationState *ReservationState
}

type ReservationState struct {
	sync.RWMutex
	reservation     *circuit.Reservation
	lastRefreshTime time.Time
}

type HeartbeatState struct {
	sync.RWMutex
	lastHeartbeat time.Time
	active        bool
}

// NewRelayManager creates a new RelayManager instance
func NewRelayManager(host host.Host, relayAddr string) (*RelayManager, error) {
	relayAddrInfo, err := peer.AddrInfoFromString(relayAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid relay address: %w", err)
	}

	return &RelayManager{
		host:          host,
		relayInfo:     relayAddrInfo,
		reconnectChan: make(chan struct{}, 1),
		heartbeatState: &HeartbeatState{
			lastHeartbeat: time.Now(),
		},
		reservationState: &ReservationState{},
	}, nil
}

// MeasureLatency performs latency measurements with optimized error handling
func (rm *RelayManager) MeasureLatency(ctx context.Context) (*LatencyStats, error) {
	numMeasurements := 3 + rand.Intn(3)
	measurements := make([]time.Duration, 0, numMeasurements)

	for i := 0; i < numMeasurements; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
			latency, err := rm.sendHeartbeat(ctx)
			if err != nil {
				return nil, fmt.Errorf("latency measurement failed: %w", err)
			}
			measurements = append(measurements, latency)
		}
	}

	stats := calculateStats(measurements)
	return stats, nil
}

// Start begins the RelayManager's operation with improved error handling
func (rm *RelayManager) Start(ctx context.Context) error {
	rm.lock.Lock()
	if !rm.isConnected.Load() {
		if err := rm.connectToRelay(ctx); err != nil {
			rm.lock.Unlock()
			return fmt.Errorf("failed to start relay manager: %w", err)
		}
	}
	rm.lock.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	rm.heartbeatCancel = cancel

	rm.setupNetworkNotifications()
	go rm.startHeartbeat(ctx)
	go rm.handleReconnections(ctx)
	go rm.maintainReservation(ctx)

	return nil
}

// setupNetworkNotifications configures network event handlers
func (rm *RelayManager) setupNetworkNotifications() {
	rm.host.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			if rm.relayInfo.ID == c.RemotePeer() {
				log.Println("🔗 Relay connection established")
				rm.heartbeatState.Lock()
				rm.heartbeatState.active = true
				rm.heartbeatState.lastHeartbeat = time.Now()
				rm.heartbeatState.Unlock()
			}
		},
		DisconnectedF: func(_ network.Network, c network.Conn) {
			if rm.relayInfo.ID == c.RemotePeer() {
				rm.heartbeatState.Lock()
				rm.heartbeatState.active = false
				rm.heartbeatState.lastHeartbeat = time.Now()
				rm.heartbeatState.Unlock()
				log.Printf("⚠️ Relay %s disconnected", rm.relayInfo.ID.ShortString())
				select {
				case rm.reconnectChan <- struct{}{}:
				default:
				}
			}
		},
	})
}

// handleReconnections manages relay reconnection attempts
func (rm *RelayManager) handleReconnections(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-rm.reconnectChan:
			if err := rm.connectToRelay(ctx); err != nil {
				log.Printf("❌ Reconnection failed: %v", err)
			}
		}
	}
}

// connectToRelay attempts to connect with exponential backoff
func (rm *RelayManager) connectToRelay(ctx context.Context) error {
	backoff := RetryInterval
	for attempt := 0; attempt < MaxRetryAttempts; attempt++ {
		if err := rm.attemptConnection(ctx); err == nil {
			rm.isConnected.Store(true)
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

// maintainReservation periodically refreshes the relay reservation
func (rm *RelayManager) maintainReservation(ctx context.Context) {
	ticker := time.NewTicker(ReservationRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := rm.refreshReservation(ctx); err != nil {
				log.Printf("Failed to refresh reservation with relay %s: %v",
					rm.relayInfo.ID.ShortString(), err)
				// Trigger reconnection if reservation fails
				select {
				case rm.reconnectChan <- struct{}{}:
				default:
				}
			}
		}
	}
}

// refreshReservation attempts to refresh the relay reservation
func (rm *RelayManager) refreshReservation(ctx context.Context) error {
	reservation, err := circuit.Reserve(ctx, rm.host, *rm.relayInfo)
	if err != nil {
		return fmt.Errorf("failed to refresh reservation: %w", err)
	}

	rm.reservationState.Lock()
	rm.reservationState.reservation = reservation
	rm.reservationState.lastRefreshTime = time.Now()
	rm.reservationState.Unlock()

	log.Printf("🎟️ Refreshed reservation with relay %s, expires: %s",
		rm.relayInfo.ID.ShortString(),
		reservation.Expiration.Format(time.RFC3339))

	return nil
}

// attemptConnection performs a single connection attempt
func (rm *RelayManager) attemptConnection(ctx context.Context) error {
	if err := rm.host.Connect(ctx, *rm.relayInfo); err != nil {
		return err
	}

	// Get initial reservation
	reservation, err := circuit.Reserve(ctx, rm.host, *rm.relayInfo)
	if err != nil {
		return fmt.Errorf("failed to make initial reservation: %w", err)
	}

	rm.reservationState.Lock()
	rm.reservationState.reservation = reservation
	rm.reservationState.lastRefreshTime = time.Now()
	rm.reservationState.Unlock()

	rm.heartbeatState.Lock()
	rm.heartbeatState.lastHeartbeat = time.Now()
	rm.heartbeatState.active = true
	rm.heartbeatState.Unlock()

	log.Printf("🎟️ Initial reservation obtained with relay %s, expires: %s",
		rm.relayInfo.ID.ShortString(),
		reservation.Expiration.Format(time.RFC3339))

	return nil
}

// updateLastHeartbeat updates the last heartbeat time thread-safely
func (rm *RelayManager) updateLastHeartbeat() {
	rm.heartbeatState.Lock()
	rm.heartbeatState.lastHeartbeat = time.Now()
	rm.heartbeatState.Unlock()
}

// Stop gracefully stops the RelayManager
func (rm *RelayManager) Stop() {
	rm.lock.Lock()
	defer rm.lock.Unlock()

	if rm.heartbeatCancel != nil {
		rm.heartbeatCancel()
	}

	for _, conn := range rm.host.Network().ConnsToPeer(rm.relayInfo.ID) {
		conn.Close()
	}

	rm.isConnected.Store(false)
	log.Printf("🔴 RelayManager stopped for: %s", rm.relayInfo.ID.ShortString())
}

// SelectRelays selects the 2 most stable relays based on average latency and standard deviation
func SelectRelays(relayManagers []*RelayManager) []*RelayManager {
	// Measure latency for all relays
	latencyStats := make([]*LatencyStats, len(relayManagers))
	for i, rm := range relayManagers {
		stats, err := rm.MeasureLatency(context.Background())
		if err != nil {
			log.Printf("Failed to measure latency for relay %s: %v", rm.relayInfo.ID.ShortString(), err)
			continue
		}
		latencyStats[i] = stats
	}

	// Sort relays based on stability and latency
	type RelayScore struct {
		Manager *RelayManager
		Score   float64 // Lower score is better (function of latency and stdDev)
	}
	var scores []RelayScore
	for i, stats := range latencyStats {
		if stats == nil {
			continue
		}
		// Calculate score as a weighted sum of average latency and standard deviation
		// Adjust weights as needed to prioritize stability or latency
		latencyWeight := 0.7
		stdDevWeight := 0.3
		score := latencyWeight*float64(stats.Average) + stdDevWeight*float64(stats.StdDev)
		scores = append(scores, RelayScore{
			Manager: relayManagers[i],
			Score:   score,
		})
	}

	// Sort by score (lower is better)
	sort.Slice(scores, func(i, j int) bool {
		return scores[i].Score < scores[j].Score
	})

	// Select the top 2 relays
	var selectedRelays []*RelayManager
	for i := 0; i < len(scores) && i < 2; i++ {
		selectedRelays = append(selectedRelays, scores[i].Manager)
	}

	return selectedRelays
}

// ConnectAndMeasureLatency connects to a relay and measures latency
func (rm *RelayManager) ConnectAndMeasureLatency(ctx context.Context) (*LatencyStats, error) {
	if err := rm.connectToRelay(ctx); err != nil {
		return nil, fmt.Errorf("failed to connect to relay: %w", err)
	}

	// Measure latency
	stats, err := rm.MeasureLatency(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to measure latency: %w", err)
	}

	return stats, nil
}

// sendHeartbeat sends a heartbeat message and measures the round-trip time
func (rm *RelayManager) sendHeartbeat(ctx context.Context) (time.Duration, error) {
	start := time.Now()

	// Create a new stream for the heartbeat
	stream, err := rm.host.NewStream(ctx, rm.relayInfo.ID, protocol.ID(HeartbeatProtocol))
	if err != nil {
		return 0, fmt.Errorf("failed to create heartbeat stream: %w", err)
	}
	defer stream.Close()

	// Send "ping"
	if _, err := stream.Write([]byte("ping")); err != nil {
		return 0, fmt.Errorf("failed to write heartbeat: %w", err)
	}

	// Wait for "pong"
	response := make([]byte, 4)
	if _, err := io.ReadFull(stream, response); err != nil {
		return 0, fmt.Errorf("failed to read heartbeat response: %w", err)
	}

	if string(response) != "pong" {
		return 0, fmt.Errorf("invalid heartbeat response: %s", string(response))
	}

	latency := time.Since(start)
	rm.heartbeatState.Lock()
	rm.heartbeatState.lastHeartbeat = time.Now()
	rm.heartbeatState.active = true
	rm.heartbeatState.Unlock()

	log.Printf("♥️ Heartbeat to %s successful, latency: %v", rm.relayInfo.ID.ShortString(), latency)
	return latency, nil
}

// startHeartbeat starts the periodic heartbeat mechanism
func (rm *RelayManager) startHeartbeat(ctx context.Context) {
	ticker := time.NewTicker(HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rm.heartbeatState.Lock()
			if rm.heartbeatState.active && time.Since(rm.heartbeatState.lastHeartbeat) > HeartbeatTimeout {
				log.Printf("⚠️ Heartbeat timeout detected for relay %s. Triggering reconnection...", rm.relayInfo.ID.ShortString())
				rm.heartbeatState.active = false
				rm.heartbeatState.Unlock()
				rm.reconnectChan <- struct{}{}
				continue
			}
			rm.heartbeatState.Unlock()

			// Send heartbeat
			if _, err := rm.sendHeartbeat(ctx); err != nil {
				log.Printf("Failed to send/receive heartbeat to %s: %v", rm.relayInfo.ID.ShortString(), err)
				rm.heartbeatState.Lock()
				if rm.heartbeatState.active {
					rm.heartbeatState.active = false
					rm.reconnectChan <- struct{}{}
				}
				rm.heartbeatState.Unlock()
			}
		}
	}
}
