package admrlp2p

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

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

// NodeType represents the type of node using the relay system
type NodeType int

const (
	// ClientNode represents mobile or browser clients that need robust relay connections
	ClientNode NodeType = iota
	// BackendNode represents server-side nodes with stable connections
	BackendNode
)

// RelayConfig contains configuration options for relay connections
type RelayConfig struct {
	// Type of node connecting to relays
	NodeType NodeType
	// Region identifier for region-based relay selection
	Region string
	// Logger instance
	Logger *zap.Logger
}

// DefaultRelayConfig returns default configuration for a client node
func DefaultRelayConfig() RelayConfig {
	return RelayConfig{
		NodeType: ClientNode,
		Logger:   nil,
	}
}

// RelayManager manages one relay: connect, reserve, heartbeat, refresh, reconnect.
type RelayManager struct {
	host        host.Host
	info        *peer.AddrInfo
	isConnected atomic.Bool
	config      RelayConfig
	// background loops
	cancelHB context.CancelFunc
	notifyNb *network.NotifyBundle
	region   string // Region tag for the relay
	// channels & mutexes
	reconnectCh chan struct{}
	mu          sync.Mutex
	// stats
	hbLast time.Time
	hbOK   bool
	loopWg sync.WaitGroup
	logger *zap.Logger
}

// NewRelayManager builds one manager.
// addr is a multiaddr string; logger is optional.
func NewRelayManager(h host.Host, addr string, opts ...RelayOption) (*RelayManager, error) {
	ai, err := peer.AddrInfoFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid relay addr: %w", err)
	}

	config := DefaultRelayConfig()
	for _, opt := range opts {
		opt(&config)
	}

	logger := config.Logger
	if logger == nil {
		logger = zap.NewNop()
	}

	logger = logger.Named("RelayManager").With(zap.String("peer", ai.ID.String()))

	// Extract region from multiaddr if available
	region := "" // Default empty region
	for _, ma := range ai.Addrs {
		// Check for region tag in the multiaddr
		if regionStr, err := extractRegionFromAddr(ma.String()); err == nil && regionStr != "" {
			region = regionStr
			break
		}
	}

	if region != "" {
		logger = logger.With(zap.String("region", region))
	}

	return &RelayManager{
		host:        h,
		info:        ai,
		region:      region,
		config:      config,
		reconnectCh: make(chan struct{}, 1),
		hbLast:      time.Now(),
		hbOK:        true,
		logger:      logger,
	}, nil
}

// RelayOption configures a RelayManager
type RelayOption func(*RelayConfig)

// WithNodeType sets the type of node connecting to relays
func WithNodeType(nodeType NodeType) RelayOption {
	return func(c *RelayConfig) {
		c.NodeType = nodeType
	}
}

// WithRegion sets the desired region for relay selection
func WithRegion(region string) RelayOption {
	return func(c *RelayConfig) {
		c.Region = region
	}
}

// WithLogger sets a custom logger for the relay manager
func WithLogger(logger *zap.Logger) RelayOption {
	return func(c *RelayConfig) {
		c.Logger = logger
	}
}

// extractRegionFromAddr attempts to extract a region tag from a multiaddress
// Format example: /dns4/relay-ap-southeast-2.example.com/tcp/4001/p2p/QmRelay123
func extractRegionFromAddr(addr string) (string, error) {
	// This is a simple implementation - in production you'd want more robust parsing
	// Look for common AWS region patterns in the address
	regions := []string{
		"us-east-1", "us-east-2", "us-west-1", "us-west-2",
		"ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2",
		"eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3",
		"sa-east-1", "libp2p",
	}

	for _, region := range regions {
		if regionIdx := indexString(addr, region); regionIdx >= 0 {
			return region, nil
		}
	}

	// If no specific region pattern is found
	return "", fmt.Errorf("no region found in address")
}

// indexString is a simple helper to find a substring
func indexString(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// GetRegion returns the region tag of the relay
func (rm *RelayManager) GetRegion() string {
	return rm.region
}

// ConnectAndMeasureLatency dials+reserves then does 3–5 heartbeats.
// NO background loops or notifications are started here.
func (rm *RelayManager) ConnectAndMeasureLatency(ctx context.Context) (*LatencyStats, error) {
	if err := rm.connect(ctx); err != nil {
		return nil, err
	}
	return rm.measure(ctx)
}

// measure runs N heartbeats and returns avg+stddev.
func (rm *RelayManager) measure(ctx context.Context) (*LatencyStats, error) {
	n := 3 // Fixed number for backend nodes
	samples := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		d, err := rm.sendHeartbeat(ctx)
		if err != nil {
			return nil, err
		}
		samples = append(samples, d)
	}
	stats := calculateStats(samples)
	rm.logger.Debug("latency measured",
		zap.Duration("avg", stats.Average),
		zap.Duration("stddev", stats.StdDev),
	)
	return stats, nil
}

// connect does host.Connect + circuit.Reserve with exponential backoff.
func (rm *RelayManager) connect(ctx context.Context) error {
	backoff := RetryInterval
	for i := 0; i < MaxRetryAttempts; i++ {
		if err := rm.host.Connect(ctx, *rm.info); err == nil {
			rv, err := circuit.Reserve(ctx, rm.host, *rm.info)
			if err != nil {
				rm.logger.Error("initial reservation failed", zap.Error(err))
				return err
			}
			rm.isConnected.Store(true)
			rm.hbLast = time.Now()
			rm.hbOK = true
			rm.logger.Info("reserved", zap.String("expires", rv.Expiration.Format(time.RFC3339)))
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

// Start begins background loops. If not yet connected, it will call connect once.
func (rm *RelayManager) Start(ctx context.Context) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if rm.cancelHB != nil {
		return // already running
	}

	if !rm.isConnected.Load() {
		if err := rm.connect(ctx); err != nil {
			rm.logger.Error("start: final connect failed", zap.Error(err))
			return
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	rm.cancelHB = cancel

	// Register network notifications for all node types
	nb := &network.NotifyBundle{
		ConnectedF: func(_ network.Network, c network.Conn) {
			if c.RemotePeer() == rm.info.ID {
				rm.logger.Info("network connected")
				rm.hbOK = true
				rm.hbLast = time.Now()
			}
		},
		DisconnectedF: func(_ network.Network, c network.Conn) {
			if c.RemotePeer() == rm.info.ID {
				rm.logger.Warn("network disconnected")
				rm.hbOK = false

				// For client nodes, trigger reconnect
				if rm.config.NodeType == ClientNode {
					select {
					case rm.reconnectCh <- struct{}{}:
					default:
					}
				}
			}
		},
	}
	rm.notifyNb = nb
	rm.host.Network().Notify(nb)

	// Start background loops based on node type
	if rm.config.NodeType == ClientNode {
		// For client nodes, start all robustness loops
		rm.loopWg.Add(3)
		go func() {
			defer rm.loopWg.Done()
			rm.handleReconnections(ctx)
		}()
		go func() {
			defer rm.loopWg.Done()
			rm.runHeartbeat(ctx)
		}()
		go func() {
			defer rm.loopWg.Done()
			rm.runRefresh(ctx)
		}()
		rm.logger.Info("client background loops started")
	} else {
		// For backend nodes, just start the reservation refresh loop
		rm.loopWg.Add(1)
		go func() {
			defer rm.loopWg.Done()
			rm.runRefresh(ctx)
		}()
		rm.logger.Info("backend reservation refresh loop started")
	}
}

// Stop cancels background loops, de‑registers notifications, closes peer.
func (rm *RelayManager) Stop() {
	rm.logger.Info("RelayManager stopping...")
	// Cancel context and unregister notifications
	rm.mu.Lock()
	if rm.cancelHB != nil {
		rm.logger.Debug("Cancelling background context")
		rm.cancelHB()
		rm.cancelHB = nil // Prevent double cancel
	}
	if rm.notifyNb != nil {
		rm.logger.Debug("Unregistering network notifications")
		rm.host.Network().StopNotify(rm.notifyNb)
		rm.notifyNb = nil
	}
	rm.mu.Unlock()

	// Wait for background goroutines to exit
	waitDone := make(chan struct{})
	go func() {
		rm.logger.Debug("Waiting for background goroutines to exit")
		rm.loopWg.Wait()
		close(waitDone)
	}()

	// Wait with timeout
	select {
	case <-waitDone:
		rm.logger.Debug("All background goroutines exited cleanly")
	case <-time.After(3 * time.Second):
		rm.logger.Warn("Timed out waiting for background goroutines, forcing shutdown")
	}

	rm.isConnected.Store(false)
	rm.logger.Info("RelayManager stopped")
}

// handleReconnections listens on reconnectCh and re‑attempts connect+reserve.
func (rm *RelayManager) handleReconnections(ctx context.Context) {
	defer func() {
		rm.logger.Debug("handleReconnections goroutine exiting")
	}()

	for {
		select {
		case <-ctx.Done():
			rm.logger.Debug("handleReconnections received context done")
			return
		case <-rm.reconnectCh:
			rm.logger.Info("reconnect triggered")
			if err := rm.connect(ctx); err != nil {
				rm.logger.Error("reconnect failed", zap.Error(err))
			} else {
				rm.logger.Info("reconnected")
			}
		}
	}
}

// runHeartbeat pings every HeartbeatInterval, triggers reconnect on timeout/fail.
func (rm *RelayManager) runHeartbeat(ctx context.Context) {
	ticker := time.NewTicker(HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if rm.hbOK && time.Since(rm.hbLast) > HeartbeatTimeout {
				rm.logger.Warn("heartbeat timeout")
				rm.hbOK = false
				select {
				case rm.reconnectCh <- struct{}{}:
				default:
				}
				continue
			}

			if _, err := rm.sendHeartbeat(ctx); err != nil {
				rm.logger.Warn("heartbeat failed", zap.Error(err))
				if rm.hbOK {
					rm.hbOK = false
					select {
					case rm.reconnectCh <- struct{}{}:
					default:
					}
				}
			}
		}
	}
}

// runRefresh periodically re‑reserves the circuit; on error triggers reconnect.
func (rm *RelayManager) runRefresh(ctx context.Context) {
	ticker := time.NewTicker(ReservationRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rv, err := circuit.Reserve(ctx, rm.host, *rm.info)
			if err != nil {
				rm.logger.Error("reservation refresh failed", zap.Error(err))

				// For client nodes, trigger reconnect
				if rm.config.NodeType == ClientNode {
					select {
					case rm.reconnectCh <- struct{}{}:
					default:
					}
				}
				continue
			}
			rm.logger.Info("reservation refreshed", zap.String("expires", rv.Expiration.Format(time.RFC3339)))
		}
	}
}

// sendHeartbeat streams ping→pong and measures RTT.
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

	rtt := time.Since(start)
	rm.hbLast = time.Now()
	rm.hbOK = true
	rm.logger.Debug("heartbeat ok", zap.Duration("rtt", rtt))
	return rtt, nil
}
