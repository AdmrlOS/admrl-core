package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/qdynamicsco/admrl-core/logger" // Use our new logger package
	"github.com/redis/go-redis/v9"
)

/*
RedisRoutingProvider uses Redis as a backend for peer and relay routing information.
It maintains several types of keys with different TTLs:
Key Structure:
  - peer:<peerID>      -> PeerRelayInfo JSON (TTL: 5m)
    Stores peer to relay mapping and connection details
  - relay:<relayID>    -> Set of connected peer IDs (TTL: 5m)
    Tracks which peers are connected to each relay
  - addr:<relayID>     -> RelayInfo JSON (TTL: 30m)
    Stores relay node information including addresses
  - health:<relayID>   -> Timestamp (TTL: 2m)
    Tracks relay health status
  - backend:<peerID>   -> BackendInfo JSON (TTL: 5m)
    Stores backend node information including addresses

TTL and Cleanup:
- Peer mappings expire after 5 minutes unless refreshed
- Relay information expires after 30 minutes unless renewed
- Backend nodes expire after 5 minutes unless refreshed
- Health checks run every minute
- Relays are considered dead after 2 minutes without updates
Note: The provider: prefix is reserved for future content routing implementation.
*/
const (
	// Key prefixes for Redis
	peerPrefix     = "peer:"     // peer:$peerID -> relay address
	relayPrefix    = "relay:"    // relay:$relayID -> connected peers
	providerPrefix = "provider:" // provider:$contentID -> peer IDs (future use)
	addrPrefix     = "addr:"     // addr:$relayID -> relay listening addresses
	healthPrefix   = "health:"   // health:$relayID -> last health check timestamp
	backendPrefix  = "peer:"     // backend:$peerID -> backend node information

	// TTL values
	peerTTL    = 5 * time.Minute  // How long peer->relay mappings stay valid
	relayTTL   = 30 * time.Minute // How long relay addresses stay valid
	backendTTL = 5 * time.Minute  // How long backend node info stays valid

	// Health check intervals
	healthCheckInterval = 1 * time.Minute // How often to check relay health
	maxHealthAge        = 2 * time.Minute // Maximum age of health check before considering relay dead
)

// RelayInfo stores information about a relay node
type RelayInfo struct {
	ID        peer.ID   `json:"id"`
	Addresses []string  `json:"addresses"`
	UpdatedAt time.Time `json:"updated_at"`
}

// This should go in your routing package
type BackendInfo struct {
	PeerID    peer.ID   `json:"id"`
	Addresses []string  `json:"addresses"`
	Region    string    `json:"region"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RedisRoutingProvider implements custom routing using Redis as a backend
type RedisRoutingProvider struct {
	client *redis.Client
	ctx    context.Context
	cancel context.CancelFunc
	helper *redisHelper
}

const (
	defaultConnectTimeout = 5 * time.Second
)

// NewRedisRoutingProvider creates a new routing provider using an external Redis client
func NewRedisRoutingProvider(client *redis.Client) (*RedisRoutingProvider, error) {
	if client == nil {
		return nil, fmt.Errorf("Redis client is required")
	}

	// Verify connection and basic operations
	ctx, cancel := context.WithTimeout(context.Background(), defaultConnectTimeout)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}
	logger.Info("Successfully connected to Redis")

	// Create provider with background context
	bgCtx, bgCancel := context.WithCancel(context.Background())
	helper := &redisHelper{
		client: client,
	}

	provider := &RedisRoutingProvider{
		client: client,
		ctx:    bgCtx,
		cancel: bgCancel,
		helper: helper,
	}

	// Start background health check routine
	go provider.healthCheckLoop()
	logger.Info("Started background health check routine", "interval", healthCheckInterval)

	return provider, nil
}

// PeerRelayInfo stores the mapping between a peer and its connected relay
type PeerRelayInfo struct {
	PeerID    peer.ID   `json:"peer_id"`
	RelayID   peer.ID   `json:"relay_id"`
	Addresses []string  `json:"addresses"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RegisterBackendNode registers a backend node in Redis
func (r *RedisRoutingProvider) RegisterBackendNode(ctx context.Context, backendInfo BackendInfo) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if backendInfo.PeerID == "" {
		return fmt.Errorf("backend peer ID is required")
	}

	if len(backendInfo.Addresses) == 0 {
		return fmt.Errorf("at least one address is required for a backend node")
	}

	// Update timestamp
	backendInfo.UpdatedAt = time.Now()

	data, err := json.Marshal(backendInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal backend info: %w", err)
	}

	// Store backend info with TTL
	backendKey := backendPrefix + backendInfo.PeerID.String()
	if err = r.client.Set(ctx, backendKey, string(data), backendTTL).Err(); err != nil {
		return fmt.Errorf("failed to register backend node %s: %w",
			backendInfo.PeerID.String(), err)
	}

	logger.Info("Successfully registered backend node",
		"peerID", backendInfo.PeerID.String(),
		"addressCount", len(backendInfo.Addresses),
		"ttl", backendTTL)

	return nil
}

// UpdateBackendNode refreshes the TTL and last-updated timestamp for a backend node
func (r *RedisRoutingProvider) UpdateBackendNode(ctx context.Context, peerID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if peerID == "" {
		return fmt.Errorf("backend peer ID is required")
	}

	backendKey := backendPrefix + peerID.String()

	// Get the current backend info
	data, err := r.client.Get(ctx, backendKey).Result()
	switch {
	case err == redis.Nil:
		return fmt.Errorf("backend node %s not found", peerID)
	case err != nil:
		return fmt.Errorf("failed to get backend node %s from Redis: %w", peerID, err)
	}

	var backendInfo BackendInfo
	if err := json.Unmarshal([]byte(data), &backendInfo); err != nil {
		return fmt.Errorf("failed to parse backend info for %s: %w", peerID, err)
	}

	// Update timestamp
	backendInfo.UpdatedAt = time.Now()

	// Marshal updated info
	updatedData, err := json.Marshal(backendInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal updated backend info: %w", err)
	}

	// Store updated info with TTL
	if err = r.client.Set(ctx, backendKey, string(updatedData), backendTTL).Err(); err != nil {
		return fmt.Errorf("failed to update backend node %s: %w", peerID, err)
	}

	logger.Debug("Successfully refreshed backend node",
		"peerID", peerID.String(),
		"ttl", backendTTL)

	return nil
}

// GetBackendNode retrieves information about a backend node
func (r *RedisRoutingProvider) GetBackendNode(ctx context.Context, peerID peer.ID) (*BackendInfo, error) {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if peerID == "" {
		return nil, fmt.Errorf("backend peer ID is required")
	}

	backendKey := backendPrefix + peerID.String()
	data, err := r.client.Get(ctx, backendKey).Result()
	switch {
	case err == redis.Nil:
		return nil, fmt.Errorf("backend node %s not found", peerID)
	case err != nil:
		return nil, fmt.Errorf("failed to get backend node %s from Redis: %w", peerID, err)
	}

	var info BackendInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		return nil, fmt.Errorf("failed to parse backend info for %s: %w", peerID, err)
	}

	return &info, nil
}

// GetAllBackendNodes retrieves all registered backend nodes
func (r *RedisRoutingProvider) GetAllBackendNodes(ctx context.Context) (map[peer.ID]*BackendInfo, error) {
	ctx, cancel := ensureContextTimeout(ctx, 30*time.Second)
	defer cancel()

	// Scan for all backend keys
	pattern := backendPrefix + "*"
	backendKeys := []string{}
	var cursor uint64
	for {
		keys, nextCursor, err := r.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return nil, fmt.Errorf("failed to scan backend keys: %w", err)
		}
		backendKeys = append(backendKeys, keys...)
		if nextCursor == 0 {
			break
		}
		cursor = nextCursor
	}

	if len(backendKeys) == 0 {
		return map[peer.ID]*BackendInfo{}, nil
	}

	// Get backend info for each key
	result := make(map[peer.ID]*BackendInfo, len(backendKeys))
	for _, key := range backendKeys {
		idStr := strings.TrimPrefix(key, backendPrefix)
		id, err := peer.Decode(idStr)
		if err != nil {
			logger.Warn("Skipping invalid backend peer ID", "peerID", idStr, "error", err)
			continue
		}

		info, err := r.GetBackendNode(ctx, id)
		if err != nil {
			logger.Warn("Failed to get backend node info", "peerID", id.String(), "error", err)
			continue
		}

		result[id] = info
	}

	logger.Info("Retrieved backend nodes",
		"requested", len(backendKeys),
		"successful", len(result))

	return result, nil
}

// RemoveBackendNode removes a backend node from Redis
func (r *RedisRoutingProvider) RemoveBackendNode(ctx context.Context, peerID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if peerID == "" {
		return fmt.Errorf("backend peer ID is required")
	}

	backendKey := backendPrefix + peerID.String()
	deleted, err := r.client.Del(ctx, backendKey).Result()
	if err != nil {
		return fmt.Errorf("failed to remove backend node %s: %w", peerID, err)
	}

	if deleted == 0 {
		logger.Warn("Backend node not found during removal", "peerID", peerID.String())
	} else {
		logger.Info("Successfully removed backend node", "peerID", peerID.String())
	}

	return nil
}

// RegisterPeer registers a peer with its connected relay
func (r *RedisRoutingProvider) RegisterPeer(ctx context.Context, peerInfo PeerRelayInfo) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	// Use helper for validation
	if err := r.helper.validatePeerInfo(peerInfo); err != nil {
		return err
	}

	// Update timestamp
	peerInfo.UpdatedAt = time.Now()
	data, err := json.Marshal(peerInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal peer info: %w", err)
	}

	// Use pipeline for atomic operations
	pipe := r.client.Pipeline()

	// Store peer -> relay mapping with TTL
	peerKey := peerPrefix + peerInfo.PeerID.String()
	pipe.Set(ctx, peerKey, string(data), peerTTL)

	// Add peer to relay's set of connected peers with same TTL
	relayKey := relayPrefix + peerInfo.RelayID.String()
	pipe.SAdd(ctx, relayKey, peerInfo.PeerID.String())
	pipe.Expire(ctx, relayKey, peerTTL)

	// Execute pipeline
	if _, err = pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to register peer %s with relay %s: %w",
			peerInfo.PeerID, peerInfo.RelayID, err)
	}

	logger.Info("Successfully registered peer with relay",
		"peerID", peerInfo.PeerID.String(),
		"relayID", peerInfo.RelayID.String(),
		"ttl", peerTTL)

	return nil
}

// FindPeerRelay finds the relay that a peer is connected to
func (r *RedisRoutingProvider) FindPeerRelay(ctx context.Context, p peer.ID) (*PeerRelayInfo, error) {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if p == "" {
		return nil, fmt.Errorf("peer ID is required")
	}

	key := peerPrefix + p.String()
	data, err := r.client.Get(ctx, key).Result()
	switch {
	case err == redis.Nil:
		return nil, fmt.Errorf("peer %s not found", p)
	case err != nil:
		return nil, fmt.Errorf("failed to get peer %s from Redis: %w", p, err)
	}

	var info PeerRelayInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		return nil, fmt.Errorf("failed to parse peer info for %s: %w", p, err)
	}

	if err := r.helper.validatePeerInfo(info); err != nil {
		return nil, fmt.Errorf("invalid peer info: %w", err)
	}

	return &info, nil
}

// FindRelayPeers finds all peers connected to a relay
func (r *RedisRoutingProvider) FindRelayPeers(ctx context.Context, relayID peer.ID) ([]peer.ID, error) {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if relayID == "" {
		return nil, fmt.Errorf("relay ID is required")
	}

	relayKey := relayPrefix + relayID.String()
	peerIDs, err := r.client.SMembers(ctx, relayKey).Result()
	switch {
	case err == redis.Nil:
		logger.Info("No peers found for relay", "relayID", relayID)
		return []peer.ID{}, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get peers for relay %s: %w", relayID, err)
	}

	peers := make([]peer.ID, 0, len(peerIDs))
	invalidPeers := 0
	for _, idStr := range peerIDs {
		id, err := peer.Decode(idStr)
		if err != nil {
			logger.Warn("Skipping invalid peer ID",
				"peerID", idStr,
				"relayID", relayID,
				"error", err)
			invalidPeers++
			continue
		}
		peers = append(peers, id)
	}

	if invalidPeers > 0 {
		logger.Info("Found peers for relay with some invalid entries",
			"validCount", len(peers),
			"invalidCount", invalidPeers,
			"relayID", relayID)
	} else {
		logger.Info("Found peers for relay", "count", len(peers), "relayID", relayID)
	}

	return peers, nil
}

// Provide implements ContentRouting.Provide
func (r *RedisRoutingProvider) Provide(ctx context.Context, c cid.Cid, announce bool) error {
	if !announce {
		return nil
	}
	return nil // For now, we don't implement content routing
}

// FindProvidersAsync implements ContentRouting.FindProvidersAsync
func (r *RedisRoutingProvider) FindProvidersAsync(ctx context.Context, c cid.Cid, limit int) <-chan peer.AddrInfo {
	ch := make(chan peer.AddrInfo)
	close(ch) // For now, we don't implement content routing
	return ch
}

// findValidAddress validates and selects the first valid relay address
func (r *RedisRoutingProvider) findValidAddress(addresses []string, relayID peer.ID, peerID peer.ID) (*peer.AddrInfo, error) {
	errContext := "relay " + relayID.String()
	if peerID != "" {
		errContext += " (peer " + peerID.String() + ")"
	}

	if len(addresses) == 0 {
		return nil, fmt.Errorf("%s has no addresses", errContext)
	}

	for _, addr := range addresses {
		if addrInfo, err := peer.AddrInfoFromString(addr); err == nil {
			logger.Debug("Using valid relay address", "address", addr)
			return addrInfo, nil
		} else {
			logger.Warn("Invalid address", "context", errContext, "error", err)
		}
	}

	return nil, fmt.Errorf("no valid addresses found for %s", errContext)
}

// FindPeer implements PeerRouting.FindPeer
func (r *RedisRoutingProvider) FindPeer(ctx context.Context, p peer.ID) (peer.AddrInfo, error) {
	// Add timeout if context doesn't have one
	var cancel context.CancelFunc
	if _, ok := ctx.Deadline(); !ok {
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second) // Longer timeout since this makes multiple Redis calls
		defer cancel()
	}

	// First check if this is a backend node
	backendInfo, err := r.GetBackendNode(ctx, p)
	if err == nil {
		logger.Debug("Found backend node directly", "backendID", p.String())
		addrInfo, err := r.findValidAddress(backendInfo.Addresses, p, "")
		if err != nil {
			return peer.AddrInfo{}, err
		}
		return *addrInfo, nil
	}

	// Next check if this is a relay ID by looking in the addr prefix
	relayInfo, err := r.GetRelayInfo(ctx, p)
	if err == nil {
		logger.Debug("Found relay info directly", "relayID", p.String())
		addrInfo, err := r.findValidAddress(relayInfo.Addresses, p, "")
		if err != nil {
			return peer.AddrInfo{}, err
		}
		return *addrInfo, nil
	}

	// Not a backend or relay, look up peer's relay
	logger.Debug("Looking up relay for peer", "peerID", p.String())
	peerInfo, err := r.FindPeerRelay(ctx, p)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("failed to find relay for peer %s: %w", p.String(), err)
	}

	// Log successful peer lookup and relay ID
	logger.Debug("Found relay for peer", "relayID", peerInfo.RelayID.String(), "peerID", p.String())

	// Then get the relay's addresses
	relayInfo, err = r.GetRelayInfo(ctx, peerInfo.RelayID)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("failed to get info for relay %s (peer %s): %w",
			peerInfo.RelayID.String(), p.String(), err)
	}

	logger.Debug("Found addresses for relay",
		"count", len(relayInfo.Addresses),
		"relayID", peerInfo.RelayID.String())

	addrInfo, err := r.findValidAddress(relayInfo.Addresses, peerInfo.RelayID, p)
	if err != nil {
		return peer.AddrInfo{}, err
	}

	return *addrInfo, nil
}

// Helper function to ensure context has a timeout
func ensureContextTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); !ok {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

// RegisterRelay stores information about a relay node
func (r *RedisRoutingProvider) RegisterRelay(ctx context.Context, info RelayInfo) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if err := r.helper.validateRelayInfo(info); err != nil {
		return fmt.Errorf("invalid relay info: %w", err)
	}

	info.UpdatedAt = time.Now()
	data, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("failed to marshal relay info for %s: %w", info.ID.String(), err)
	}

	key := addrPrefix + info.ID.String()
	if err = r.client.Set(ctx, key, string(data), relayTTL).Err(); err != nil {
		return fmt.Errorf("failed to store relay %s: %w", info.ID.String(), err)
	}

	logger.Info("Successfully registered relay",
		"relayID", info.ID.String(),
		"addressCount", len(info.Addresses),
		"ttl", relayTTL)

	return nil
}

// GetRelayInfo retrieves information about a relay node
func (r *RedisRoutingProvider) GetRelayInfo(ctx context.Context, relayID peer.ID) (*RelayInfo, error) {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if relayID == "" {
		return nil, fmt.Errorf("relay ID is required")
	}

	key := addrPrefix + relayID.String()
	data, err := r.client.Get(ctx, key).Result()
	switch {
	case err == redis.Nil:
		return nil, fmt.Errorf("relay %s not found", relayID)
	case err != nil:
		return nil, fmt.Errorf("failed to get relay %s from Redis: %w", relayID, err)
	}

	var info RelayInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		return nil, fmt.Errorf("failed to parse relay info for %s: %w", relayID, err)
	}

	if err := r.helper.validateRelayInfo(info); err != nil {
		return nil, fmt.Errorf("invalid relay info: %w", err)
	}

	return &info, nil
}

// healthCheckLoop runs periodic health checks on relays
func (r *RedisRoutingProvider) healthCheckLoop() {
	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.ctx.Done():
			logger.Info("Stopping health check loop")
			return
		case <-ticker.C:
			if err := r.checkAndCleanupRelays(r.ctx); err != nil {
				logger.Error("Error during relay health check", "error", err)
			}
		}
	}
}

// cleanupDeadRelay removes a dead relay and its associated peer mappings
func (r *RedisRoutingProvider) cleanupDeadRelay(ctx context.Context, pipe redis.Pipeliner, relayID string, age time.Duration) error {
	logger.Info("Cleaning up dead relay", "relayID", relayID, "age", age)

	// Get connected peers
	peerKey := relayPrefix + relayID
	peerIDs, err := r.client.SMembers(ctx, peerKey).Result()
	if err != nil && err != redis.Nil {
		return fmt.Errorf("failed to get peers for dead relay: %w", err)
	}

	// Queue deletion operations in pipeline
	pipe.Del(ctx, addrPrefix+relayID)  // Delete relay info
	pipe.Del(ctx, relayPrefix+relayID) // Delete relay's peer set

	// Queue deletion of peer mappings that point to this relay
	for _, peerID := range peerIDs {
		pipe.Del(ctx, peerPrefix+peerID)
	}

	logger.Debug("Queued relay cleanup operations",
		"relayID", relayID,
		"affectedPeers", len(peerIDs))

	return nil
}

// checkAndCleanupRelays verifies relay health and cleans up dead relays
func (r *RedisRoutingProvider) checkAndCleanupRelays(ctx context.Context) error {
	ctx, cancel := ensureContextTimeout(ctx, 30*time.Second)
	defer cancel()

	pattern := addrPrefix + "*"
	relayKeys := []string{}
	var cursor uint64
	for {
		keys, nextCursor, err := r.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return fmt.Errorf("failed to scan relay keys: %w", err)
		}
		relayKeys = append(relayKeys, keys...)
		if nextCursor == 0 {
			break
		}
		cursor = nextCursor
	}

	if len(relayKeys) == 0 {
		logger.Debug("No relays to check during health check")
		return nil // No relays to check
	}

	// Extract relay IDs from keys
	relayIDs := make([]string, len(relayKeys))
	for i, key := range relayKeys {
		relayIDs[i] = strings.TrimPrefix(key, addrPrefix)
	}

	logger.Debug("Checking relay health", "count", len(relayIDs))
	relayInfos, err := r.helper.batchGetRelayInfo(ctx, relayIDs)
	if err != nil {
		return fmt.Errorf("failed to get relay info: %w", err)
	}

	// Create pipeline for cleanup operations
	pipe := r.client.Pipeline()
	var cleanupErrors []error
	deadRelayCount := 0

	// Process results and queue cleanup operations
	for relayID, info := range relayInfos {
		age := time.Since(info.UpdatedAt)
		if age > maxHealthAge {
			deadRelayCount++
			if err := r.cleanupDeadRelay(ctx, pipe, relayID, age); err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("cleanup relay %s: %w", relayID, err))
			}
		}
	}

	if deadRelayCount > 0 {
		logger.Info("Found dead relays during health check",
			"deadCount", deadRelayCount,
			"totalCount", len(relayInfos))
		if _, err := pipe.Exec(ctx); err != nil {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("execute cleanup pipeline: %w", err))
		}
	} else {
		logger.Debug("All relays are healthy", "count", len(relayInfos))
	}

	return errors.Join(cleanupErrors...)
}

func (r *RedisRoutingProvider) ConnectPeers(ctx context.Context, localHost host.Host, targetID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 30*time.Second)
	defer cancel()

	// First check if target is a backend node
	_, err := r.GetBackendNode(ctx, targetID)
	if err == nil {
		// Target is a backend node, get its direct address
		addrInfo, err := r.FindPeer(ctx, targetID)
		if err != nil {
			return fmt.Errorf("failed to get backend node address info: %w", err)
		}

		logger.Info("Target is a backend node, connecting directly", "targetID", targetID.String())
		if err := localHost.Connect(ctx, addrInfo); err != nil {
			return fmt.Errorf("failed to connect to backend node: %w", err)
		}
		logger.Info("Successfully connected to backend node", "targetID", targetID.String())
		return nil
	}

	// Standard relay-based connection for regular peers
	targetRelayInfo, err := r.FindPeerRelay(ctx, targetID)
	if err != nil {
		return fmt.Errorf("failed to find target's relay: %w", err)
	}

	// Get the relay's address info
	targetRelayAddrInfo, err := r.FindPeer(ctx, targetRelayInfo.RelayID)
	if err != nil {
		return fmt.Errorf("failed to get target's relay info: %w", err)
	}

	logger.Info("Found target on relay",
		"targetID", targetID.String(),
		"relayID", targetRelayInfo.RelayID.String())

	// Connect to the target's relay if not already connected
	if localHost.Network().Connectedness(targetRelayInfo.RelayID) != network.Connected {
		logger.Debug("Connecting to target's relay", "relayID", targetRelayInfo.RelayID.String())
		// Connect to the target's relay
		if err := localHost.Connect(ctx, targetRelayAddrInfo); err != nil {
			return fmt.Errorf("failed to connect to target's relay: %w", err)
		}
		// Reserve a slot with the target's relay
		if _, err := circuit.Reserve(ctx, localHost, targetRelayAddrInfo); err != nil {
			return fmt.Errorf("failed to reserve slot with target's relay: %w", err)
		}
		logger.Info("Successfully connected to relay", "relayID", targetRelayInfo.RelayID.String())
	} else {
		logger.Debug("Already connected to target's relay", "relayID", targetRelayInfo.RelayID.String())
	}

	// Create relay address using the target's relay
	relayPath := fmt.Sprintf("/p2p/%s/p2p-circuit/p2p/%s", targetRelayInfo.RelayID, targetID)
	relayAddr, err := ma.NewMultiaddr(relayPath)
	if err != nil {
		return fmt.Errorf("failed to create relay multiaddr: %w", err)
	}

	targetInfo := peer.AddrInfo{
		ID:    targetID,
		Addrs: []ma.Multiaddr{relayAddr},
	}

	logger.Debug("Attempting to connect to target via relay",
		"targetID", targetID.String(),
		"relayID", targetRelayInfo.RelayID.String())

	if err := localHost.Connect(ctx, targetInfo); err != nil {
		return fmt.Errorf("failed to connect to target via relay: %w", err)
	}

	logger.Info("Successfully connected to target via relay", "targetID", targetID.String())
	return nil
}

// CreateStream creates a stream to a peer, handling relay connections automatically
func (r *RedisRoutingProvider) CreateStream(ctx context.Context, localHost host.Host, targetID peer.ID, protocol protocol.ID) (network.Stream, error) {
	if err := r.ensureConnected(ctx, localHost, targetID); err != nil {
		return nil, fmt.Errorf("failed to establish relay connection to %s: %w",
			targetID.String(), err)
	}

	// Create stream with a single attempt (no retry)
	return r.createStreamWithRetry(ctx, localHost, targetID, protocol, 0, nil)
}

// ensureConnected ensures there is a connection to the target peer
func (r *RedisRoutingProvider) ensureConnected(ctx context.Context, localHost host.Host, targetID peer.ID) error {
	if localHost.Network().Connectedness(targetID) != network.Connected {
		logger.Debug("Not connected to target, establishing connection", "targetID", targetID.String())
		if err := r.ConnectPeers(ctx, localHost, targetID); err != nil {
			return fmt.Errorf("failed to connect to peer %s: %w", targetID.String(), err)
		}
	} else {
		logger.Debug("Already connected to target", "targetID", targetID.String())
	}
	return nil
}

// ConnectToService establishes a connection to a backend service through the appropriate relay
func (r *RedisRoutingProvider) ConnectToService(ctx context.Context, localHost host.Host, serviceID peer.ID, protocol protocol.ID) (network.Stream, error) {
	// Create custom retry options
	retryOpts := &retryOptions{
		maxRetries: 3,
		backoffFunc: func(attempt int) time.Duration {
			return time.Duration(attempt+1) * time.Second
		},
	}

	// First ensure we're connected via relay
	if err := r.ensureConnected(ctx, localHost, serviceID); err != nil {
		return nil, fmt.Errorf("failed to establish relay connection to service %s: %w",
			serviceID.String(), err)
	}

	return r.createStreamWithRetry(ctx, localHost, serviceID, protocol, retryOpts.maxRetries, retryOpts.backoffFunc)
}

// retryOptions defines parameters for retry behavior
type retryOptions struct {
	maxRetries  int
	backoffFunc func(attempt int) time.Duration
}

// createStreamWithRetry attempts to create a stream with exponential backoff
func (r *RedisRoutingProvider) createStreamWithRetry(
	ctx context.Context,
	localHost host.Host,
	targetID peer.ID,
	protocol protocol.ID,
	maxRetries int,
	backoffFunc func(attempt int) time.Duration,
) (network.Stream, error) {
	if maxRetries <= 0 {
		// Just try once with no retries
		streamCtx := network.WithAllowLimitedConn(ctx, string(protocol))
		return localHost.NewStream(streamCtx, targetID, protocol)
	}

	for retries := 0; retries < maxRetries; retries++ {
		streamCtx := network.WithAllowLimitedConn(ctx, string(protocol))
		stream, err := localHost.NewStream(streamCtx, targetID, protocol)
		if err == nil {
			return stream, nil
		}

		backoff := backoffFunc(retries)
		logger.Warn("Failed to create stream, will retry",
			"targetID", targetID.String(),
			"protocol", protocol,
			"attempt", retries+1,
			"maxAttempts", maxRetries,
			"backoff", backoff.String(),
			"error", err)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
			// Continue with retry
		}
	}

	return nil, fmt.Errorf("failed to create stream to %s after %d attempts", targetID.String(), maxRetries)
}

// RefreshPeerTTL extends the TTL for a peer's relay mapping
func (r *RedisRoutingProvider) RefreshPeerTTL(ctx context.Context, peerID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if peerID == "" {
		return fmt.Errorf("peer ID is required")
	}

	peerKey := peerPrefix + peerID.String()
	// First get the peer info
	data, err := r.client.Get(ctx, peerKey).Result()
	switch {
	case err == redis.Nil:
		return fmt.Errorf("peer %s not found", peerID)
	case err != nil:
		return fmt.Errorf("failed to get peer %s info: %w", peerID, err)
	}

	// Parse peer info
	var info PeerRelayInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		return fmt.Errorf("failed to parse peer %s info: %w", peerID, err)
	}

	// Validate peer info
	if info.RelayID == "" {
		return fmt.Errorf("invalid peer info for %s: missing relay ID", peerID)
	}

	// Update timestamp and marshal
	info.UpdatedAt = time.Now()
	updatedData, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("failed to marshal updated peer info: %w", err)
	}

	pipe := r.client.Pipeline()
	// Store updated peer info with TTL
	pipe.Set(ctx, peerKey, string(updatedData), peerTTL)

	// Refresh peer in relay's set with same TTL
	relayKey := relayPrefix + info.RelayID.String()
	pipe.SAdd(ctx, relayKey, peerID.String())
	pipe.Expire(ctx, relayKey, peerTTL)

	if _, err = pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to refresh TTLs for peer %s: %w", peerID, err)
	}

	logger.Debug("Successfully refreshed TTLs for peer and its relay mapping", "peerID", peerID.String())
	return nil
}

// RemovePeer removes a peer and its relay mappings from Redis
func (r *RedisRoutingProvider) RemovePeer(ctx context.Context, peerID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if peerID == "" {
		return fmt.Errorf("peer ID is required")
	}

	peerKey := peerPrefix + peerID.String()
	// Get the peer info to find its relay
	data, err := r.client.Get(ctx, peerKey).Result()
	if err == redis.Nil {
		logger.Warn("Peer not found in Redis during removal", "peerID", peerID.String())
		return r.client.Del(ctx, peerKey).Err()
	}
	if err != nil {
		return fmt.Errorf("failed to get peer %s info: %w", peerID, err)
	}

	var info PeerRelayInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		logger.Warn("Failed to parse peer info during removal, will clean up key only",
			"peerID", peerID.String(),
			"error", err)
		return r.client.Del(ctx, peerKey).Err()
	}

	// Use pipeline to remove peer key and relay mapping atomically
	pipe := r.client.Pipeline()
	pipe.Del(ctx, peerKey)
	if info.RelayID != "" {
		relayKey := relayPrefix + info.RelayID.String()
		pipe.SRem(ctx, relayKey, peerID.String())
	}

	if _, err = pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to remove peer %s: %w", peerID, err)
	}

	logger.Info("Successfully removed peer", "peerID", peerID.String(), "relayID", info.RelayID.String())
	return nil
}

// Close closes the Redis connection and stops background tasks
func (r *RedisRoutingProvider) Close() error {
	logger.Info("Closing Redis routing provider")
	r.cancel() // Stop background tasks

	// We don't close the client here since it was provided externally
	return nil
}

// RelayHealthStatus represents the health status of a relay
type RelayHealthStatus struct {
	RelayID        peer.ID       `json:"relay_id"`
	IsOnline       bool          `json:"is_online"`
	LastSeen       time.Time     `json:"last_seen"`
	ConnectedPeers int           `json:"connected_peers"`
	Addresses      []string      `json:"addresses,omitempty"`
	TimeSinceSeen  time.Duration `json:"time_since_seen_seconds"`
}

// GetRelayHealth returns the current health status of a relay
func (r *RedisRoutingProvider) GetRelayHealth(ctx context.Context, relayID peer.ID) (*RelayHealthStatus, error) {
	ctx, cancel := ensureContextTimeout(ctx, 5*time.Second)
	defer cancel()

	if relayID == "" {
		return nil, fmt.Errorf("relay ID is required")
	}

	// Get relay information
	relayInfo, err := r.GetRelayInfo(ctx, relayID)
	if err != nil {
		return nil, fmt.Errorf("failed to get relay info: %w", err)
	}

	// Get connected peers count
	connectedPeers, err := r.client.SCard(ctx, relayPrefix+relayID.String()).Result()
	if err != nil && err != redis.Nil {
		return nil, fmt.Errorf("failed to get connected peers count: %w", err)
	}

	// Calculate time since last update
	timeSinceSeen := time.Since(relayInfo.UpdatedAt)

	// Determine if relay is online based on last update time
	isOnline := timeSinceSeen <= maxHealthAge

	return &RelayHealthStatus{
		RelayID:        relayID,
		IsOnline:       isOnline,
		LastSeen:       relayInfo.UpdatedAt,
		ConnectedPeers: int(connectedPeers),
		Addresses:      relayInfo.Addresses,
		TimeSinceSeen:  timeSinceSeen,
	}, nil
}

// GetAllRelaysHealth returns the health status of all known relays
func (r *RedisRoutingProvider) GetAllRelaysHealth(ctx context.Context) (map[peer.ID]*RelayHealthStatus, error) {
	ctx, cancel := ensureContextTimeout(ctx, 30*time.Second)
	defer cancel()

	// Scan for all relay keys
	pattern := addrPrefix + "*"
	relayKeys := []string{}
	var cursor uint64
	for {
		keys, nextCursor, err := r.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return nil, fmt.Errorf("failed to scan relay keys: %w", err)
		}
		relayKeys = append(relayKeys, keys...)
		if nextCursor == 0 {
			break
		}
		cursor = nextCursor
	}

	if len(relayKeys) == 0 {
		return map[peer.ID]*RelayHealthStatus{}, nil
	}

	// Extract relay IDs from keys
	relayIDs := make([]string, len(relayKeys))
	for i, key := range relayKeys {
		relayIDs[i] = strings.TrimPrefix(key, addrPrefix)
	}

	logger.Debug("Getting health for relays", "count", len(relayIDs))

	// Get health status for each relay
	healthStatuses := make(map[peer.ID]*RelayHealthStatus)
	for _, idStr := range relayIDs {
		id, err := peer.Decode(idStr)
		if err != nil {
			logger.Warn("Skipping invalid relay ID", "relayID", idStr, "error", err)
			continue
		}

		// Get health for this specific relay
		status, err := r.GetRelayHealth(ctx, id)
		if err != nil {
			logger.Warn("Failed to get health for relay", "relayID", id.String(), "error", err)
			continue
		}
		healthStatuses[id] = status
	}

	logger.Info("Retrieved health status for relays",
		"requested", len(relayIDs),
		"successful", len(healthStatuses))

	return healthStatuses, nil
}
