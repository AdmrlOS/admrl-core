package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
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

 TTL and Cleanup:
 - Peer mappings expire after 5 minutes unless refreshed
 - Relay information expires after 30 minutes unless renewed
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

	// TTL values
	peerTTL  = 5 * time.Minute  // How long peer->relay mappings stay valid
	relayTTL = 30 * time.Minute // How long relay addresses stay valid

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

// NewRedisRoutingProvider creates a new routing provider using Redis
func NewRedisRoutingProvider(redisURL string) (*RedisRoutingProvider, error) {
	if redisURL == "" {
		return nil, fmt.Errorf("Redis URL is required")
	}

	opt, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid Redis URL %q: %w", redisURL, err)
	}

	// Create client with validated options
	client := redis.NewClient(opt)

	ctx, cancel := context.WithTimeout(context.Background(), defaultConnectTimeout)
	defer cancel()

	// Verify connection and basic operations
	if err := client.Ping(ctx).Err(); err != nil {
		client.Close() // Clean up client on error
		return nil, fmt.Errorf("failed to connect to Redis at %s: %w", redisURL, err)
	}

	log.Printf("Successfully connected to Redis at %s", redisURL)

	// Create provider with background context
	bgCtx, bgCancel := context.WithCancel(context.Background())
	provider := &RedisRoutingProvider{
		client: client,
		ctx:    bgCtx,
		cancel: bgCancel,
		helper: &redisHelper{client: client},
	}

	// Start background health check routine
	go provider.healthCheckLoop()
	log.Printf("Started background health check routine (interval: %v)", healthCheckInterval)

	return provider, nil
}

// PeerRelayInfo stores the mapping between a peer and its connected relay
type PeerRelayInfo struct {
	PeerID    peer.ID   `json:"peer_id"`
	RelayID   peer.ID   `json:"relay_id"`
	Addresses []string  `json:"addresses"`
	UpdatedAt time.Time `json:"updated_at"`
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

	log.Printf("Successfully registered peer %s with relay %s (TTL: %s)",
		peerInfo.PeerID, peerInfo.RelayID, peerTTL)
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
		log.Printf("No peers found for relay %s", relayID)
		return []peer.ID{}, nil
	case err != nil:
		return nil, fmt.Errorf("failed to get peers for relay %s: %w", relayID, err)
	}

	peers := make([]peer.ID, 0, len(peerIDs))
	invalidPeers := 0

	for _, idStr := range peerIDs {
		id, err := peer.Decode(idStr)
		if err != nil {
			log.Printf("Skipping invalid peer ID %q for relay %s: %v", idStr, relayID, err)
			invalidPeers++
			continue
		}
		peers = append(peers, id)
	}

	if invalidPeers > 0 {
		log.Printf("Found %d valid peers and %d invalid peers for relay %s",
			len(peers), invalidPeers, relayID)
	} else {
		log.Printf("Found %d peers for relay %s", len(peers), relayID)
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
func findValidAddress(addresses []string, relayID peer.ID, peerID peer.ID) (*peer.AddrInfo, error) {
	errContext := "relay " + relayID.String()
	if peerID != "" {
		errContext += " (peer " + peerID.String() + ")"
	}

	if len(addresses) == 0 {
		return nil, fmt.Errorf("%s has no addresses", errContext)
	}

	for _, addr := range addresses {
		if addrInfo, err := peer.AddrInfoFromString(addr); err == nil {
			log.Printf("Using valid relay address: %s", addr)
			return addrInfo, nil
		} else {
			log.Printf("Invalid address for %s: %v", errContext, err)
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

	// First check if this is a relay ID by looking in the addr prefix
	relayInfo, err := r.GetRelayInfo(ctx, p)
	if err == nil {
		log.Printf("Found relay info directly for %s", p.String())
		addrInfo, err := findValidAddress(relayInfo.Addresses, p, "")
		if err != nil {
			return peer.AddrInfo{}, err
		}
		return *addrInfo, nil
	}

	// Not a relay, look up peer's relay
	log.Printf("Looking up relay for peer %s", p.String())
	peerInfo, err := r.FindPeerRelay(ctx, p)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("failed to find relay for peer %s: %w", p.String(), err)
	}

	// Log successful peer lookup and relay ID
	log.Printf("Found relay %s for peer %s", peerInfo.RelayID.String(), p.String())

	// Then get the relay's addresses
	relayInfo, err = r.GetRelayInfo(ctx, peerInfo.RelayID)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("failed to get info for relay %s (peer %s): %w",
			peerInfo.RelayID.String(), p.String(), err)
	}

	log.Printf("Found %d addresses for relay %s", len(relayInfo.Addresses), peerInfo.RelayID.String())
	addrInfo, err := findValidAddress(relayInfo.Addresses, peerInfo.RelayID, p)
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

	log.Printf("Successfully registered relay %s with %d addresses (TTL: %s)",
		info.ID.String(), len(info.Addresses), relayTTL)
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
			return
		case <-ticker.C:
			if err := r.checkAndCleanupRelays(r.ctx); err != nil {
				log.Printf("Error during relay health check: %v", err)
			}
		}
	}
}

// cleanupDeadRelay removes a dead relay and its associated peer mappings
func (r *RedisRoutingProvider) cleanupDeadRelay(ctx context.Context, pipe redis.Pipeliner, relayID string, age time.Duration) error {
	log.Printf("Cleaning up dead relay %s (last update: %v ago)", relayID, age)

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
		return nil // No relays to check
	}

	// Extract relay IDs from keys
	relayIDs := make([]string, len(relayKeys))
	for i, key := range relayKeys {
		relayIDs[i] = strings.TrimPrefix(key, addrPrefix)
	}

	relayInfos, err := r.helper.batchGetRelayInfo(ctx, relayIDs)
	if err != nil {
		return fmt.Errorf("failed to get relay info: %w", err)
	}

	// Create pipeline for cleanup operations
	pipe := r.client.Pipeline()

	var cleanupErrors []error

	// Process results and queue cleanup operations
	for relayID, info := range relayInfos {
		age := time.Since(info.UpdatedAt)
		if age > maxHealthAge {
			if err := r.cleanupDeadRelay(ctx, pipe, relayID, age); err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("cleanup relay %s: %w", relayID, err))
			}
		}
	}

	if _, err := pipe.Exec(ctx); err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("execute cleanup pipeline: %w", err))
	}
	return errors.Join(cleanupErrors...)
}

func (r *RedisRoutingProvider) ConnectPeers(ctx context.Context, localHost host.Host, targetID peer.ID) error {
	ctx, cancel := ensureContextTimeout(ctx, 30*time.Second)
	defer cancel()

	// First find the target's relay
	targetRelayInfo, err := r.FindPeerRelay(ctx, targetID)
	if err != nil {
		return fmt.Errorf("failed to find target's relay: %w", err)
	}

	// Get the relay's address info
	targetRelayAddrInfo, err := r.FindPeer(ctx, targetRelayInfo.RelayID)
	if err != nil {
		return fmt.Errorf("failed to get target's relay info: %w", err)
	}

	log.Printf("Found target %s on relay %s", targetID.ShortString(), targetRelayInfo.RelayID.ShortString())

	// Connect to the target's relay if not already connected
	if localHost.Network().Connectedness(targetRelayInfo.RelayID) != network.Connected {
		log.Printf("Connecting to target's relay %s...", targetRelayInfo.RelayID.ShortString())

		// Connect to the target's relay
		if err := localHost.Connect(ctx, targetRelayAddrInfo); err != nil {
			return fmt.Errorf("failed to connect to target's relay: %w", err)
		}

		// Reserve a slot with the target's relay
		if _, err := circuit.Reserve(ctx, localHost, targetRelayAddrInfo); err != nil {
			return fmt.Errorf("failed to reserve slot with target's relay: %w", err)
		}

		log.Printf("Successfully connected to relay %s", targetRelayInfo.RelayID.ShortString())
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

	log.Printf("Attempting to connect to target %s via relay %s",
		targetID.ShortString(), targetRelayInfo.RelayID.ShortString())

	if err := localHost.Connect(ctx, targetInfo); err != nil {
		return fmt.Errorf("failed to connect to target via relay: %w", err)
	}

	log.Printf("Successfully connected to target %s via relay", targetID.ShortString())
	return nil
}

// CreateStream creates a stream to a peer, handling relay connections automatically
func (r *RedisRoutingProvider) CreateStream(ctx context.Context, localHost host.Host, targetID peer.ID, protocol protocol.ID) (network.Stream, error) {
	if err := r.ensureConnected(ctx, localHost, targetID); err != nil {
		return nil, fmt.Errorf("failed to establish relay connection to %s: %w",
			targetID.ShortString(), err)
	}

	// Create stream with a single attempt (no retry)
	return r.createStreamWithRetry(ctx, localHost, targetID, protocol)
}

// ensureConnected ensures there is a connection to the target peer
func (r *RedisRoutingProvider) ensureConnected(ctx context.Context, localHost host.Host, targetID peer.ID) error {
	if localHost.Network().Connectedness(targetID) != network.Connected {
		if err := r.ConnectPeers(ctx, localHost, targetID); err != nil {
			return fmt.Errorf("failed to connect to peer %s: %w", targetID.ShortString(), err)
		}
	}
	return nil
}

// ConnectToService establishes a connection to a backend service through the appropriate relay
func (r *RedisRoutingProvider) ConnectToService(ctx context.Context, localHost host.Host, serviceID peer.ID, protocol protocol.ID) (network.Stream, error) {
	// First ensure we're connected via relay
	if err := r.ensureConnected(ctx, localHost, serviceID); err != nil {
		return nil, fmt.Errorf("failed to establish relay connection to service %s: %w",
			serviceID.ShortString(), err)
	}

	return r.createStreamWithRetry(ctx, localHost, serviceID, protocol)
}

// createStreamWithRetry attempts to create a stream with exponential backoff
func (r *RedisRoutingProvider) createStreamWithRetry(ctx context.Context, localHost host.Host, targetID peer.ID, protocol protocol.ID) (network.Stream, error) {
	for retries := 0; retries < 3; retries++ {
		streamCtx := network.WithAllowLimitedConn(ctx, string(protocol))
		stream, err := localHost.NewStream(streamCtx, targetID, protocol)
		if err == nil {
			return stream, nil
		}

		backoff := time.Duration(retries+1) * time.Second
		log.Printf("Failed to create stream to %s (attempt %d/3): %v, retrying in %v", targetID.ShortString(), retries+1, err, backoff)
		time.Sleep(backoff)
	}
	return nil, fmt.Errorf("failed to create stream to %s after 3 attempts", targetID.ShortString())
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

	log.Printf("Successfully refreshed TTLs for peer %s and its relay mapping", peerID)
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
		log.Printf("Peer %s not found in Redis", peerID)
		return r.client.Del(ctx, peerKey).Err()
	}
	if err != nil {
		return fmt.Errorf("failed to get peer %s info: %w", peerID, err)
	}

	var info PeerRelayInfo
	if err := json.Unmarshal([]byte(data), &info); err != nil {
		log.Printf("Warning: failed to parse peer info for %s: %v", peerID, err)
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

	log.Printf("Successfully removed peer %s", peerID)
	return nil
}

// Close closes the Redis connection and stops background tasks
func (r *RedisRoutingProvider) Close() error {
	r.cancel() // Stop background tasks
	return r.client.Close()
}
