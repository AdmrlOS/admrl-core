package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/qdynamicsco/admrl-core/logger"
	"github.com/qdynamicsco/admrl-core/shared"
	"github.com/redis/go-redis/v9"
)

const (
	ConnectionEventsStream = "device:connection:events"
	ConnectionEventsGroup  = "admiral-connection-monitor"
	ConsumerName           = "connection-monitor"
	LatencyEventsStream    = "device:latency:events"
)

// ConnectionEvent represents a peer connection or disconnection event.
type ConnectionEvent struct {
	Event     string    `json:"event"` // "connect" or "disconnect"
	Timestamp time.Time `json:"timestamp"`
	PeerID    string    `json:"peer_id"`
	RelayID   string    `json:"relay_id,omitempty"`
}

// LatencyEvent represents a round-trip time measurement between two peers.
type LatencyEvent struct {
	Timestamp       time.Time `json:"timestamp"`
	SourceID        string    `json:"source_id"` // The one measuring the RTT
	TargetID        string    `json:"target_id"` // The one being pinged
	RTTMicroseconds int64     `json:"rtt_microseconds"`
}

// RedisManager handles interactions with Redis for peer and relay information.
type RedisManager struct {
	client *redis.Client
	prefix string // e.g., region or environment like "us-east-1"
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// peerTable maps Role to its Redis hash key suffix.
var peerTable = map[shared.Role]string{
	shared.RoleBackend: RedisKeyBackendsSuffix,
	shared.RoleEdge:    RedisKeyPeersSuffix,
}

// NewRedisManager creates a new RedisManager.
func NewRedisManager(appCtx context.Context, client *redis.Client, prefix string) (*RedisManager, error) {
	if client == nil {
		return nil, errors.New("redis client cannot be nil")
	}
	pingCtx, cancel := context.WithTimeout(appCtx, 5*time.Second)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to Redis: %w", err)
	}

	ctx, cancelMgr := context.WithCancel(appCtx)
	return &RedisManager{client: client, prefix: prefix, ctx: ctx, cancel: cancelMgr}, nil
}

// buildKey prefixes a suffix with manager.prefix.
func (rm *RedisManager) buildKey(suffix string) string {
	if rm.prefix == "" {
		return suffix
	}
	return rm.prefix + ":" + suffix
}

// hset marshals v and HSETs it into Redis.
func (rm *RedisManager) hset(ctx context.Context, suffix, field string, v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %T %s: %w", v, field, err)
	}
	return rm.client.HSet(ctx, rm.buildKey(suffix), field, data).Err()
}

// hdel deletes a field from a Redis hash.
func (rm *RedisManager) hdel(ctx context.Context, suffix, field string) error {
	return rm.client.HDel(ctx, rm.buildKey(suffix), field).Err()
}

func (rm *RedisManager) hGetAllRaw(ctx context.Context, suffix string) (map[string]string, error) {
	key := rm.buildKey(suffix)
	return rm.client.HGetAll(ctx, key).Result()
}

// RegisterPeer registers or updates a peer in Redis.
func (rm *RedisManager) RegisterPeer(ctx context.Context, info shared.PeerInfo) error {
	if info.PeerID == "" || info.Role == "" {
		return errors.New("peer ID and role cannot be empty")
	}
	suffix, ok := peerTable[info.Role]
	if !ok {
		return fmt.Errorf("unsupported role '%s' for peer %s", info.Role, info.PeerID)
	}
	info.UpdatedAt = time.Now()
	return rm.hset(ctx, suffix, info.PeerID.String(), info)
}

// RegisterRelay registers or updates a relay in Redis.
func (rm *RedisManager) RegisterRelay(ctx context.Context, info shared.RelayInfo) error {
	if info.ID == "" {
		return errors.New("relay ID cannot be empty")
	}
	info.UpdatedAt = time.Now()
	return rm.hset(ctx, RedisKeyRelaysSuffix, info.ID.String(), info)
}

// DeregisterPeerInfo removes a peer from Redis.
func (rm *RedisManager) DeregisterPeerInfo(ctx context.Context, role shared.Role, peerID peer.ID) error {
	if peerID == "" {
		return errors.New("peer ID cannot be empty for deregistration")
	}
	suffix, ok := peerTable[role]
	if !ok {
		return fmt.Errorf("unsupported role '%s' for peer %s deregistration", role, peerID)
	}
	key := rm.buildKey(suffix)
	if err := rm.hdel(ctx, suffix, peerID.String()); err != nil {
		logger.Error("Failed to deregister peer", "peerID", peerID, "role", role, "key", key, "error", err)
		return fmt.Errorf("HDel peer %s from %s: %w", peerID, key, err)
	}
	logger.Info("Successfully deregistered peer", "peerID", peerID, "role", role, "key", key)
	return nil
}

// DeregisterRelayInfo removes a relay from Redis.
func (rm *RedisManager) DeregisterRelayInfo(ctx context.Context, relayID peer.ID) error {
	if relayID == "" {
		return errors.New("relay ID cannot be empty for deregistration")
	}
	key := rm.buildKey(RedisKeyRelaysSuffix)
	if err := rm.hdel(ctx, RedisKeyRelaysSuffix, relayID.String()); err != nil {
		logger.Error("Failed to deregister relay info", "relayID", relayID, "key", key, "error", err)
		return fmt.Errorf("HDel relay info %s from %s: %w", relayID, key, err)
	}
	logger.Info("Successfully deregistered relay info", "relayID", relayID, "key", key)
	return nil
}

// findPeerInTable retrieves and unmarshals a PeerInfo from a hash.
func (rm *RedisManager) findPeerInTable(ctx context.Context, suffix string, pid peer.ID) (*shared.PeerInfo, error) {
	key := rm.buildKey(suffix)
	data, err := rm.client.HGet(ctx, key, pid.String()).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, redis.Nil
		}
		return nil, fmt.Errorf("HGet %s from %s: %w", pid, key, err)
	}
	var info shared.PeerInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("unmarshal failed for peer %s in %s: %w", pid, suffix, err)
	}
	return &info, nil
}

// GetPeerByID finds a peer by ID, optionally filtered by role.
func (rm *RedisManager) GetPeerByID(ctx context.Context, pid peer.ID, roleFilter ...shared.Role) (*shared.PeerInfo, error) {
	if len(roleFilter) > 0 && roleFilter[0] != "" {
		role := roleFilter[0]
		suffix, ok := peerTable[role]
		if !ok {
			return nil, fmt.Errorf("unsupported role filter '%s'", role)
		}
		pi, err := rm.findPeerInTable(ctx, suffix, pid)
		if err != nil {
			return nil, fmt.Errorf("finding peer %s with role %s: %w", pid, role, err)
		}
		return pi, nil
	}
	for _, role := range []shared.Role{shared.RoleBackend, shared.RoleEdge} {
		suffix := peerTable[role]
		if pi, err := rm.findPeerInTable(ctx, suffix, pid); err == nil {
			return pi, nil
		} else if !errors.Is(err, redis.Nil) {
			return nil, fmt.Errorf("finding %s in %s: %w", pid, suffix, err)
		}
	}
	return nil, fmt.Errorf("peer %s not found in any table", pid)
}

// GetAllPeers retrieves all non-stale peers of the given role.
func (rm *RedisManager) GetAllPeers(ctx context.Context, role shared.Role) ([]shared.PeerInfo, error) {
	suffix, ok := peerTable[role]
	if !ok {
		return nil, fmt.Errorf("unsupported role for GetAllPeers: %s", role)
	}
	ttl := shared.PeerTTL
	if role == shared.RoleBackend {
		ttl = shared.BackendTTL
	}

	entries, err := rm.hGetAllRaw(ctx, suffix)
	if err != nil {
		return nil, fmt.Errorf("HGetAll from %s: %w", suffix, err)
	}
	now := time.Now()
	var out []shared.PeerInfo
	for id, raw := range entries {
		var pi shared.PeerInfo
		if err := json.Unmarshal([]byte(raw), &pi); err != nil {
			logger.Warn("skipping corrupt peer", "role", role, "id", id, "err", err)
			continue
		}
		if now.Sub(pi.UpdatedAt) <= ttl {
			out = append(out, pi)
		}
	}
	return out, nil
}

// AddOrKeepPeerAddrs atomically merges ‘toAdd’ into the peer’s address list.
func (rm *RedisManager) AddOrKeepPeerAddrs(ctx context.Context, peerID peer.ID, relayID peer.ID, toAdd []string) error {
	suffix := peerTable[shared.RoleEdge]
	key := rm.buildKey(suffix)

	return rm.client.Watch(ctx, func(tx *redis.Tx) error {
		raw, err := tx.HGet(ctx, key, peerID.String()).Bytes()
		if err != nil && err != redis.Nil {
			return err
		}
		var pi shared.PeerInfo
		isNewPeer := false
		if err == nil {
			if uerr := json.Unmarshal(raw, &pi); uerr != nil {
				return uerr
			}
		} else {
			isNewPeer = true
			// Edges are region-agnostic- pass an empty string for the region.
			pi = shared.NewPeerInfo(peerID, shared.RoleEdge, "", nil)
		}

		set := make(map[string]struct{}, len(pi.Addresses)+len(toAdd))
		for _, a := range pi.Addresses {
			set[a] = struct{}{}
		}
		for _, a := range toAdd {
			set[a] = struct{}{}
		}
		pi.Addresses = make([]string, 0, len(set))
		for a := range set {
			pi.Addresses = append(pi.Addresses, a)
		}
		pi.UpdatedAt = time.Now()

		patch, _ := json.Marshal(pi)
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.HSet(ctx, key, peerID.String(), patch)

			if isNewPeer {
				event := ConnectionEvent{
					Event:     "connect",
					Timestamp: pi.UpdatedAt,
					PeerID:    peerID.String(),
					RelayID:   relayID.String(),
				}
				evtData, _ := json.Marshal(event)
				pipe.XAdd(ctx, &redis.XAddArgs{
					Stream: rm.buildKey(ConnectionEventsStream),
					Values: map[string]interface{}{"event": evtData},
				})
			}
			return nil
		})
		return err
	}, key)
}

// RemovePeerAddrs atomically removes exactly the given addresses; if none left it deletes the peer.
func (rm *RedisManager) RemovePeerAddrs(ctx context.Context, peerID peer.ID, relayID peer.ID, toRemove []string) error {
	suffix := peerTable[shared.RoleEdge]
	key := rm.buildKey(suffix)
	return rm.client.Watch(ctx, func(tx *redis.Tx) error {
		raw, err := tx.HGet(ctx, key, peerID.String()).Bytes()
		if err != nil {
			if err == redis.Nil {
				return nil
			}
			return err
		}
		var pi shared.PeerInfo
		if err := json.Unmarshal(raw, &pi); err != nil {
			return err
		}

		// filter into a brand-new slice
		rem := make(map[string]struct{}, len(toRemove))
		for _, a := range toRemove {
			rem[a] = struct{}{}
		}
		kept := make([]string, 0, len(pi.Addresses))
		for _, a := range pi.Addresses {
			if _, drop := rem[a]; !drop {
				kept = append(kept, a)
			}
		}
		pi.Addresses = kept
		pi.UpdatedAt = time.Now()

		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			if len(kept) == 0 {
				pipe.HDel(ctx, key, peerID.String())
				event := ConnectionEvent{
					Event:     "disconnect",
					Timestamp: pi.UpdatedAt,
					PeerID:    peerID.String(),
					RelayID:   relayID.String(),
				}
				evtData, _ := json.Marshal(event)
				pipe.XAdd(ctx, &redis.XAddArgs{
					Stream: rm.buildKey(ConnectionEventsStream),
					Values: map[string]interface{}{"event": evtData},
				})
			} else {
				patch, _ := json.Marshal(pi)
				pipe.HSet(ctx, key, peerID.String(), patch)
			}
			return nil
		})
		return err
	}, key)
}

// GetPeerAddrs retrieves only the addresses of a given peer.
func (rm *RedisManager) GetPeerAddrs(ctx context.Context, pid peer.ID) ([]string, error) {
	pi, err := rm.GetPeerByID(ctx, pid)
	if err != nil {
		return nil, err
	}
	return pi.Addresses, nil
}

// extractRelayIDFromCircuitAddr parses a v2 circuit multiaddress and returns the peer ID of the relay.
// It specifically looks for the P_P2P component immediately preceding the P_CIRCUIT component.
// It returns the peer ID and a boolean indicating if a valid relay ID was found.
func extractRelayIDFromCircuitAddr(addr ma.Multiaddr) (peer.ID, bool) {
	var prevProtCode int
	var prevVal []byte

	var relayID peer.ID
	var isCircuit bool

	ma.ForEach(addr, func(c ma.Component) bool {
		curProtCode := c.Protocol().Code

		if curProtCode == ma.P_CIRCUIT {
			isCircuit = true
			if prevProtCode == ma.P_P2P && len(prevVal) > 0 {
				id, err := peer.IDFromBytes(prevVal)
				if err == nil {
					relayID = id
					return false // Stop, found it.
				}
			}
			// This is a circuit address, but not in a format we can parse for a relay ID,
			// or we already found one. Stop iteration.
			return false
		}

		prevProtCode = curProtCode
		prevVal = c.RawValue()
		return true
	})

	return relayID, isCircuit && relayID != ""
}

func (rm *RedisManager) UpdatePeerAddrs(ctx context.Context, pid peer.ID, addrs []string) error {
	pi, err := rm.GetPeerByID(ctx, pid)
	if err != nil {
		return err
	}
	pi.Addresses = addrs
	pi.UpdatedAt = time.Now()
	suffix := peerTable[pi.Role]
	return rm.hset(ctx, suffix, pid.String(), pi)
}

// GetAllRelays retrieves all non-stale relay entries, optionally filtering by region.
func (rm *RedisManager) GetAllRelays(ctx context.Context, regionFilter string) ([]shared.RelayInfo, error) {
	entries, err := rm.hGetAllRaw(ctx, RedisKeyRelaysSuffix)
	if err != nil {
		return nil, fmt.Errorf("HGetAll relays: %w", err)
	}
	now := time.Now()
	var out []shared.RelayInfo
	for id, raw := range entries {
		var ri shared.RelayInfo
		if err := json.Unmarshal([]byte(raw), &ri); err != nil {
			logger.Warn("skipping corrupt relay", "id", id, "err", err)
			continue
		}
		if now.Sub(ri.UpdatedAt) <= shared.RelayInfoStoreTTL {
			// Apply region filter if provided
			if regionFilter != "" && ri.Region != regionFilter {
				continue
			}
			out = append(out, ri)
		}
	}
	return out, nil
}

// StartEvictionLoop spawns a background goroutine that evicts stale entries.
func (rm *RedisManager) StartEvictionLoop() {
	rm.wg.Add(1)
	go func() {
		defer rm.wg.Done()
		ticker := time.NewTicker(shared.DefaultEvictionInterval)
		defer ticker.Stop()
		logger.Info("RedisManager eviction loop started", "prefix", rm.prefix)
		for {
			select {
			case <-rm.ctx.Done():
				logger.Info("eviction loop stopping", "prefix", rm.prefix)
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(rm.ctx, 20*time.Second)
				rm.evictStaleEntries(ctx)
				cancel()
			}
		}
	}()
}

func (rm *RedisManager) evictStaleEntries(ctx context.Context) {
	// --- Phase 1: Evict whole stale entries based on their UpdatedAt timestamp ---
	tables := map[string]time.Duration{
		rm.buildKey(RedisKeyBackendsSuffix): shared.BackendTTL,
		rm.buildKey(RedisKeyPeersSuffix):    shared.PeerTTL,
		rm.buildKey(RedisKeyRelaysSuffix):   shared.RelayInfoStoreTTL,
	}
	now := time.Now()
	for key, ttl := range tables {
		entries, err := rm.client.HGetAll(ctx, key).Result()
		if err != nil {
			logger.Error("Failed to get entries for eviction", "key", key, "error", err)
			continue
		}

		isEdgeTable := key == rm.buildKey(RedisKeyPeersSuffix)
		var staleIDs []string
		var staleEdgeInfos []struct {
			id string
			ts time.Time
		}

		for id, raw := range entries {
			var meta struct {
				UpdatedAt time.Time `json:"updated_at"`
			}
			if err := json.Unmarshal([]byte(raw), &meta); err != nil || now.Sub(meta.UpdatedAt) > ttl {
				staleIDs = append(staleIDs, id)
				if isEdgeTable {
					staleEdgeInfos = append(staleEdgeInfos, struct {
						id string
						ts time.Time
					}{id, meta.UpdatedAt})
				}
			}
		}

		if len(staleIDs) > 0 {
			pipe := rm.client.Pipeline()
			pipe.HDel(ctx, key, staleIDs...)

			for _, info := range staleEdgeInfos {
				event := ConnectionEvent{
					Event:     "disconnect",
					Timestamp: info.ts,
					PeerID:    info.id,
				}
				evtData, _ := json.Marshal(event)
				pipe.XAdd(ctx, &redis.XAddArgs{
					Stream: rm.buildKey(ConnectionEventsStream),
					Values: map[string]interface{}{"event": evtData},
				})
			}
			cmds, err := pipe.Exec(ctx)
			if err != nil {
				logger.Error("Failed to evict stale entries via pipeline", "key", key, "error", err)
				continue
			}

			if len(cmds) > 0 {
				if hdelCmd, ok := cmds[0].(*redis.IntCmd); ok {
					if count, err := hdelCmd.Result(); err != nil && err != redis.Nil {
						logger.Error("Failed to evict stale entries", "key", key, "error", err)
					} else if count > 0 {
						logger.Info("Evicted stale entries", "key", strings.TrimPrefix(key, rm.prefix+":"), "count", count)
					}
				}
			}
		}
	}

	// --- Phase 2: Clean stale relay addresses from still-active edge peers ---
	// This handles the case where a relay goes down but the edge is still connected to other relays.

	// FIX: Do not use GetAllRelays logic which enforces strict TTL.
	// We need a "Grace Period" (e.g. 3x TTL) before we consider a Relay dead enough
	// to actively strip its addresses from Edge peers. This prevents race conditions
	// where Relay B evicts Relay A's clients just because Relay A was 1 second late on heartbeat.

	relayEntries, err := rm.hGetAllRaw(ctx, RedisKeyRelaysSuffix)
	if err != nil {
		logger.Error("[Eviction] Failed to get relays for cleanup check", "error", err)
		return
	}

	// Safety check: If Redis returns 0 relays, DO NOT run cleanup.
	// It implies a network partition or Redis issue, not that all relays are dead.
	if len(relayEntries) == 0 {
		return
	}

	liveRelayIDs := make(map[peer.ID]struct{})
	evictionGracePeriod := shared.RelayInfoStoreTTL * 3 // Grace period
	now = time.Now()

	for _, raw := range relayEntries {
		var ri shared.RelayInfo
		if err := json.Unmarshal([]byte(raw), &ri); err != nil {
			continue
		}
		// If the relay has updated within 3x the TTL, consider it "live" for the purpose
		// of NOT deleting its clients.
		if now.Sub(ri.UpdatedAt) < evictionGracePeriod {
			liveRelayIDs[ri.ID] = struct{}{}
		}
	}

	// If we (the current runner) are not in the live list, we might be disconnected from Redis
	// or lagging. Abort to prevent suicide.
	// (You'd need to pass hostID to RedisManager to check strictly, but len > 0 is a decent proxy).

	edgeKey := rm.buildKey(RedisKeyPeersSuffix)
	edgeEntries, err := rm.client.HGetAll(ctx, edgeKey).Result()
	if err != nil {
		logger.Error("[Eviction] Failed to get edge peers for address cleanup", "key", edgeKey, "error", err)
		return
	}

	for id, raw := range edgeEntries {
		var pi shared.PeerInfo
		if err := json.Unmarshal([]byte(raw), &pi); err != nil {
			// logger.Warn("[Eviction] Skipping corrupt edge peer", "id", id, "err", err)
			continue
		}
		originalUpdatedAt := pi.UpdatedAt

		var modified bool
		keptAddrs := make([]string, 0, len(pi.Addresses))
		for _, addrStr := range pi.Addresses {
			maddr, err := ma.NewMultiaddr(addrStr)
			if err != nil {
				keptAddrs = append(keptAddrs, addrStr) // Keep un-parseable addresses
				continue
			}

			// Check if this is a circuit address via a now-dead relay.
			if relayID, isCircuit := extractRelayIDFromCircuitAddr(maddr); isCircuit {
				if _, isLive := liveRelayIDs[relayID]; !isLive {
					modified = true // Mark for removal
					logger.Info("[Eviction] Marking stale circuit address for removal", "edgeID", id, "staleAddr", addrStr, "deadRelayID", relayID)
				} else {
					keptAddrs = append(keptAddrs, addrStr) // Relay is live, keep it.
				}
			} else {
				keptAddrs = append(keptAddrs, addrStr) // Not a circuit address, keep it.
			}
		}

		if modified {
			peerID, _ := peer.Decode(id)
			pi.Addresses = keptAddrs
			pi.UpdatedAt = time.Now()

			if len(pi.Addresses) == 0 {
				// If cleaning removed all addresses, delete the entire peer record.
				if err := rm.DeregisterPeerInfo(ctx, shared.RoleEdge, peerID); err != nil {
					logger.Error("[Eviction] Failed to deregister edge peer after cleaning all addresses", "edgeID", id, "error", err)
				} else {
					logger.Info("[Eviction] Removed edge peer after cleaning all stale addresses", "edgeID", id)

					// Publish disconnect event for edge cleaned up due to stale relay addrs
					event := ConnectionEvent{
						Event:     "disconnect",
						Timestamp: originalUpdatedAt,
						PeerID:    peerID.String(),
					}
					evtData, _ := json.Marshal(event)
					// Use Fire-and-forget for the event
					rm.client.XAdd(ctx, &redis.XAddArgs{
						Stream: rm.buildKey(ConnectionEventsStream),
						Values: map[string]interface{}{"event": evtData},
					})
				}
			} else {
				// Otherwise, update the record with the cleaned address list.
				// Note: Use HSet directly to avoid 'connect' event generation in RegisterPeer if it was acting weird,
				// but RegisterPeer is fine here as it updates UpdatedAt.
				suffix := peerTable[shared.RoleEdge]
				if err := rm.hset(ctx, suffix, pi.PeerID.String(), pi); err != nil {
					logger.Error("[Eviction] Failed to update edge peer", "edgeID", id, "error", err)
				} else {
					logger.Info("[Eviction] Cleaned stale addresses from edge peer", "edgeID", id)
				}
			}
		}
	}
}

// PublishLatencyEvent publishes an RTT measurement to the latency events stream.
func (rm *RedisManager) PublishLatencyEvent(ctx context.Context, source peer.ID, target peer.ID, rtt time.Duration) error {
	event := LatencyEvent{
		Timestamp:       time.Now(),
		SourceID:        source.String(),
		TargetID:        target.String(),
		RTTMicroseconds: rtt.Microseconds(),
	}
	evtData, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal latency event: %w", err)
	}
	return rm.client.XAdd(ctx, &redis.XAddArgs{
		Stream: rm.buildKey(LatencyEventsStream),
		Values: map[string]interface{}{"event": evtData},
	}).Err()
}

// Close stops the eviction loop and waits for cleanup.
func (rm *RedisManager) Close() {
	logger.Info("Closing RedisManager", "prefix", rm.prefix)
	rm.cancel()
	rm.wg.Wait()
	logger.Info("RedisManager closed", "prefix", rm.prefix)
}
