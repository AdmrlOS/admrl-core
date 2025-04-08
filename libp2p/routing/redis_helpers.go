package routing

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/redis/go-redis/v9"
)

// redisHelper encapsulates common Redis operations and validation logic
type redisHelper struct {
	client *redis.Client
	logger Logger
}

// validateAddress validates a single address string
func (h *redisHelper) validateAddress(addr string) error {
	if _, err := peer.AddrInfoFromString(addr); err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	return nil
}

// validatePeerInfo validates peer information
func (h *redisHelper) validatePeerInfo(info PeerRelayInfo) error {
	switch {
	case info.PeerID == "":
		return fmt.Errorf("peer ID is required")
	case info.RelayID == "":
		return fmt.Errorf("relay ID is required")
	case len(info.Addresses) == 0:
		return fmt.Errorf("at least one address is required")
	}

	for i, addr := range info.Addresses {
		if err := h.validateAddress(addr); err != nil {
			return fmt.Errorf("address %d/%d: %w", i+1, len(info.Addresses), err)
		}
	}
	return nil
}

// validateRelayInfo validates relay information
func (h *redisHelper) validateRelayInfo(info RelayInfo) error {
	if info.ID == "" {
		return fmt.Errorf("relay ID is required")
	}
	if len(info.Addresses) == 0 {
		return fmt.Errorf("at least one relay address is required")
	}

	for i, addr := range info.Addresses {
		if err := h.validateAddress(addr); err != nil {
			return fmt.Errorf("relay address %d/%d: %w", i+1, len(info.Addresses), err)
		}
	}
	return nil
}

// batchGetRelayInfo gets multiple relay info entries in a single pipeline
func (h *redisHelper) batchGetRelayInfo(ctx context.Context, relayIDs []string) (map[string]*RelayInfo, error) {
	if len(relayIDs) == 0 {
		return nil, nil
	}

	pipe := h.client.Pipeline()
	cmds := make(map[string]*redis.StringCmd, len(relayIDs))

	for _, id := range relayIDs {
		key := addrPrefix + id
		cmds[id] = pipe.Get(ctx, key)
	}

	_, err := pipe.Exec(ctx)
	if err != nil && err != redis.Nil {
		return nil, fmt.Errorf("failed to execute batch get: %w", err)
	}

	results := make(map[string]*RelayInfo)
	for id, cmd := range cmds {
		data, err := cmd.Result()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to get relay %s: %w", id, err)
		}

		var info RelayInfo
		if err := json.Unmarshal([]byte(data), &info); err != nil {
			return nil, fmt.Errorf("failed to parse relay %s info: %w", id, err)
		}
		results[id] = &info
	}

	return results, nil
}

// batchRefreshTTL refreshes TTLs for multiple keys in a single pipeline
func (h *redisHelper) batchRefreshTTL(ctx context.Context, keyMap map[string]time.Duration) error {
	if len(keyMap) == 0 {
		return nil
	}

	// Use pipeline for better performance
	pipe := h.client.Pipeline()
	for key, ttl := range keyMap {
		pipe.Expire(ctx, key, ttl)
	}

	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("failed to refresh TTLs: %w", err)
	}

	return nil
}
