package backend

import (
	"context"
	"fmt"
	"time"

	"github.com/qdynamicsco/admrl-core/libp2p/relay"
	"github.com/qdynamicsco/admrl-core/libp2p/routing/redis"
	"github.com/qdynamicsco/admrl-core/shared"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/qdynamicsco/admrl-core/logger"
)

// --- Backend Node Runner ---

// RunBackendNode executes the main logic for a backend node.
// hostForRegistration: Host whose addresses are registered (e.g., base host).
// p2pHost: Host used for P2P operations (e.g., routed host).
// relaysToUseStatic: Static relays to connect through.
// redisManager: For self-registration.
// region: The region this backend operates in.
// setupAppLogic: A function to set up application-specific stream handlers and logic.
func RunBackendNode(ctx context.Context, hostForRegistration host.Host, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, redisManager *redis.RedisManager, region string) error {
	logger.Info("[BackendNode] Starting", "id", p2pHost.ID(), "region", region)

	// --- DYNAMIC RELAY DISCOVERY ---
	// Combine static relays with dynamically discovered relays from Redis, filtered by region.
	allRelays := make([]peer.AddrInfo, len(relaysToUseStatic))
	copy(allRelays, relaysToUseStatic)

	discoveredRelaysInfo, err := redisManager.GetAllRelays(ctx, region)
	if err != nil {
		logger.Warn("[BackendNode] Failed to discover relays from Redis, will rely on static list", "error", err, "region", region)
	} else {
		logger.Info("[BackendNode] Discovered relays from Redis", "count", len(discoveredRelaysInfo), "region", region)
		for _, ri := range discoveredRelaysInfo {
			allRelays = append(allRelays, ri.ToAddrInfo())
		}
	}
	// --- END DYNAMIC RELAY DISCOVERY ---

	// Always create a relay manager. It can start with an empty list and will be
	// populated later by the relay update loop.
	cfg := relay.Config{
		Host:   p2pHost,        // Relay manager operates on the p2pHost (e.g., routed host)
		Target: len(allRelays), // Target is updated later by manageRelayUpdates
		// Timeouts are now sourced from shared.DefaultRelay... constants
	}
	relayMgr, err := relay.NewManager(ctx, cfg, allRelays)
	if err != nil {
		return fmt.Errorf("backend failed to create relay manager: %w", err)
	}

	// Self-registration using hostForRegistration's addresses
	// This must happen BEFORE the relay manager starts connecting to prevent a race condition on the relay.
	// The initial registration will add the backend's role to Redis.
	// The relay manager is now guaranteed to exist, so we pass it to the registrar.
	p2pNodeIDForRegistration := p2pHost.ID()
	selfReg, err := redis.NewNodeSelfRegistrar(ctx, hostForRegistration, redisManager, shared.RoleBackend, shared.DefaultRefreshInterval, []string{}, relayMgr, p2pNodeIDForRegistration, region)
	if err != nil {
		return fmt.Errorf("backend failed to start self-registrar: %w", err)
	}
	defer selfReg.Close()

	// NOW that the initial registration is complete, we can start the relay manager.
	// Set Online status ensuring we are in Redis before dialing relays.
	relayMgr.SetOnline(true)
	relayMgr.Start()
	defer relayMgr.Stop()

	// Goroutine to trigger a re-registration after the relay manager has had a chance
	// to find and connect to active relays. This ensures our circuit addresses are
	// published promptly, fixing the initial empty address list issue.
	go func() {
		select {
		case <-ctx.Done():
			return
		// Wait for the first signal that the relay manager has completed a maintenance cycle.
		case <-relayMgr.ActivesModified():
			logger.Info("[BackendNode] Relay manager updated active relays, triggering re-registration.")
			if err := selfReg.RegisterCurrentNode(); err != nil {
				logger.Warn("[BackendNode] Post-connect re-registration failed", "error", err)
			}
		}
	}()

	// Start a goroutine to periodically refresh the relay list from Redis.
	go manageRelayUpdates(ctx, redisManager, relayMgr, region)

	logger.Info("[BackendNode] Setup complete. Waiting for activity or shutdown signal.")
	<-ctx.Done()
	logger.Info("[BackendNode] Shutting down.")
	return nil
}

// manageRelayUpdates is a background process that periodically fetches the list
// of registered relays from Redis and updates the relay manager.
func manageRelayUpdates(ctx context.Context, redisManager *redis.RedisManager, relayMgr *relay.Manager, region string) {
	// Check every 2 minutes, aligning with the default registration refresh interval.
	ticker := time.NewTicker(shared.DefaultRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("[BackendNode] Stopping relay update manager.")
			return
		case <-ticker.C:
			logger.Info("[BackendNode] Checking for relay updates from Redis...", "region", region)
			relaysInfo, err := redisManager.GetAllRelays(ctx, region)
			if err != nil {
				logger.Warn("[BackendNode] Failed to fetch relays from Redis for update", "error", err, "region", region)
				continue
			}

			updatedRelays := make([]peer.AddrInfo, 0, len(relaysInfo))
			for _, ri := range relaysInfo {
				updatedRelays = append(updatedRelays, ri.ToAddrInfo())
			}

			relayMgr.UpdateRelayCandidates(updatedRelays)
			// Update the target to match the total number of available relays.
			// This forces the manager to connect to ALL of them.
			relayMgr.SetTarget(len(updatedRelays))

			logger.Info("[BackendNode] Pushed relay updates to relay manager.", "count_from_redis", len(updatedRelays), "region", region)
		}
	}
}
