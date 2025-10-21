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

// AppLogicSetup defines the function signature for setting up application-specific logic
// on a backend node. It receives the p2pHost, RedisManager, and region.
type AppLogicSetup func(p2pHost host.Host, redisManager *redis.RedisManager, region string)

// --- Backend Node Runner ---

// RunBackendNode executes the main logic for a backend node.
// hostForRegistration: Host whose addresses are registered (e.g., base host).
// p2pHost: Host used for P2P operations (e.g., routed host).
// relaysToUseStatic: Static relays to connect through.
// redisManager: For self-registration.
// region: The region this backend operates in.
// setupAppLogic: A function to set up application-specific stream handlers and logic.
func RunBackendNode(ctx context.Context, hostForRegistration host.Host, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, redisManager *redis.RedisManager, region string, setupAppLogic AppLogicSetup) error {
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

	var relayMgr *relay.Manager
	// var err error // already declared above
	if len(allRelays) > 0 {
		cfg := relay.Config{
			Host:   p2pHost,        // Relay manager operates on the p2pHost (e.g., routed host)
			Target: len(allRelays), // Attempt to connect to all discovered/static relays
			// Timeouts are now sourced from shared.DefaultRelay... constants
		}
		relayMgr, err = relay.NewManager(ctx, cfg, allRelays)
		if err != nil {
			return fmt.Errorf("backend failed to create relay manager: %w", err)
		}
		// DO NOT START the relay manager yet.
	}

	// Self-registration using hostForRegistration's addresses
	// This must happen BEFORE the relay manager starts connecting to prevent a race condition on the relay.
	// The initial registration will add the backend's role to Redis.
	var p2pNodeIDForRegistration peer.ID
	if relayMgr != nil {
		p2pNodeIDForRegistration = p2pHost.ID()
	}
	selfReg, err := redis.NewNodeSelfRegistrar(ctx, hostForRegistration, redisManager, shared.RoleBackend, shared.DefaultRefreshInterval, []string{}, relayMgr, p2pNodeIDForRegistration, region)
	if err != nil {
		return fmt.Errorf("backend failed to start self-registrar: %w", err)
	}
	defer selfReg.Close()

	// NOW that the initial registration is complete, we can start the relay manager.
	if relayMgr != nil {
		relayMgr.Start()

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
		defer relayMgr.Stop()
	}

	// Set up application logic using the provided function.
	if setupAppLogic != nil {
		setupAppLogic(p2pHost, redisManager, region)
	}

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
			relayMgr.SetTarget(len(updatedRelays))
			logger.Info("[BackendNode] Relay manager updated with fresh list from Redis.", "count", len(updatedRelays), "region", region)
		}
	}
}
