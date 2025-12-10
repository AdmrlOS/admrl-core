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

// RunBackendNode executes the main logic for a backend node.
func RunBackendNode(ctx context.Context, hostForRegistration host.Host, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, redisManager *redis.RedisManager, region string) error {
	logger.Info("[BackendNode] Starting", "id", p2pHost.ID(), "region", region)

	// --- DYNAMIC RELAY DISCOVERY ---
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

	// Create relay manager with ALL available relays as target
	cfg := relay.Config{
		Host:   p2pHost,
		Target: max(len(allRelays), 1), // Connect to all available relays
		IsEdge: false,                  // Backend uses simpler logic
	}
	relayMgr, err := relay.NewManager(ctx, cfg, allRelays)
	if err != nil {
		return fmt.Errorf("backend failed to create relay manager: %w", err)
	}

	// Self-registration using hostForRegistration's addresses
	p2pNodeIDForRegistration := p2pHost.ID()
	selfReg, err := redis.NewNodeSelfRegistrar(ctx, hostForRegistration, redisManager, shared.RoleBackend, shared.DefaultRefreshInterval, []string{}, relayMgr, p2pNodeIDForRegistration, region)
	if err != nil {
		return fmt.Errorf("backend failed to start self-registrar: %w", err)
	}
	defer selfReg.Close()

	// Start relay manager after initial registration
	relayMgr.SetOnline(true)
	relayMgr.Start()
	defer relayMgr.Stop()

	// Start relay update loop
	go manageRelayUpdates(ctx, redisManager, relayMgr, region)

	// Start health monitoring loop
	go monitorBackendHealth(ctx, relayMgr, selfReg)

	logger.Info("[BackendNode] Setup complete. Waiting for activity or shutdown signal.")
	<-ctx.Done()
	logger.Info("[BackendNode] Shutting down.")
	return nil
}

// monitorBackendHealth periodically checks the relay manager state and triggers
// re-registration if needed
func monitorBackendHealth(ctx context.Context, relayMgr *relay.Manager, selfReg *redis.NodeSelfRegistrar) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	var lastActiveCount int

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stats := relayMgr.Stats()
			currentActiveCount := stats.ActiveConnections

			// If we are currently recovering, reset state so the moment we recover, we write.
			if relayMgr.IsRecovering() {
				selfReg.Reset()
			}

			// If relay count changed significantly, force re-registration
			if currentActiveCount != lastActiveCount {
				logger.Info("[BackendNode] Relay count changed, triggering re-registration",
					"old", lastActiveCount, "new", currentActiveCount)

				selfReg.Reset() // Force the update

				if err := selfReg.RegisterCurrentNode(); err != nil {
					logger.Error("[BackendNode] Re-registration failed", "error", err)
				}
				lastActiveCount = currentActiveCount
			}

			// Log health status periodically
			if currentActiveCount == 0 && stats.KnownCandidates > 0 {
				logger.Warn("[BackendNode] Health: No active relays!",
					"candidates", stats.KnownCandidates,
					"recovering", relayMgr.IsRecovering())
			}
		case <-relayMgr.ActivesModified():
			stats := relayMgr.Stats()

			// Always trigger a check on signal, topological changes matter
			if stats.ActiveConnections != lastActiveCount || stats.ActiveConnections > 0 {
				logger.Info("[BackendNode] Relay manager signaled change, checking registration",
					"old", lastActiveCount, "new", stats.ActiveConnections)

				// Optional: selfReg.Reset() here depending on how aggressive you want to be
				if err := selfReg.RegisterCurrentNode(); err != nil {
					logger.Error("[BackendNode] Re-registration on change failed", "error", err)
				}
				lastActiveCount = stats.ActiveConnections
			}
		}
	}
}

// manageRelayUpdates periodically refreshes the relay list from Redis
func manageRelayUpdates(ctx context.Context, redisManager *redis.RedisManager, relayMgr *relay.Manager, region string) {
	ticker := time.NewTicker(shared.DefaultRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("[BackendNode] Stopping relay update manager.")
			return
		case <-ticker.C:
			logger.Debug("[BackendNode] Checking for relay updates from Redis...", "region", region)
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
			relayMgr.SetTarget(max(len(updatedRelays), 1))

			logger.Debug("[BackendNode] Pushed relay updates to relay manager.", "count", len(updatedRelays), "region", region)
		}
	}
}
