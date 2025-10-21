package edge

import (
	"context"
	"fmt"

	"github.com/qdynamicsco/admrl-core/libp2p/relay"
	"github.com/qdynamicsco/admrl-core/libp2p/routing/edge"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/qdynamicsco/admrl-core/logger"
)

// AppLogicSetup defines the function signature for setting up application-specific logic
// on an edge node. It receives the p2pHost and the initialized AdmiralEdgeRegistry.
type AppLogicSetup func(p2pHost host.Host, registry *edge.AdmiralEdgeRegistry)

// --- Edge Node Runner ---

// RunEdgeNode executes the main logic for an edge node.
// p2pHost: Host used for P2P operations (e.g., routed host).
// relaysToUseStatic: Static relays to connect through.
// setupAppLogic: A function to set up application-specific stream handlers and logic.
func RunEdgeNode(ctx context.Context, p2pHost host.Host, relaysToUseStatic []peer.AddrInfo, setupAppLogic AppLogicSetup) error {
	logger.Info("[EdgeNode] Starting", "id", p2pHost.ID())
	if len(relaysToUseStatic) == 0 {
		logger.Warn("[EdgeNode] No static relays configured. Backend discovery might be limited.")
	}

	var relayMgr *relay.Manager
	var err error
	if len(relaysToUseStatic) > 0 {
		cfg := relay.Config{
			Host: p2pHost, Target: min(len(relaysToUseStatic), 3), // e.g. Target 3 best relays
			IsEdge: true,
		}
		relayMgr, err = relay.NewManager(ctx, cfg, relaysToUseStatic)
		if err != nil {
			return fmt.Errorf("edge failed to create relay manager: %w", err)
		}
		relayMgr.Start()
		defer relayMgr.Stop()
	}

	// AdmiralEdgeRegistry for discovering backends
	edgeReg, err := edge.NewAdmiralEdgeRegistry(ctx, p2pHost, relaysToUseStatic) // relaysToUseStatic also used for initial fetch
	if err != nil {
		return fmt.Errorf("edge failed to create edge registry: %w", err)
	}
	defer edgeReg.Close()

	// Set up application logic using the provided function.
	if setupAppLogic != nil {
		setupAppLogic(p2pHost, edgeReg)
	}

	logger.Info("[EdgeNode] Setup complete. Waiting for activity or shutdown signal.")
	<-ctx.Done()
	logger.Info("[EdgeNode] Shutting down.")
	return nil
}
