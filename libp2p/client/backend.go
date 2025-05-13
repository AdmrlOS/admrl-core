package client

import (
	"context"
	"fmt"
	"time"

	"github.com/qdynamicsco/admrl-core/libp2p/routing"
	"github.com/qdynamicsco/admrl-core/logger"
)

// backendRefresher periodically refreshes the backend node registration
// to prevent it from expiring in Redis
func (c *Client) backendRefresher(provider routing.RedisRoutingProvider) {
	// Refresh every 2 minutes (less than the 5-minute TTL)
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	logger.Info("Started backend node registration refresher")

	for {
		select {
		case <-c.ctx.Done():
			logger.Info("Backend refresher exiting: context done")
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := provider.UpdateBackendNode(ctx, c.host.ID())
			if err != nil {
				logger.Error("Failed to refresh backend node registration", "error", err)
			} else {
				logger.Debug("Successfully refreshed backend node registration")
			}
			cancel()
		}
	}
}

// RemoveBackendNode removes this client's registration as a backend node
func (c *Client) RemoveBackendNode(ctx context.Context, provider routing.RedisRoutingProvider) error {
	if c.host == nil {
		return fmt.Errorf("host not initialized - call Start() first")
	}

	// Create timeout context if not already present
	ctx, cancel := ensureContextTimeout(ctx, 10*time.Second)
	defer cancel()

	// Remove from the routing provider
	err := provider.RemoveBackendNode(ctx, c.host.ID())
	if err != nil {
		return fmt.Errorf("failed to remove backend node: %w", err)
	}

	logger.Info("Successfully removed backend node registration",
		"peerID", c.host.ID().String())

	return nil

}

// RegisterBackendNode registers this client as a backend node with the routing system.
// This allows other clients to discover and connect directly to this backend.
func (c *Client) RegisterBackendNode(ctx context.Context, provider routing.RedisRoutingProvider) error {
	if c.host == nil {
		return fmt.Errorf("host not initialized - call Start() first")
	}

	// Create timeout context if not already present
	ctx, cancel := ensureContextTimeout(ctx, 10*time.Second)
	defer cancel()

	// Get all addresses of this host
	hostAddrs := c.host.Addrs()
	if len(hostAddrs) == 0 {
		return fmt.Errorf("host has no listening addresses")
	}

	// Convert addresses to strings in multiaddr format with peer ID
	addrStrings := make([]string, 0, len(hostAddrs))
	for _, addr := range hostAddrs {
		addrString := fmt.Sprintf("%s/p2p/%s", addr.String(), c.host.ID().String())
		addrStrings = append(addrStrings, addrString)
	}

	// Create backend info with region
	backendInfo := routing.BackendInfo{
		PeerID:    c.host.ID(),
		Addresses: addrStrings,
		Region:    c.config.Region, // Include region information
		UpdatedAt: time.Now(),
	}

	// Register with the routing provider
	err := provider.RegisterBackendNode(ctx, backendInfo)
	if err != nil {
		return fmt.Errorf("failed to register as backend node: %w", err)
	}

	logger.Info("Successfully registered as backend node",
		"peerID", c.host.ID().String(),
		"region", c.config.Region,
		"addressCount", len(addrStrings))

	// Start a background routine to periodically refresh the registration
	go c.backendRefresher(provider)
	return nil
}

// UpdateBackendNode manually updates the backend node registration
// This can be used to refresh TTL or update changed addresses
func (c *Client) UpdateBackendNode(ctx context.Context, provider routing.RedisRoutingProvider) error {
	if c.host == nil {
		return fmt.Errorf("host not initialized - call Start() first")
	}

	// Create timeout context if not already present
	ctx, cancel := ensureContextTimeout(ctx, 10*time.Second)
	defer cancel()

	// Get all addresses of this host
	hostAddrs := c.host.Addrs()
	if len(hostAddrs) == 0 {
		return fmt.Errorf("host has no listening addresses")
	}

	// Convert addresses to strings in multiaddr format with peer ID
	addrStrings := make([]string, 0, len(hostAddrs))
	for _, addr := range hostAddrs {
		addrString := fmt.Sprintf("%s/p2p/%s", addr.String(), c.host.ID().String())
		addrStrings = append(addrStrings, addrString)
	}

	// Create updated backend info with region
	backendInfo := routing.BackendInfo{
		PeerID:    c.host.ID(),
		Addresses: addrStrings,
		Region:    c.config.Region, // Include region information
		UpdatedAt: time.Now(),
	}

	// Re-register with the routing provider (which will update the existing entry)
	err := provider.RegisterBackendNode(ctx, backendInfo)
	if err != nil {
		return fmt.Errorf("failed to update backend node: %w", err)
	}

	logger.Info("Successfully updated backend node registration",
		"peerID", c.host.ID().String(),
		"region", c.config.Region,
		"addressCount", len(addrStrings))

	return nil
}

// ensureContextTimeout ensures the context has a timeout
func ensureContextTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); !ok {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}
