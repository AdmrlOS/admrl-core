package client

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/qdynamicsco/admrl-core/libp2p/admrlp2p"
	"github.com/qdynamicsco/admrl-core/libp2p/dual"
	"github.com/qdynamicsco/admrl-core/libp2p/hcrypto"
	"github.com/qdynamicsco/admrl-core/logger"
)

// New creates a new p2p client
func New(ctx context.Context, options ...Option) (*Client, error) {
	// Create base context
	clientCtx, clientCancel := context.WithCancel(ctx)

	// Set up configuration with defaults and apply options
	config := DefaultConfig()
	for _, option := range options {
		option(config)
	}

	// Create client
	client := &Client{
		ctx:            clientCtx,
		cancelFunc:     clientCancel,
		relayAddrs:     config.RelayAddrs,
		config:         config,
		streamHandlers: make(map[protocol.ID]network.StreamHandler),
	}

	return client, nil
}

// Start initializes the libp2p host and connects to relays
func (c *Client) Start() error {
	// Initialize libp2p host
	host, err := c.initHost()
	if err != nil {
		return fmt.Errorf("failed to create host: %v", err)
	}
	c.host = host

	// Print local peer info
	logger.Info("Client started", "id", host.ID().String())
	if len(host.Addrs()) > 0 {
		logger.Info("Listening on addresses")
		for _, addr := range host.Addrs() {
			logger.Info("Address", "addr", addr.String())
		}
	}

	// Connect to relays if specified
	if len(c.relayAddrs) > 0 {
		relayPool, err := c.connectToRelaysWithPool()
		if err != nil {
			if c.config.IsBackendNode && c.config.StrictRegion {
				// For strict backend nodes, relay failure is fatal
				return fmt.Errorf("backend node failed to connect to required relays: %w", err)
			}
			logger.Warn("Failed to connect to relays", "error", err)
			// For clients or non-strict backends, we continue without relays
		} else {
			c.relayPool = relayPool
		}
	}

	// For backend nodes, check if they can operate without relays
	if err := c.checkBackendRelayRequirements(); err != nil {
		return err
	}

	// Set up registered stream handlers
	for proto, handler := range c.streamHandlers {
		host.SetStreamHandler(proto, handler)
	}

	// Start status printing if enabled
	if c.config.EnablePrintStatus {
		go c.printStatusPeriodically()
	}

	logger.Info("P2P client is now running")
	return nil
}

// RegisterStreamHandler registers a handler for a specific protocol
func (c *Client) RegisterStreamHandler(protocolID protocol.ID, handler network.StreamHandler) {
	c.streamHandlers[protocolID] = handler
	// If host is already running, set the handler immediately
	if c.host != nil {
		c.host.SetStreamHandler(protocolID, handler)
	}
}

// initHost initializes the libp2p host with hybrid cryptography transport
func (c *Client) initHost() (host.Host, error) {
	var privKey *dual.DualPrivateKey
	var pubKey *dual.DualPublicKey
	var err error

	// Check if we should load or generate keys
	if c.config.KeysDirectory != "" && !c.config.ForceNewKey {
		// Try to load existing keys
		keyPath := filepath.Join(c.config.KeysDirectory, c.config.KeyFilename)
		if _, err := os.Stat(keyPath); err == nil {
			logger.Info("Loading existing key", "path", keyPath)
			privKey, pubKey, err = dual.LoadKeyPair(keyPath)
			if err != nil {
				logger.Warn("Failed to load existing key", "error", err, "action", "generating new key")
				// Fall through to key generation
			} else {
				// Successfully loaded key
				logger.Info("Successfully loaded existing key")
			}
		} else {
			logger.Info("No existing key found", "path", keyPath)
		}
	}

	// Generate new keys if not loaded or if forced
	if privKey == nil || c.config.ForceNewKey {
		logger.Info("Generating new dual key pair")

		// Use zap adapter to pass to dual key generation
		zapLogger := logger.L()

		privKey, pubKey, err = dual.GenerateDualKeyPairWithLogger(crypto.Ed25519, 0, zapLogger)
		if err != nil {
			return nil, fmt.Errorf("failed to generate dual key pair: %v", err)
		}

		// Save the new key if directory is specified
		if c.config.KeysDirectory != "" {
			keyPath := filepath.Join(c.config.KeysDirectory, c.config.KeyFilename)
			logger.Info("Saving new key", "path", keyPath)
			err = dual.SaveKeyPair(privKey, keyPath)
			if err != nil {
				logger.Warn("Failed to save key", "error", err)
				// Continue anyway since we have the key in memory
			}
		}
	}

	c.pubkey = pubKey

	// Create hybrid transport with zap logger
	zapLogger := logger.L()
	hybridTransport := hcrypto.New(privKey, hcrypto.WithLogger(zapLogger))

	// Create a listen address if a port was specified
	var listenOpts []libp2p.Option
	if c.config.ListenPort > 0 {
		listenAddr := fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", c.config.ListenPort)
		listenOpts = append(listenOpts, libp2p.ListenAddrStrings(listenAddr))
	} else {
		// If no port specified, still try to listen on random port
		listenOpts = append(listenOpts, libp2p.ListenAddrStrings("/ip4/0.0.0.0/tcp/0"))
	}

	// Create libp2p host with relay options
	hostOpts := []libp2p.Option{
		libp2p.Security(hcrypto.ID, func() sec.SecureTransport { return hybridTransport }),
		libp2p.Identity(privKey),
		libp2p.PrivateNetwork([]byte(c.config.PSK)),
		libp2p.EnableRelay(),
	}

	// Combine with listen options
	hostOpts = append(hostOpts, listenOpts...)

	// Create the host
	host, err := libp2p.New(hostOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create libp2p host: %v", err)
	}

	return host, nil
}

// connectToRelaysWithPool connects to relays using the admrlp2p.Pool
func (c *Client) connectToRelaysWithPool() (RelayPool, error) {
	logger.Info("Connecting to relays", "count", len(c.relayAddrs))

	// Create the relay pool with admrlp2p using zap logger
	zapLogger := logger.L()

	// Determine if this is a backend node
	var nodeType admrlp2p.NodeType
	if c.config.IsBackendNode {
		nodeType = admrlp2p.BackendNode
		logger.Info("Connecting as backend node", "region", c.config.Region)
	} else {
		nodeType = admrlp2p.ClientNode
		logger.Info("Connecting as client node")
	}

	// Set up options for EnableRelays
	options := []admrlp2p.PoolOption{
		admrlp2p.WithPoolLogger(zapLogger),
		admrlp2p.WithWeights(c.config.LatencyWeight, c.config.StdDevWeight),
		admrlp2p.WithRebalanceInterval(c.config.RebalanceInterval),
		admrlp2p.WithPoolNodeType(nodeType),
		admrlp2p.WithAbsoluteSwapThreshold(c.config.SwapThreshold),
		admrlp2p.WithPositionMargin(c.config.PositionMargin),
	}

	// Add region for backend nodes
	if c.config.IsBackendNode && c.config.Region != "" {
		options = append(options, admrlp2p.WithDesiredRegion(c.config.Region))
	}

	// Create the relay pool
	pool, err := admrlp2p.EnableRelays(c.ctx, c.host, c.relayAddrs, c.config.RelaysToMaintain, options...)
	if err != nil {
		if c.config.IsBackendNode {
			// For backend nodes, relay connection is critical
			return nil, fmt.Errorf("backend node failed to connect to relays in region %s: %w", c.config.Region, err)
		}
		// For client nodes, warn but continue
		return nil, fmt.Errorf("failed to create relay pool: %w", err)
	}

	if c.config.IsBackendNode {
		logger.Info("Backend node connected to relay pool in region", "region", c.config.Region, "maintaining", c.config.RelaysToMaintain)
	} else {
		logger.Info("Client connected to relay pool", "maintaining", c.config.RelaysToMaintain)
	}

	return pool, nil
}

// checkBackendRelayRequirements verifies if a backend node meets the requirements
// to operate without relays if StrictRegion is set to false but no relays were found
func (c *Client) checkBackendRelayRequirements() error {
	if !c.config.IsBackendNode || c.relayPool != nil {
		// Not a backend node or has relays, no issue
		return nil
	}

	// If StrictRegion is true but we have no relays, this is an error condition
	if c.config.StrictRegion && c.relayPool == nil {
		return fmt.Errorf("backend node cannot operate without relays in region %s when StrictRegion is enabled",
			c.config.Region)
	}

	// If we get here, it's a backend with StrictRegion=false and no relays
	logger.Warn("Backend node operating without regional relays - this may limit connectivity",
		"region", c.config.Region)

	return nil
}

// printStatusPeriodically prints connection information at regular intervals
func (c *Client) printStatusPeriodically() {
	ticker := time.NewTicker(c.config.StatusInterval)
	defer ticker.Stop()

	logger.Info("Started status printing routine")
	for {
		select {
		case <-c.ctx.Done():
			logger.Info("Status printing routine exiting: context done")
			return
		case <-ticker.C:
			c.PrintStatus()
		}
	}
}

// PrintStatus outputs the current status of the device client
func (c *Client) PrintStatus() {
	if c.host == nil {
		logger.Warn("Host not initialized")
		return
	}

	logger.Info("Connection status update")

	// Print local addresses
	addrs := c.host.Addrs()
	if len(addrs) > 0 {
		logger.Info("Local addresses")
		for _, addr := range addrs {
			addrStr := fmt.Sprintf("%s/p2p/%s", addr, c.host.ID())
			logger.Info("Local address", "addr", addrStr)
		}
	}

	// Print connected peers
	peers := c.host.Network().Peers()
	if len(peers) > 0 {
		logger.Info("Connected peers", "count", len(peers))
		for _, p := range peers {
			// Get connection directions
			var directions []string
			for _, conn := range c.host.Network().ConnsToPeer(p) {
				if conn.Stat().Direction == network.DirOutbound {
					directions = append(directions, "outbound")
				} else {
					directions = append(directions, "inbound")
				}
			}

			// Try to get peer protocols
			protos, _ := c.host.Peerstore().GetProtocols(p)

			// Check if this peer is likely a relay
			isRelay := false
			for _, proto := range protos {
				if strings.HasPrefix(string(proto), "/libp2p/circuit/relay") {
					isRelay = true
					break
				}
			}

			role := "peer"
			if isRelay {
				role = "relay"
			}

			logger.Info("Connected peer",
				"id", p.ShortString(),
				"role", role,
				"directions", strings.Join(directions, ", "))
		}
	} else {
		logger.Info("Not connected to any peers")
	}
}

// GetStatus returns the current status of the client
func (c *Client) GetStatus() *Status {
	if c.host == nil {
		return nil
	}

	// Get listening addresses
	addrs := make([]string, 0, len(c.host.Addrs()))
	for _, addr := range c.host.Addrs() {
		addrs = append(addrs, addr.String())
	}

	// Get connected peers
	peers := c.host.Network().Peers()
	return &Status{
		DeviceID:        c.host.ID(),
		ListenAddrs:     addrs,
		RelayAddrs:      c.relayAddrs,
		ConnectedTo:     peers,
		RelayPoolActive: c.relayPool != nil,
	}
}

// GetHost returns the underlying libp2p host
func (c *Client) GetHost() host.Host {
	return c.host
}

// Stop gracefully shuts down the client
func (c *Client) Stop() error {
	logger.Info("Stopping p2p client...")

	// First cancel context to signal all goroutines to exit
	logger.Info("Cancelling client context")
	c.cancelFunc()

	// Stop relay pool if active
	if c.relayPool != nil {
		logger.Info("Stopping relay pool...")
		c.relayPool.Stop()
		logger.Info("Relay pool stopped")
	}

	// Close host if initialized
	if c.host != nil {
		logger.Info("Closing host...")
		// Add a timeout to host.Close() in case it hangs
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()

		hostCloseCh := make(chan error, 1)
		go func() {
			hostCloseCh <- c.host.Close()
		}()

		select {
		case err := <-hostCloseCh:
			if err != nil {
				logger.Error("Error closing host", "error", err)
				return fmt.Errorf("error closing host: %v", err)
			}
		case <-closeCtx.Done():
			logger.Warn("Host close timed out after 5 seconds, continuing shutdown")
		}

		logger.Info("Host closed or timed out")
	}

	logger.Info("P2P client stopped")
	return nil
}
func (c *Client) GetPubKey() ([]byte, error) {
	if c.pubkey == nil {
		return nil, fmt.Errorf("public key not initialized - call Start() first")
	}
	return c.pubkey.Raw()
}

// WaitForInterrupt blocks until SIGINT or SIGTERM is received
func (c *Client) WaitForInterrupt() {
	// Set up signal handling
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGTERM)

	// Wait for interrupt signal
	sig := <-signalChan
	logger.Info("Shutdown signal received", "signal", sig)

	// Stop the client
	c.Stop()
}
