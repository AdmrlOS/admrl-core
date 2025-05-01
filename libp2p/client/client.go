package client

import (
	"context"
	"fmt"
	"log"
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
	"go.uber.org/zap"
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

	// Create logger if not provided
	if config.Logger == nil {
		var err error
		config.Logger, err = zap.NewDevelopment()
		if err != nil {
			return nil, fmt.Errorf("failed to create default logger: %v", err)
		}
	}

	client := &Client{
		ctx:            clientCtx,
		cancelFunc:     clientCancel,
		logger:         config.Logger,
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
	c.logger.Sugar().Infof("Client ID: %s", host.ID().String())
	if len(host.Addrs()) > 0 {
		c.logger.Sugar().Info("Listening on addresses:")
		for _, addr := range host.Addrs() {
			c.logger.Sugar().Infof("   - %s", addr.String())
		}
	}

	// Connect to relays if specified
	if len(c.relayAddrs) > 0 {
		relayPool, err := c.connectToRelaysWithPool()
		if err != nil {
			c.logger.Sugar().Warnf("Failed to connect to relays: %v", err)
			// We continue anyway as relay connection is not critical
		} else {
			c.relayPool = relayPool
		}
	}

	// Set up registered stream handlers
	for proto, handler := range c.streamHandlers {
		host.SetStreamHandler(proto, handler)
	}

	// Start status printing if enabled
	if c.config.EnablePrintStatus {
		go c.printStatusPeriodically()
	}

	c.logger.Sugar().Info("P2P client is now running")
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
			c.logger.Sugar().Infof("Loading existing key from %s", keyPath)
			privKey, pubKey, err = dual.LoadKeyPair(keyPath)
			if err != nil {
				c.logger.Sugar().Warnf("Failed to load existing key: %v. Generating new key.", err)
				// Fall through to key generation
			} else {
				// Successfully loaded key
				c.logger.Sugar().Info("Successfully loaded existing key")
			}
		} else {
			c.logger.Sugar().Infof("No existing key found at %s", keyPath)
		}
	}

	// Generate new keys if not loaded or if forced
	if privKey == nil || c.config.ForceNewKey {
		c.logger.Sugar().Info("Generating new dual key pair")
		privKey, pubKey, err = dual.GenerateDualKeyPairWithLogger(crypto.Ed25519, 0, c.logger)
		if err != nil {
			return nil, fmt.Errorf("failed to generate dual key pair: %v", err)
		}

		// Save the new key if directory is specified
		if c.config.KeysDirectory != "" {
			keyPath := filepath.Join(c.config.KeysDirectory, c.config.KeyFilename)
			c.logger.Sugar().Infof("Saving new key to %s", keyPath)
			err = dual.SaveKeyPair(privKey, keyPath)
			if err != nil {
				c.logger.Sugar().Warnf("Failed to save key: %v", err)
				// Continue anyway since we have the key in memory
			}
		}
	}

	c.pubkey = pubKey

	// Create hybrid transport
	hybridTransport := hcrypto.New(privKey, hcrypto.WithLogger(c.logger))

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
	c.logger.Sugar().Infof("Connecting to %d relays...", len(c.relayAddrs))

	// Create the relay pool with admrlp2p
	pool, err := admrlp2p.EnableRelays(c.ctx, c.host, c.relayAddrs, c.config.RelaysToMaintain,
		admrlp2p.WithLogger(c.logger),
		admrlp2p.WithWeights(c.config.LatencyWeight, c.config.StdDevWeight),
		admrlp2p.WithRebalanceInterval(c.config.RebalanceInterval),
		admrlp2p.WithAbsoluteSwapThreshold(c.config.SwapThreshold),
		admrlp2p.WithPositionMargin(c.config.PositionMargin),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create relay pool: %v", err)
	}

	c.logger.Sugar().Infof("Connected to relay pool (maintaining %d connections)", c.config.RelaysToMaintain)
	return pool, nil
}

// printStatusPeriodically prints connection information at regular intervals
func (c *Client) printStatusPeriodically() {
	ticker := time.NewTicker(c.config.StatusInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.PrintStatus()
		}
	}
}

// PrintStatus outputs the current status of the device client
func (c *Client) PrintStatus() {
	if c.host == nil {
		c.logger.Sugar().Warn("Host not initialized")
		return
	}

	c.logger.Sugar().Info("Connection status update:")

	// Print local addresses
	addrs := c.host.Addrs()
	if len(addrs) > 0 {
		c.logger.Sugar().Info("Local addresses:")
		for _, addr := range addrs {
			c.logger.Sugar().Infof("   - %s/p2p/%s", addr, c.host.ID())
		}
	}

	// Print connected peers
	peers := c.host.Network().Peers()
	if len(peers) > 0 {
		c.logger.Sugar().Infof("Connected to %d peers:", len(peers))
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

			c.logger.Sugar().Infof("   - %s (%s) [%s]", p.ShortString(), role,
				strings.Join(directions, ", "))
		}
	} else {
		c.logger.Sugar().Info("Not connected to any peers")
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
	c.logger.Sugar().Info("Stopping p2p client...")

	// Stop relay pool if active
	if c.relayPool != nil {
		c.relayPool.Stop()
	}

	// Close host if initialized
	if c.host != nil {
		if err := c.host.Close(); err != nil {
			return fmt.Errorf("error closing host: %v", err)
		}
	}

	// Cancel context to stop all goroutines
	c.cancelFunc()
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
	log.Printf("🛑 Received signal %v, shutting down...", sig)

	// Stop the client
	c.Stop()
}

func (c *Client) GetLogger() *zap.Logger {
	return c.logger
}
