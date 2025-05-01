package client

import (
	"time"

	"go.uber.org/zap"
)

// Option is a function that configures a Client
type Option func(*Config)

// WithPSK sets the pre-shared key for the private network
func WithPSK(psk string) Option {
	return func(c *Config) {
		c.PSK = psk
	}
}

// WithListenPort sets the TCP port to listen on (0 for random port)
func WithListenPort(port int) Option {
	return func(c *Config) {
		c.ListenPort = port
	}
}

// WithProtocolIDs sets the custom protocol IDs
func WithProtocolIDs(protocolIDs []string) Option {
	return func(c *Config) {
		c.ProtocolIDs = protocolIDs
	}
}

// WithLogger sets the zap logger
func WithLogger(logger *zap.Logger) Option {
	return func(c *Config) {
		c.Logger = logger
	}
}

// WithRelays sets the relay addresses and connection count
func WithRelays(relayAddrs []string, keepCount int) Option {
	return func(c *Config) {
		c.RelayAddrs = relayAddrs
		c.RelaysToMaintain = keepCount
	}
}

// WithStatusInterval sets how often to print status information
func WithStatusInterval(interval time.Duration) Option {
	return func(c *Config) {
		c.StatusInterval = interval
	}
}

// WithStatusPrinting enables or disables automatic status printing
func WithStatusPrinting(enabled bool) Option {
	return func(c *Config) {
		c.EnablePrintStatus = enabled
	}
}

// WithRelayPoolSettings configures advanced relay pool settings
func WithRelayPoolSettings(
	rebalanceInterval time.Duration,
	swapThreshold time.Duration,
	positionMargin int,
	latencyWeight, stddevWeight float64,
) Option {
	return func(c *Config) {
		c.RebalanceInterval = rebalanceInterval
		c.SwapThreshold = swapThreshold
		c.PositionMargin = positionMargin
		c.LatencyWeight = latencyWeight
		c.StdDevWeight = stddevWeight
	}
}

func WithKeysDirectory(dir string) Option {
	return func(c *Config) {
		c.KeysDirectory = dir
	}
}

func WithKeyFilename(filename string) Option {
	return func(c *Config) {
		c.KeyFilename = filename
	}
}

func WithForceNewKey(forceNew bool) Option {
	return func(c *Config) {
		c.ForceNewKey = forceNew
	}
}
