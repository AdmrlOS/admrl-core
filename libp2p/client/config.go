package client

import (
	"time"

	"go.uber.org/zap"
)

// Config contains the configuration for the p2p client
type Config struct {
	// General settings
	PSK               string
	ListenPort        int
	ProtocolIDs       []string
	StatusInterval    time.Duration
	EnablePrintStatus bool

	// Key management
	KeysDirectory string // Directory to store key files
	KeyFilename   string // Name of the key file (default: "node.key")
	ForceNewKey   bool   // If true, always generate a new key even if one exists

	// Relay settings
	RelayAddrs        []string
	RelaysToMaintain  int
	RebalanceInterval time.Duration
	SwapThreshold     time.Duration
	PositionMargin    int
	LatencyWeight     float64
	StdDevWeight      float64

	// Logging
	Logger *zap.Logger
}

// DefaultConfig returns a default configuration
func DefaultConfig() *Config {
	return &Config{
		PSK:               DefaultPSKKey,
		ListenPort:        0, // Random port
		ProtocolIDs:       []string{DefaultProtocolID},
		StatusInterval:    30 * time.Second,
		EnablePrintStatus: true,

		KeysDirectory: "", // Empty means don't store persistently
		KeyFilename:   "node.key",
		ForceNewKey:   false,

		RelaysToMaintain:  2,
		RebalanceInterval: 1 * time.Minute,
		SwapThreshold:     10 * time.Millisecond,
		PositionMargin:    3,
		LatencyWeight:     0.6,
		StdDevWeight:      0.4,
	}
}
