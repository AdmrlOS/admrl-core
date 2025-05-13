package client

import (
	"time"
)

// Config holds all the options for your P2P client.
type Config struct {
	// private network PSK
	PSK string
	// dual‐keypair storage
	KeysDirectory string
	KeyFilename   string
	ForceNewKey   bool
	// listening port (0 => random)
	ListenPort int
	// relay addresses + how many to keep open
	RelayAddrs       []string
	RelaysToMaintain int
	// relay‐pool tuning
	RebalanceInterval           time.Duration
	SwapThreshold               time.Duration
	PositionMargin              int
	LatencyWeight, StdDevWeight float64
	// automatic status printing
	EnablePrintStatus bool
	StatusInterval    time.Duration
	// protocol IDs to register
	ProtocolIDs []string

	// Backend node specific configuration
	IsBackendNode bool   // Whether this node is a backend node
	Region        string // AWS/Cloud region for backend node (e.g., "ap-southeast-2")
	StrictRegion  bool   // If true, backend nodes will fail to start if no relays found in region
}

// DefaultConfig returns a default configuration
func DefaultConfig() *Config {
	return &Config{
		PSK:               DefaultPSKKey,
		ListenPort:        0, // Random port
		ProtocolIDs:       []string{DefaultProtocolID},
		StatusInterval:    30 * time.Second,
		EnablePrintStatus: true,
		KeysDirectory:     "", // Empty means don't store persistently
		KeyFilename:       "node.key",
		ForceNewKey:       false,
		RelaysToMaintain:  2,
		RebalanceInterval: 1 * time.Minute,
		SwapThreshold:     10 * time.Millisecond,
		PositionMargin:    3,
		LatencyWeight:     0.6,
		StdDevWeight:      0.4,
		IsBackendNode:     false,
		Region:            "",
		StrictRegion:      true,
	}
}
