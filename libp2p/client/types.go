// Package client provides a generic libp2p-based client
package client

import (
	"context"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/qdynamicsco/admrl-core/libp2p/dual"
	"go.uber.org/zap"
)

// DefaultProtocolID is the default protocol ID
const DefaultProtocolID = "/admrl/device/1.0.0"

// DefaultPSKKey is the default PSK key for development (should be configurable in production)
const DefaultPSKKey = "my32byteslongsupersecretkey12345"

// Client represents a p2p client
type Client struct {
	host           host.Host
	ctx            context.Context
	cancelFunc     context.CancelFunc
	logger         *zap.Logger
	relayAddrs     []string
	relayPool      RelayPool
	config         *Config
	pubkey         *dual.DualPublicKey
	streamHandlers map[protocol.ID]network.StreamHandler
}

// RelayPool defines the interface for relay connection management
type RelayPool interface {
	Stop()
}

// Status represents the current status of the client
type Status struct {
	DeviceID        peer.ID
	ListenAddrs     []string
	RelayAddrs      []string
	ConnectedTo     []peer.ID
	Uptime          time.Duration
	StartTime       time.Time
	RelayPoolActive bool
}
