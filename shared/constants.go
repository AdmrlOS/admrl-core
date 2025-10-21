package shared

import "time"

const (
	// Circuit Relay Reservations
	ReservationTTL    = 10 * time.Minute
	ReservationWindow = 5 * time.Minute

	// Edge Peer Management
	MaxPeerFailures          = 3
	MaxPingRetries           = 3
	EdgePingInterval         = 2 * time.Second
	EdgeTableRefreshInterval = 30 * time.Second
	EdgePingTimeout          = 3 * time.Second

	// General
	DefaultNetworkTimeout = 5 * time.Second

	// Relay.Manager timeouts
	DefaultRelayPingTimeout            = 5 * time.Second
	DefaultRelayConnectTimeout         = 15 * time.Second
	DefaultRelayReserveTimeout         = 20 * time.Second
	DefaultRelayCheckInterval          = 30 * time.Second
	DefaultRelayReservationRefreshLead = 10 * time.Minute

	// Relay.Manager - Edge specific selection logic
	EdgeRelayRttHistorySize        = 10
	EdgeRelayProbeInterval         = 1 * time.Minute
	EdgeRelayScoreStdDevWeight     = 2.0 // weight for stddev in score calculation
	EdgeRelayReplacementHysteresis = 0.2 // 20% better score needed to replace an active relay

	// Relay-edge health checks
	RelayEdgeRefreshInterval              = 5 * time.Minute / 2
	MaxConsecutivePingFailuresBeforeEvict = 2
)

const (
	// P2P Topics & Protocol IDs
	GossipTopic         = "p2p-updates"
	TableProtocol       = "/p2p/table/1.0.0"
	AdmiralPingProtocol = "/admiral/ping/1.0.0"

	// AdmiralPing Protocol Message Types
	MsgTypeAdmiralPing = "PING"
	MsgTypeAdmiralPong = "PONG"
	MsgTypeAdmiralPang = "PANG"
)
