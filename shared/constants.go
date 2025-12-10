package shared

import "time"

const (
	// --- Relay Manager Timeouts (CRITICAL FOR RECOVERY) ---
	DefaultRelayPingTimeout            = 3 * time.Second
	DefaultRelayConnectTimeout         = 5 * time.Second // Fail fast connecting to relays
	DefaultRelayReserveTimeout         = 5 * time.Second
	DefaultRelayCheckInterval          = 15 * time.Second // Backend maintenance tick
	DefaultRelayReservationRefreshLead = 2 * time.Minute

	// --- Edge Logic ---
	EdgeRelayProbeInterval         = 45 * time.Second // Periodic optimization
	EdgeRelayRttHistorySize        = 5
	EdgeRelayScoreStdDevWeight     = 0.5
	EdgeRelayReplacementHysteresis = 0.20 // 20% improvement needed to switch

	// --- Edge Registry & Health ---
	EdgePingInterval         = 15 * time.Second // How often to ping backends
	EdgeTableRefreshInterval = 45 * time.Second // If empty, how often to try full fetch
	EdgePingTimeout          = 3 * time.Second
	MaxPeerFailures          = 2 // Evict after 2 failed pings (approx 30s)
	MaxPingRetries           = 2 // Retries within one ping cycle

	// --- Registration & TTLs ---
	DefaultRefreshInterval = 30 * time.Second // Re-register often

	PeerTTL           = 2 * time.Minute // Redis Key Expiry
	BackendTTL        = 2 * time.Minute
	RelayInfoStoreTTL = 2 * time.Minute

	// --- Network General ---
	DefaultNetworkTimeout = 10 * time.Second

	// --- Redis Eviction ---
	DefaultEvictionInterval = 20 * time.Second // Clean up Redis fast

	// --- Relay Edge Notifier ---
	RelayEdgeRefreshInterval              = 30 * time.Second
	MaxConsecutivePingFailuresBeforeEvict = 3
)

const (
	// P2P Topics & Protocol IDs
	GossipTopic   = "p2p-updates"
	TableProtocol = "/p2p/table/1.0.0"
)
