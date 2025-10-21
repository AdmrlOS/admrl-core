package shared

import (
	"fmt"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/qdynamicsco/admrl-core/logger"
)

const (
	// DefaultRefreshInterval is how often nodes should re-register themselves.
	DefaultRefreshInterval = 2 * time.Minute
	// DefaultEvictionInterval is how often the registry checks for stale entries.
	DefaultEvictionInterval = 1 * time.Minute // Check more frequently

	// PeerTTL is how long edge nodes stay “fresh.”
	PeerTTL = 3 * time.Minute // Shortened from 5
	// BackendTTL is how long backends stay “fresh.”
	BackendTTL = 3 * time.Minute // Shortened from 3
	// RelayInfoStoreTTL is how long relay info stays "fresh".
	RelayInfoStoreTTL = 5 * time.Minute // Shortened from 15
)

// Role represents a node's function in the network.
type Role string

const (
	// RoleBackend is a backend node.
	RoleBackend Role = "backend"
	// RoleEdge is an edge node.
	RoleEdge Role = "edge"
	// RoleRelay is a relay node (not used as PeerInfo.Role directly, but for context).
	// Relays are registered via RelayInfo.
	RoleRelay Role = "relay"
)

// Delta represents a change (add/remove) in the registry, used for GossipSub.
type Delta struct {
	Type string        `json:"type"`
	Peer peer.AddrInfo `json:"peer"`
}

// PeerInfo represents information about a discoverable peer (edge or backend).
type PeerInfo struct {
	PeerID    peer.ID   `json:"peer_id"`
	Role      Role      `json:"role"`
	Region    string    `json:"region,omitempty"`
	Addresses []string  `json:"addresses"`
	UpdatedAt time.Time `json:"updated_at"`
}

// NewPeerInfo is a constructor for PeerInfo
func NewPeerInfo(pid peer.ID, role Role, region string, maddrs []multiaddr.Multiaddr) PeerInfo {
	return PeerInfo{
		PeerID:    pid,
		Role:      role,
		Region:    region,
		Addresses: MultiaddrsToStrings(maddrs),
		// UpdatedAt will be set by RedisManager or on registration
	}
}

// RelayInfo represents a relay's self-advertised information.
type RelayInfo struct {
	ID        peer.ID   `json:"id"` // Note: Standardizing to PeerID for consistency with PeerInfo
	Region    string    `json:"region,omitempty"`
	Addresses []string  `json:"addresses"` // Public addresses of the relay
	UpdatedAt time.Time `json:"updated_at"`
}

// NewRelayInfo is a constructor for RelayInfo
func NewRelayInfo(pid peer.ID, region string, maddrs []multiaddr.Multiaddr) RelayInfo {
	return RelayInfo{
		ID:        pid,
		Region:    region,
		Addresses: MultiaddrsToStrings(maddrs),
		// UpdatedAt will be set by RedisManager or on registration
	}
}

// ToAddrInfo converts RelayInfo to the libp2p peer.AddrInfo type.
func (ri *RelayInfo) ToAddrInfo() peer.AddrInfo {
	return peer.AddrInfo{
		ID:    ri.ID,
		Addrs: StringsToMultiaddrs(ri.Addresses),
	}
}

// Utility functions
func MultiaddrsToStrings(addrs []multiaddr.Multiaddr) []string {
	strs := make([]string, len(addrs))
	for i, addr := range addrs {
		strs[i] = addr.String()
	}
	return strs
}

func StringsToMultiaddrs(strs []string) []multiaddr.Multiaddr {
	addrs := make([]multiaddr.Multiaddr, 0, len(strs))
	for _, s := range strs {
		if maddr, err := multiaddr.NewMultiaddr(s); err == nil {
			addrs = append(addrs, maddr)
		}
	}
	return addrs
}

// Helper: uniqueAddrs - move this to a common utility if used elsewhere
func UniqueAddrs(addrs []ma.Multiaddr) []ma.Multiaddr {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]ma.Multiaddr, 0, len(addrs))
	for _, a := range addrs {
		s := a.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, a)
	}
	return out
}

func ParseRelays(raw string) []peer.AddrInfo {
	if raw == "" {
		return nil
	}
	out := []peer.AddrInfo{}

	for _, s := range strings.Split(raw, ",") {
		m, err := ma.NewMultiaddr(s)
		if err != nil {
			logger.Error("bad relay addr:", "addr", s, "error", err)
			continue
		}
		pi, err := peer.AddrInfoFromP2pAddr(m)
		if err != nil {
			logger.Error("error parsing p2p addr from multiaddr", "multiaddr", m, "error", err)
			continue
		}
		out = append(out, *pi)
	}
	return out
}

// ToAddrInfo converts PeerInfo to peer.AddrInfo
func (pi *PeerInfo) ToAddrInfo() peer.AddrInfo {
	return peer.AddrInfo{
		ID:    pi.PeerID,
		Addrs: StringsToMultiaddrs(pi.Addresses),
	}
}

// HasPublicAddrs checks if the peer has any non-circuit addresses.
func (pi *PeerInfo) HasPublicAddrs() bool {
	for _, addrStr := range pi.Addresses {
		maddr, err := ma.NewMultiaddr(addrStr)
		if err == nil && !strings.Contains(maddr.String(), "/p2p-circuit") {
			return true
		}
	}
	return false
}

// CircuitMultiaddr appends the full /p2p/{relay}/p2p-circuit/p2p/{target}
func CircuitMultiaddr(base ma.Multiaddr, relayID, targetID peer.ID) (ma.Multiaddr, error) {
	s := fmt.Sprintf("%s/p2p/%s/p2p-circuit/p2p/%s", base.String(), relayID, targetID)
	return ma.NewMultiaddr(s)
}
