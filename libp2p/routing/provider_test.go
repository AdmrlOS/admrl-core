package routing

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
)

func TestRedisRoutingProvider(t *testing.T) {
	// Skip if no Redis URL provided
	redisURL := "redis://localhost:6379"

	provider, err := NewRedisRoutingProvider(redisURL)
	require.NoError(t, err)
	defer provider.Close()

	ctx := context.Background()

	// Create test peer IDs
	peer1, _ := peer.Decode("QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N")
	relay1, _ := peer.Decode("QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN")

	// Test registering a peer
	info := PeerRelayInfo{
		PeerID:    peer1,
		RelayID:   relay1,
		Addresses: []string{"/ip4/127.0.0.1/tcp/4001/p2p/" + relay1.String()},
		UpdatedAt: time.Now(),
	}

	err = provider.RegisterPeer(ctx, info)
	require.NoError(t, err)

	// Test finding peer's relay
	foundInfo, err := provider.FindPeerRelay(ctx, peer1)
	require.NoError(t, err)
	require.Equal(t, info.RelayID, foundInfo.RelayID)

	// Test finding relay's peers
	peers, err := provider.FindRelayPeers(ctx, relay1)
	require.NoError(t, err)
	require.Contains(t, peers, peer1)

	// Test finding peer through PeerRouting interface
	addrInfo, err := provider.FindPeer(ctx, peer1)
	require.NoError(t, err)
	require.Equal(t, relay1, addrInfo.ID)
}
