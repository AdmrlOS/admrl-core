package redis

import (
	"context"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/qdynamicsco/admrl-core/shared"
)

// PeerRouter implements routing.PeerRouting using a Redis-backed registry.
type PeerRouter struct {
	manager *RedisManager
}

// Ensure PeerRouter satisfies the routing.PeerRouting interface.
var _ routing.PeerRouting = (*PeerRouter)(nil)

// NewPeerRouter returns a PeerRouter backed by the given RedisManager.
// It panics if manager is nil.
func NewPeerRouter(manager *RedisManager) *PeerRouter {
	if manager == nil {
		panic("admiral: RedisManager cannot be nil for PeerRouter")
	}
	return &PeerRouter{manager: manager}
}

// FindPeer looks up a peer by its ID in Redis and returns its AddrInfo.
func (r *PeerRouter) FindPeer(ctx context.Context, id peer.ID) (peer.AddrInfo, error) {
	pi, err := r.manager.GetPeerByID(ctx, id)
	if err != nil {
		return peer.AddrInfo{}, fmt.Errorf("admiral: FindPeer(%s) failed: %w", id, err)
	}
	return peer.AddrInfo{
		ID:    pi.PeerID,
		Addrs: shared.StringsToMultiaddrs(pi.Addresses),
	}, nil
}

// Provide is a no-op; peers register themselves in Redis directly.
func (r *PeerRouter) Provide(ctx context.Context, pi peer.AddrInfo, advertise bool) error {
	return nil
}

// FindProviders is not supported in this model.
func (r *PeerRouter) FindProviders(ctx context.Context, id peer.ID, count int) ([]peer.AddrInfo, error) {
	return nil, nil
}
