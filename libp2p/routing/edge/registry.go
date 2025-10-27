package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-core/api/core"
	"github.com/qdynamicsco/admrl-core/logger"
	"github.com/qdynamicsco/admrl-core/shared"

	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type peerStat struct {
	pi       peer.AddrInfo
	failures int
	lastRTT  time.Duration
}

type Delta struct {
	Type string        `json:"type"`
	Peer peer.AddrInfo `json:"peer"`
}

type AdmiralEdgeRegistry struct {
	ctx                context.Context
	cancel             context.CancelFunc
	h                  host.Host
	ps                 *pubsub.PubSub
	topic              *pubsub.Topic
	sub                *pubsub.Subscription
	mu                 sync.Mutex
	stats              map[peer.ID]*peerStat
	relays             []peer.AddrInfo
	activeBackendPID   peer.ID // The ID of the currently preferred backend, to keep connection warm.
	preferredBackendID peer.ID // New field for development override
}

// NewAdmiralEdgeRegistry now accepts an optional preferredBackendID.
func NewAdmiralEdgeRegistry(ctx context.Context, h host.Host, relays []peer.AddrInfo, preferredBackendID string, pubsubOptions ...pubsub.Option) (*AdmiralEdgeRegistry, error) {
	if len(relays) == 0 {
		return nil, errors.New("shared.EdgeRegistry: no relays configured")
	}
	ectx, cancel := context.WithCancel(ctx)
	er := &AdmiralEdgeRegistry{
		ctx:              ectx,
		cancel:           cancel,
		h:                h,
		stats:            make(map[peer.ID]*peerStat),
		relays:           relays,
		activeBackendPID: "",
	}

	if preferredBackendID != "" {
		id, err := peer.Decode(preferredBackendID)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("invalid preferred backend ID: %w", err)
		}
		er.preferredBackendID = id
		logger.Info("[edge_registry] Preferred backend ID set", "backendID", er.preferredBackendID.ShortString())
	}

	// Initialize PubSub
	defaultOpts := []pubsub.Option{
		pubsub.WithMessageSignaturePolicy(pubsub.StrictSign),
	}
	finalOpts := append(defaultOpts, pubsubOptions...)
	ps, err := pubsub.NewGossipSub(er.ctx, er.h, finalOpts...)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create pubsub: %w", err)
	}
	er.ps = ps

	topic, err := er.ps.Join(shared.GossipTopic)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to join gossip topic %s: %w", shared.GossipTopic, err)
	}
	er.topic = topic

	sub, err := topic.Subscribe()
	if err != nil {
		er.topic.Close()
		cancel()
		return nil, fmt.Errorf("failed to subscribe to topic %s: %w", shared.GossipTopic, err)
	}
	er.sub = sub

	go er.listenGossip()

	if err := er.fetchInitialTable(); err != nil {
		logger.Warn("[edge_registry] initial table fetch error", "error", err)
		// Continue running even if initial fetch fails, gossip might populate
	} else {
		logger.Info("[edge_registry] discovered backends from initial fetch", "count", len(er.stats))
	}

	go er.pingLoop()

	return er, nil
}

func (aer *AdmiralEdgeRegistry) listenGossip() {
	defer aer.sub.Cancel()
	for {
		msg, err := aer.sub.Next(aer.ctx)
		if err != nil {
			if aer.ctx.Err() != nil { // Context cancelled
				logger.Info("[edge_registry] gossip listener stopping", "reason", aer.ctx.Err())
				return
			}
			// Also gracefully exit if the subscription is closed, which results in context.Canceled.
			if errors.Is(err, context.Canceled) {
				logger.Info("[edge_registry] gossip listener stopping: subscription closed")
				return
			}
			logger.Error("[edge_registry] error reading from pubsub subscription", "error", err)
			// Potential brief sleep here before retrying or specific error handling.
			// If sub.Next returns an error frequently, it might indicate a deeper issue.
			continue
		}

		if msg.ReceivedFrom == aer.h.ID() {
			continue
		}

		var d Delta
		if err := json.Unmarshal(msg.Data, &d); err != nil {
			logger.Warn("[edge_registry] failed to unmarshal delta", "error", err)
			continue
		}
		aer.mu.Lock()
		switch d.Type {
		case "add":
			d.Peer.Addrs = shared.UniqueAddrs(d.Peer.Addrs)
			if ps, ok := aer.stats[d.Peer.ID]; ok {
				ps.pi.Addrs = shared.UniqueAddrs(append(ps.pi.Addrs, d.Peer.Addrs...))
				logger.Info("[edge_registry] UPDATED peer (addrs added)", "peerID", d.Peer.ID.ShortString(), "addrCount", len(ps.pi.Addrs))
			} else {
				aer.stats[d.Peer.ID] = &peerStat{pi: d.Peer}
				logger.Info("[edge_registry] ADD new peer", "peerID", d.Peer.ID.ShortString(), "addrCount", len(d.Peer.Addrs))
			}
			// Ensure peerstore is updated with any new addresses
			aer.h.Peerstore().AddAddrs(d.Peer.ID, aer.stats[d.Peer.ID].pi.Addrs, peerstore.PermanentAddrTTL)
		case "remove":
			if _, ok := aer.stats[d.Peer.ID]; ok {
				delete(aer.stats, d.Peer.ID)
				if aer.activeBackendPID == d.Peer.ID {
					aer.activeBackendPID = ""
					logger.Warn("[edge_registry] Active backend removed via gossip", "peerID", d.Peer.ID.ShortString())
				}
				if aer.preferredBackendID == d.Peer.ID { // Clear preferred if it was removed
					aer.preferredBackendID = ""
					logger.Warn("[edge_registry] Preferred backend removed via gossip:", "peerID", d.Peer.ID.ShortString())
				}
				logger.Info("[edge_registry] REM peer", "peerID", d.Peer.ID.ShortString(), "remaining", len(aer.stats))
			}
		default:
			logger.Warn("[edge_registry] unknown delta type", "type", d.Type)
		}
		aer.mu.Unlock()
	}
}

func (aer *AdmiralEdgeRegistry) fetchInitialTable() error {
	logger.Info("[edge_registry] fetching initial backend table from relays...")
	stats, err := aer.fetchTableFromRelays(aer.ctx) // Now a method
	if err != nil {
		return err
	}
	aer.mu.Lock()
	aer.stats = stats
	aer.mu.Unlock()
	return nil
}

func (aer *AdmiralEdgeRegistry) fetchTableFromRelays(ctx context.Context) (map[peer.ID]*peerStat, error) {
	fetchedStats := make(map[peer.ID]*peerStat)
	var wg sync.WaitGroup
	var mu sync.Mutex // To protect fetchedStats during concurrent writes

	for _, relay := range aer.relays {
		wg.Add(1)
		go func(r peer.AddrInfo) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, shared.DefaultNetworkTimeout)
			defer cancel()

			if err := aer.h.Connect(cctx, r); err != nil {
				logger.Warn("[edge_registry] connect to relay failed for table fetch", "relayID", r.ID.ShortString(), "error", err)
				return
			}

			s, err := aer.h.NewStream(cctx, r.ID, shared.TableProtocol)
			if err != nil {
				logger.Warn("[edge_registry] table fetch stream failed", "relayID", r.ID.ShortString(), "error", err)
				return
			}
			defer s.Close()

			var list []peer.AddrInfo
			if err := json.NewDecoder(s).Decode(&list); err != nil {
				logger.Warn("[edge_registry] table decode failed", "relayID", r.ID.ShortString(), "error", err)
				return
			}
			mu.Lock()
			for _, pi := range list {
				pi.Addrs = shared.UniqueAddrs(pi.Addrs) // Sanitize addresses first
				if existing, ok := fetchedStats[pi.ID]; ok {
					existing.pi.Addrs = shared.UniqueAddrs(append(existing.pi.Addrs, pi.Addrs...))
				} else {
					fetchedStats[pi.ID] = &peerStat{pi: pi}
				}
				aer.h.Peerstore().AddAddrs(pi.ID, fetchedStats[pi.ID].pi.Addrs, peerstore.PermanentAddrTTL)
			}
			mu.Unlock()
			logger.Info("[edge_registry] fetched entries from relay", "count", len(list), "relayID", r.ID.ShortString())
		}(relay)
	}
	wg.Wait()

	if len(fetchedStats) == 0 && len(aer.relays) > 0 {
		logger.Warn("[edge_registry] no backends found from any relay during table fetch")
		// Not returning an error, as gossip might still provide peers.
	}
	return fetchedStats, nil
}

// This method now directly updates the peer's RTT and failure count.
func (aer *AdmiralEdgeRegistry) performHealthCheck(pid peer.ID) (time.Duration, error) {
	// The context passed to PingPeer should be derived from aer.ctx or be short-lived.
	// EdgePingTimeout is used internally by PingPeer.
	// We use aer.ctx here to ensure the ping operation is cancelled if the registry itself is closing.
	rtt, err := core.PingPeer(aer.ctx, aer.h, pid) // Use the new generic PingPeer
	if err != nil {
		return 0, fmt.Errorf("AdmiralPing to %s failed: %w", pid.ShortString(), err)
	}
	return rtt, nil
}
func (aer *AdmiralEdgeRegistry) pingLoop() {
	ticker := time.NewTicker(shared.EdgePingInterval)
	defer ticker.Stop()
	refreshTableTicker := time.NewTicker(shared.EdgeTableRefreshInterval)
	defer refreshTableTicker.Stop()

	for {
		select {
		case <-aer.ctx.Done():
			logger.Info("[edge_registry] ping loop stopping.")
			return
		case <-refreshTableTicker.C:
			aer.mu.Lock()
			shouldRefresh := len(aer.stats) == 0
			aer.mu.Unlock()
			if shouldRefresh && len(aer.relays) > 0 {
				logger.Info("[edge_registry] no peers known, re-fetching table...")
				if err := aer.fetchInitialTable(); err != nil {
					logger.Error("[edge_registry] table refresh failed", "error", err)
				} else {
					logger.Info("[edge_registry] refreshed table", "peerCount", len(aer.stats))
				}
			}
		case <-ticker.C:
			// prepare a retry tracker
			tried := make(map[peer.ID]struct{})

			// up to MaxPingRetries attempts per tick
			for range shared.MaxPingRetries {
				// pick under lock, but do NOT hold it through the ping
				aer.mu.Lock()
				ps, _ := aer.selectPeerToPing(aer.stats, tried)
				aer.mu.Unlock()
				if ps == nil {
					break
				}
				tried[ps.pi.ID] = struct{}{}

				// perform the actual health check
				rtt, err := aer.performHealthCheck(ps.pi.ID)

				aer.mu.Lock()
				// re-fetch canonical stat in case of concurrent updates
				canonical, exists := aer.stats[ps.pi.ID]
				if exists {
					if err != nil {
						canonical.failures++
						if canonical.failures >= shared.MaxPeerFailures {
							delete(aer.stats, ps.pi.ID)
							if ps.pi.ID == aer.activeBackendPID {
								aer.activeBackendPID = ""
								logger.Warn("[edge_registry] Evicting active backend due to health check failures", "peerID", ps.pi.ID.ShortString())
							}
							if ps.pi.ID == aer.preferredBackendID { // Clear preferred if it fails health checks
								aer.preferredBackendID = ""
								logger.Warn("[edge_registry] Evicting preferred backend due to health check failures", "peerID", ps.pi.ID.ShortString())
							}
							logger.Warn("[edge_registry] removing peer after failures",
								"peerID", ps.pi.ID.ShortString(), "failures", canonical.failures)
						}
					} else {
						canonical.failures = 0
						canonical.lastRTT = rtt
					}
				}
				aer.mu.Unlock()

				if err == nil {
					break // stop retrying on success
				}
			}
		}
	}
}

func (aer *AdmiralEdgeRegistry) selectPeerToPing(
	currentStats map[peer.ID]*peerStat, // Pass snapshot
	tried map[peer.ID]struct{},
) (*peerStat, bool) {
	// This logic is mostly the same as the original selectPeer
	// but operates on the passed-in currentStats snapshot.
	candidates := make([]*peerStat, 0, len(currentStats))
	for _, ps := range currentStats {
		if ps.failures >= shared.MaxPeerFailures {
			continue
		}
		if _, seen := tried[ps.pi.ID]; seen {
			continue
		}
		candidates = append(candidates, ps)
	}
	if len(candidates) == 0 {
		return nil, false
	}

	withRTT := make([]*peerStat, 0, len(candidates))
	noRTT := make([]*peerStat, 0, len(candidates))
	for _, ps := range candidates {
		if ps.lastRTT > 0 {
			withRTT = append(withRTT, ps)
		} else {
			noRTT = append(noRTT, ps)
		}
	}

	// FIX: Prioritize checking peers with no RTT to discover them.
	if len(noRTT) > 0 {
		idx := rand.Intn(len(noRTT))
		return noRTT[idx], true
	}

	// Original logic was here, now moved below.
	if len(withRTT) > 0 {
		sort.Slice(withRTT, func(i, j int) bool {
			return withRTT[i].lastRTT < withRTT[j].lastRTT
		})
		// For health-checking, checking the best peer isn't ideal,
		// but we'll retain this part of the logic since GetBackendStream also uses it.
		// The main bug was the lack of prioritization for unknown peers.
		return withRTT[0], true
	}

	return nil, false // Should not happen if candidates is not empty
}

// GetBackendPeer selects the best available backend peer based on current stats, excluding any peers in the `exclude` map.
// It prioritizes a recently successful 'active' backend if not excluded, and falls back to selecting
// the one with the best RTT from the healthy pool.
func (aer *AdmiralEdgeRegistry) GetBackendPeer(exclude map[peer.ID]struct{}) (peer.AddrInfo, error) {
	aer.mu.Lock()
	defer aer.mu.Unlock()
	if exclude == nil {
		exclude = make(map[peer.ID]struct{})
	}

	// If a preferredBackendID is set, always try to use it if not excluded and healthy.
	if aer.preferredBackendID != "" {
		if _, isExcluded := exclude[aer.preferredBackendID]; !isExcluded {
			if stat, ok := aer.stats[aer.preferredBackendID]; ok && stat.failures < shared.MaxPeerFailures {
				logger.Debug("[edge_registry] GetBackendPeer: using preferred backend", "peerID", aer.preferredBackendID.ShortString())
				aer.activeBackendPID = aer.preferredBackendID // Make it active if it's preferred
				return stat.pi, nil
			} else if ok {
				logger.Warn("[edge_registry] Preferred backend found but unhealthy or excluded", "peerID", aer.preferredBackendID.ShortString(), "failures", stat.failures, "isExcluded", isExcluded)
				// Add preferredBackendID to exclude list for fallback selection
				exclude[aer.preferredBackendID] = struct{}{}
			} else {
				logger.Warn("[edge_registry] Preferred backend not found in registry yet. Skipping for this selection.", "peerID", aer.preferredBackendID.ShortString())
				// Add preferredBackendID to exclude list for fallback selection, so we don't pick it in selectPeerToPing if not yet in stats.
				exclude[aer.preferredBackendID] = struct{}{}
			}
		} else {
			logger.Debug("[edge_registry] Preferred backend explicitly excluded", "peerID", aer.preferredBackendID.ShortString())
		}
	}

	var selectedPeer *peerStat

	// 1. Check if we have an active backend and if it's still valid and not excluded.
	// Only use active if no preferredBackendID is actively being used or preferred is unhealthy/excluded.
	if aer.activeBackendPID != "" {
		if _, isExcluded := exclude[aer.activeBackendPID]; !isExcluded {
			if stat, ok := aer.stats[aer.activeBackendPID]; ok && stat.failures < shared.MaxPeerFailures {
				selectedPeer = stat
				logger.Debug("[edge_registry] GetBackendPeer: reusing active backend", "peerID", aer.activeBackendPID.ShortString())
			}
		}
	}

	// 2. If no candidate from active peer (or preferred peer failed), select a new one from the pool.
	if selectedPeer == nil {
		// Pass the `exclude` map which now might contain the preferredBackendID if it was unhealthy/excluded.
		ps, ok := aer.selectPeerToPing(aer.stats, exclude)
		if !ok {
			return peer.AddrInfo{}, errors.New("shared.EdgeRegistry: no healthy backends available to select")
		}
		selectedPeer = ps
		logger.Debug("[edge_registry] GetBackendPeer: selected new candidate", "peerID", selectedPeer.pi.ID.ShortString(), "rtt", selectedPeer.lastRTT)
	}

	aer.activeBackendPID = selectedPeer.pi.ID // Ensure activeBackendPID is updated
	return selectedPeer.pi, nil
}

// GetBackendStream attempts to open a stream to a healthy backend peer for the given protocol.
// It will try multiple backends if initial attempts fail, until it succeeds or runs out of healthy peers.
func (aer *AdmiralEdgeRegistry) GetBackendStream(ctx context.Context, proto protocol.ID) (network.Stream, error) {
	tried := make(map[peer.ID]struct{})
	var lastErr error

	for {
		// 1. Select a backend peer to try, excluding ones we've already tried.
		targetPeerInfo, err := aer.GetBackendPeer(tried)
		if err != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("no healthy backends available after multiple attempts; last error: %w", lastErr)
			}
			return nil, err // No peers available at all
		}

		// Mark this peer as tried for this session
		tried[targetPeerInfo.ID] = struct{}{}

		// 2. Attempt to open a stream.
		sCtx, cancel := context.WithTimeout(ctx, shared.DefaultNetworkTimeout)

		logger.Debug("[edge_registry] attempting to open stream to backend", "peerID", targetPeerInfo.ID.ShortString(), "protocol", proto)
		stream, err := aer.h.NewStream(sCtx, targetPeerInfo.ID, proto)
		cancel() // Release resources from WithTimeout context

		if err == nil {
			// Success! Set this as the new active backend and return the stream.
			aer.mu.Lock()
			aer.activeBackendPID = targetPeerInfo.ID
			// Also reset failure count on success, though ping loop also does this.
			if stat, ok := aer.stats[targetPeerInfo.ID]; ok {
				stat.failures = 0
			}
			aer.mu.Unlock()
			logger.Debug("[edge_registry] successfully opened stream to backend", "peerID", targetPeerInfo.ID.ShortString(), "protocol", proto)
			return stream, nil
		}

		// Failure case
		lastErr = err
		logger.Error("[edge_registry] failed to open stream to backend", "peerID", targetPeerInfo.ID.ShortString(), "protocol", proto, "error", err)

		// On failure, mark the peer and clear it as active so we select a new one next time.
		aer.mu.Lock()
		if stat, exists := aer.stats[targetPeerInfo.ID]; exists {
			stat.failures++
			logger.Warn("[edge_registry] marked peer as failed", "peerID", stat.pi.ID.ShortString(), "failures", stat.failures, "max", shared.MaxPeerFailures)
			if stat.failures >= shared.MaxPeerFailures {
				delete(aer.stats, stat.pi.ID)
				logger.Warn("[edge_registry] Evicting backend due to connection failures", "peerID", stat.pi.ID.ShortString())
				if stat.pi.ID == aer.preferredBackendID { // Clear preferred if it fails connection attempts
					aer.preferredBackendID = ""
					logger.Warn("[edge_registry] Evicting preferred backend due to connection failures", "peerID", stat.pi.ID.ShortString())
				}
			}
		}
		// If the failed peer was our active one, clear it.
		if aer.activeBackendPID == targetPeerInfo.ID {
			aer.activeBackendPID = ""
			logger.Info("[edge_registry] cleared failed backend as active.", "peerID", targetPeerInfo.ID.ShortString())
		}
		aer.mu.Unlock()

		// Loop will continue to try the next available peer.
	}
}

func (aer *AdmiralEdgeRegistry) Close() {
	logger.Info("[edge_registry] closing...")
	// First, close the pubsub resources. This allows listenGossip to stop gracefully.
	if aer.topic != nil {
		if err := aer.topic.Close(); err != nil { // Close the topic
			// This can still fail with "context canceled" if the parent context was
			// independently canceled. This is not a critical error during shutdown.
			if !errors.Is(err, context.Canceled) {
				logger.Error("[edge_registry] error closing topic", "error", err)
			}
		}
	}
	if aer.sub != nil {
		aer.sub.Cancel() // Ensure subscription is cancelled
	}

	// Now, cancel the context to stop other background goroutines like pingLoop.
	aer.cancel()
	// ps (GossipSub) will be cleaned up by the host or its context
}
