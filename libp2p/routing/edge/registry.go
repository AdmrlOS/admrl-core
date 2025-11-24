package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-core/api/core"
	"github.com/qdynamicsco/admrl-core/libp2p/relay"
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
	relayMgr           *relay.Manager
	activeBackendPID   peer.ID // The ID of the currently preferred backend, to keep connection warm.
	preferredBackendID peer.ID // New field for development override

	// Online status management
	online bool

	initialFetchDone chan struct{}
	initialFetchOnce sync.Once
}

// NewAdmiralEdgeRegistry now accepts an optional preferredBackendID.
func NewAdmiralEdgeRegistry(ctx context.Context, h host.Host, relayMgr *relay.Manager, preferredBackendID string, pubsubOptions ...pubsub.Option) (*AdmiralEdgeRegistry, error) {
	if relayMgr == nil {
		return nil, errors.New("shared.EdgeRegistry: relay manager is required")
	}
	ectx, cancel := context.WithCancel(ctx)
	er := &AdmiralEdgeRegistry{
		ctx:              ectx,
		cancel:           cancel,
		h:                h,
		stats:            make(map[peer.ID]*peerStat),
		relayMgr:         relayMgr,
		activeBackendPID: "",
		online:           false, // Assume offline by default
		initialFetchDone: make(chan struct{}),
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

	// Do not start background loops here. Defer to Start().
	return er, nil
}

// Start kicks off the background processes for the registry.
func (aer *AdmiralEdgeRegistry) Start() {
	topic, err := aer.ps.Join(shared.GossipTopic)
	if err != nil {
		logger.Error("[edge_registry] failed to join gossip topic, not starting background tasks", "error", err)
		// Close the initial fetch channel to unblock any waiters, signaling failure.
		aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })
		return
	}
	aer.topic = topic

	sub, err := topic.Subscribe()
	if err != nil {
		logger.Error("[edge_registry] failed to subscribe to topic, not starting background tasks", "error", err)
		aer.topic.Close()
		aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })
		return
	}
	aer.sub = sub

	go aer.listenGossip()
	go aer.pingLoop()
}

// SetOnline sets the registry's connectivity state and triggers relevant actions.
func (aer *AdmiralEdgeRegistry) SetOnline(newStatus bool) {
	aer.mu.Lock()
	if aer.online == newStatus {
		aer.mu.Unlock()
		return
	}

	aer.online = newStatus
	logger.Info("[edge_registry] Online status set externally", "online", newStatus)

	if !newStatus {
		// Going offline. Clear known backends.
		aer.stats = make(map[peer.ID]*peerStat)
		aer.activeBackendPID = ""
		// Unblock any waiters. They will get an "offline" error or find an empty table.
		aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })
	} else {
		// Coming back online. Reset for a new fetch.
		aer.initialFetchDone = make(chan struct{})
		aer.initialFetchOnce = sync.Once{}
		go aer.initialFetchRoutine()
	}
	aer.mu.Unlock()
}

func (aer *AdmiralEdgeRegistry) initialFetchRoutine() {
	// This function ensures the initial fetch happens once and signals when done.
	defer aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })

	if err := aer.fetchInitialTable(); err != nil {
		logger.Warn("[edge_registry] initial table fetch error", "error", err)
		// even on error, we unblock waiters. they will find an empty table.
	} else {
		aer.mu.Lock()
		count := len(aer.stats)
		aer.mu.Unlock()
		logger.Info("[edge_registry] discovered backends from initial fetch", "count", count)
	}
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

		aer.mu.Lock()
		isOnline := aer.online
		aer.mu.Unlock()
		if !isOnline {
			continue // Drop gossip messages while offline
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
	logger.Info("[edge_registry] waiting for active relays to fetch initial backend table...")

	// Wait for the relay manager to find at least one relay.
	// This makes startup more robust, especially after network disconnections.
	ctx, cancel := context.WithTimeout(aer.ctx, 1*time.Minute)
	defer cancel()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		// Check if we have active relays.
		if len(aer.relayMgr.GetActive()) > 0 {
			break
		}
		// If not, wait for the manager to signal an update or for timeout.
		select {
		case <-aer.relayMgr.ActivesModified():
			// Relay manager signaled an update, re-check the loop condition.
			continue
		case <-ticker.C:
			// Polling check
			continue
		case <-ctx.Done():
			// If we time out, it's not a fatal error, as gossip may still
			// provide backends. But we should log it.
			return fmt.Errorf("timed out waiting for active relays: %w", ctx.Err())
		case <-aer.ctx.Done():
			// If the registry itself is shutting down, stop trying.
			return aer.ctx.Err()
		}
	}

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

	activeRelays := aer.relayMgr.GetActive()

	for _, relay := range activeRelays {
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

	if len(fetchedStats) == 0 && len(activeRelays) > 0 {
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
			isOnline := aer.online
			aer.mu.Unlock()
			if isOnline && shouldRefresh && len(aer.relayMgr.GetActive()) > 0 {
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
				if !aer.online {
					aer.mu.Unlock()
					break // Stop pinging if we are offline
				}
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

							// If we just evicted the last known backend, trigger a refresh immediately.
							if len(aer.stats) == 0 {
								logger.Info("[edge_registry] Last known backend evicted by ping loop. Triggering immediate table refresh.")
								go func() {
									if err := aer.fetchInitialTable(); err != nil {
										logger.Error("[edge_registry] Immediate table refresh from ping loop failed", "error", err)
									} else {
										aer.mu.Lock()
										count := len(aer.stats)
										aer.mu.Unlock()
										logger.Info("[edge_registry] Immediate table refresh from ping loop completed", "new_backend_count", count)
									}
								}()
							}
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
	aer.mu.Lock()
	isOnline := aer.online
	fetchDoneCh := aer.initialFetchDone
	aer.mu.Unlock()

	if !isOnline {
		return nil, errors.New("edge node is offline")
	}

	// Wait for the initial fetch to have completed before we attempt to find a peer.
	select {
	case <-fetchDoneCh:
		// initial fetch is done, proceed.
	case <-ctx.Done():
		return nil, ctx.Err()
	}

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

		// --- Catch GOAWAY and Evict Immediately ---
		// Check common variations of the GOAWAY error string from Yamux/QUIC
		errStr := strings.ToLower(err.Error())
		if strings.Contains(errStr, "go away") || strings.Contains(errStr, "goaway") || strings.Contains(errStr, "connection reset") {
			logger.Warn("[edge_registry] Received fatal transport error (GOAWAY/RESET), forcing immediate eviction",
				"peerID", targetPeerInfo.ID.ShortString(), "error", err)

			aer.mu.Lock()
			// Force max failures to ensure immediate removal
			if stat, exists := aer.stats[targetPeerInfo.ID]; exists {
				stat.failures = shared.MaxPeerFailures + 1
			}
			// Explicitly close the connection on our side to clean up state
			aer.h.Network().ClosePeer(targetPeerInfo.ID)
			aer.mu.Unlock()
		}

		// Failure case
		lastErr = err
		logger.Error("[edge_registry] failed to open stream to backend", "peerID", targetPeerInfo.ID.ShortString(), "protocol", proto, "error", err)

		// On failure, increment the failure counter for the peer and clear it as active so we select a new one next time.
		aer.mu.Lock()
		if stat, exists := aer.stats[targetPeerInfo.ID]; exists {
			stat.failures++ // Increment failure count instead of deleting immediately.
			logger.Warn("[edge_registry] Backend stream connection failed, incrementing failure count", "peerID", targetPeerInfo.ID.ShortString(), "failures", stat.failures)

			if stat.failures >= shared.MaxPeerFailures {
				delete(aer.stats, targetPeerInfo.ID)
				logger.Warn("[edge_registry] Evicting backend after reaching max failures", "peerID", targetPeerInfo.ID.ShortString())

				if stat.pi.ID == aer.preferredBackendID { // Clear preferred if it fails connection attempts
					aer.preferredBackendID = ""
					logger.Warn("[edge_registry] Evicting preferred backend due to connection failures", "peerID", stat.pi.ID.ShortString())
				}

				// If we just evicted the last known backend, trigger a refresh immediately.
				if len(aer.stats) == 0 {
					logger.Info("[edge_registry] All known backends have been evicted. Triggering immediate table refresh.")
					go func() {
						// We run this in a goroutine to not block the current request.
						// The current request will fail, but the next one should succeed.
						if err := aer.fetchInitialTable(); err != nil {
							logger.Error("[edge_registry] Immediate table refresh failed", "error", err)
						} else {
							aer.mu.Lock()
							count := len(aer.stats)
							aer.mu.Unlock()
							logger.Info("[edge_registry] Immediate table refresh completed", "new_backend_count", count)
						}
					}()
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
