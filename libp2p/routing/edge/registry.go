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
	pi            peer.AddrInfo
	failures      int
	lastRTT       time.Duration
	lastCheckTime time.Time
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
	activeBackendPID   peer.ID
	preferredBackendID peer.ID

	// Online status management
	online               bool
	lastOnlineTransition time.Time

	initialFetchDone chan struct{}
	initialFetchOnce sync.Once

	// Recovery tracking
	recoveryInProgress bool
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
		online:           false,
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

	return er, nil
}

// Start kicks off the background processes for the registry.
func (aer *AdmiralEdgeRegistry) Start() {
	topic, err := aer.ps.Join(shared.GossipTopic)
	if err != nil {
		logger.Error("[edge_registry] failed to join gossip topic, not starting background tasks", "error", err)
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
	wasOnline := aer.online
	if wasOnline == newStatus {
		aer.mu.Unlock()
		return
	}

	aer.online = newStatus
	aer.lastOnlineTransition = time.Now()
	logger.Info("[edge_registry] Online status changed", "online", newStatus, "wasOnline", wasOnline)

	if !newStatus {
		// === GOING OFFLINE ===
		// Clear all state - it's stale now
		logger.Info("[edge_registry] Going offline - clearing all backend state", "backendCount", len(aer.stats))
		aer.stats = make(map[peer.ID]*peerStat)
		aer.activeBackendPID = ""
		aer.recoveryInProgress = false

		// Unblock any waiters
		aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })
		aer.mu.Unlock()
	} else {
		// === COMING ONLINE ===
		// Reset for a new fetch
		aer.initialFetchDone = make(chan struct{})
		aer.initialFetchOnce = sync.Once{}
		aer.recoveryInProgress = true
		aer.mu.Unlock()

		logger.Info("[edge_registry] Coming online - starting recovery")
		go aer.aggressiveRecovery()
	}
}

// aggressiveRecovery attempts to fetch the backend table multiple times with increasing delays
func (aer *AdmiralEdgeRegistry) aggressiveRecovery() {
	const (
		maxAttempts   = 5
		initialDelay  = 1 * time.Second
		maxDelay      = 10 * time.Second
		relayWaitTime = 15 * time.Second // Max time to wait for relays
		fetchTimeout  = 20 * time.Second
	)

	// First, wait for at least one relay to become active
	logger.Info("[edge_registry] Recovery: waiting for relay manager to have active relays...")

	relayWaitCtx, relayWaitCancel := context.WithTimeout(aer.ctx, relayWaitTime)
	defer relayWaitCancel()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	relayFound := false
	for !relayFound {
		select {
		case <-aer.ctx.Done():
			aer.finishRecovery(false)
			return
		case <-relayWaitCtx.Done():
			logger.Warn("[edge_registry] Recovery: timed out waiting for relays")
			// Continue anyway - gossip might help
			relayFound = true
		case <-aer.relayMgr.ActivesModified():
			if len(aer.relayMgr.GetActive()) > 0 {
				relayFound = true
				logger.Info("[edge_registry] Recovery: relay manager has active relays")
			}
		case <-ticker.C:
			if len(aer.relayMgr.GetActive()) > 0 {
				relayFound = true
				logger.Info("[edge_registry] Recovery: relay manager has active relays (poll)")
			}
		}
	}

	// Now attempt to fetch the backend table
	delay := initialDelay
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		aer.mu.Lock()
		if !aer.online {
			aer.recoveryInProgress = false
			aer.mu.Unlock()
			logger.Info("[edge_registry] Recovery aborted - went offline")
			return
		}
		aer.mu.Unlock()

		logger.Info("[edge_registry] Recovery: fetching backend table", "attempt", attempt)

		fetchCtx, fetchCancel := context.WithTimeout(aer.ctx, fetchTimeout)
		stats, err := aer.fetchTableFromRelays(fetchCtx)
		fetchCancel()

		if err == nil && len(stats) > 0 {
			aer.mu.Lock()
			aer.stats = stats
			backendCount := len(stats)
			aer.mu.Unlock()

			logger.Info("[edge_registry] Recovery: successfully fetched backends", "count", backendCount)
			aer.finishRecovery(true)
			return
		}

		if err != nil {
			logger.Warn("[edge_registry] Recovery: fetch failed", "attempt", attempt, "error", err)
		} else {
			logger.Warn("[edge_registry] Recovery: fetch returned empty table", "attempt", attempt)
		}

		// Exponential backoff
		select {
		case <-aer.ctx.Done():
			aer.finishRecovery(false)
			return
		case <-time.After(delay):
		}
		delay = time.Duration(float64(delay) * 1.5)
		if delay > maxDelay {
			delay = maxDelay
		}
	}

	logger.Warn("[edge_registry] Recovery: failed after max attempts, will rely on gossip")
	aer.finishRecovery(false)
}

func (aer *AdmiralEdgeRegistry) finishRecovery(success bool) {
	aer.mu.Lock()
	aer.recoveryInProgress = false
	aer.mu.Unlock()

	// Always close the channel to unblock waiters
	aer.initialFetchOnce.Do(func() { close(aer.initialFetchDone) })

	if success {
		logger.Info("[edge_registry] Recovery completed successfully")
	} else {
		logger.Warn("[edge_registry] Recovery completed with failures - gossip will supplement")
	}
}

func (aer *AdmiralEdgeRegistry) listenGossip() {
	defer aer.sub.Cancel()
	for {
		msg, err := aer.sub.Next(aer.ctx)
		if err != nil {
			if aer.ctx.Err() != nil || errors.Is(err, context.Canceled) {
				logger.Info("[edge_registry] gossip listener stopping")
				return
			}
			logger.Error("[edge_registry] error reading from pubsub subscription", "error", err)
			continue
		}

		aer.mu.Lock()
		isOnline := aer.online
		aer.mu.Unlock()
		if !isOnline {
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
				aer.stats[d.Peer.ID] = &peerStat{pi: d.Peer, lastCheckTime: time.Now()}
				logger.Info("[edge_registry] ADD new peer via gossip", "peerID", d.Peer.ID.ShortString(), "addrCount", len(d.Peer.Addrs))
			}
			aer.h.Peerstore().AddAddrs(d.Peer.ID, aer.stats[d.Peer.ID].pi.Addrs, peerstore.PermanentAddrTTL)
		case "remove":
			if _, ok := aer.stats[d.Peer.ID]; ok {
				delete(aer.stats, d.Peer.ID)
				if aer.activeBackendPID == d.Peer.ID {
					aer.activeBackendPID = ""
					logger.Warn("[edge_registry] Active backend removed via gossip", "peerID", d.Peer.ID.ShortString())
				}
				if aer.preferredBackendID == d.Peer.ID {
					aer.preferredBackendID = ""
					logger.Warn("[edge_registry] Preferred backend removed via gossip", "peerID", d.Peer.ID.ShortString())
				}
				logger.Info("[edge_registry] REM peer via gossip", "peerID", d.Peer.ID.ShortString(), "remaining", len(aer.stats))
			}
		default:
			logger.Warn("[edge_registry] unknown delta type", "type", d.Type)
		}
		aer.mu.Unlock()
	}
}

func (aer *AdmiralEdgeRegistry) fetchInitialTable() error {
	logger.Info("[edge_registry] waiting for active relays to fetch initial backend table...")

	ctx, cancel := context.WithTimeout(aer.ctx, 30*time.Second) // Reduced from 1 minute
	defer cancel()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		if len(aer.relayMgr.GetActive()) > 0 {
			break
		}
		select {
		case <-aer.relayMgr.ActivesModified():
			continue
		case <-ticker.C:
			continue
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for active relays: %w", ctx.Err())
		case <-aer.ctx.Done():
			return aer.ctx.Err()
		}
	}

	logger.Info("[edge_registry] fetching initial backend table from relays...")
	stats, err := aer.fetchTableFromRelays(aer.ctx)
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
	var mu sync.Mutex

	activeRelays := aer.relayMgr.GetActive()
	if len(activeRelays) == 0 {
		return fetchedStats, errors.New("no active relays available")
	}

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
				pi.Addrs = shared.UniqueAddrs(pi.Addrs)
				if existing, ok := fetchedStats[pi.ID]; ok {
					existing.pi.Addrs = shared.UniqueAddrs(append(existing.pi.Addrs, pi.Addrs...))
				} else {
					fetchedStats[pi.ID] = &peerStat{pi: pi, lastCheckTime: time.Now()}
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
	}
	return fetchedStats, nil
}

func (aer *AdmiralEdgeRegistry) performHealthCheck(pid peer.ID) (time.Duration, error) {
	rtt, err := core.PingPeer(aer.ctx, aer.h, pid)
	if err != nil {
		return 0, fmt.Errorf("AdmiralPing to %s failed: %w", pid.ShortString(), err)
	}
	return rtt, nil
}

func (aer *AdmiralEdgeRegistry) pingLoop() {
	ticker := time.NewTicker(shared.EdgePingInterval)
	defer ticker.Stop()

	// Faster refresh ticker during recovery or when empty
	fastRefreshTicker := time.NewTicker(10 * time.Second)
	defer fastRefreshTicker.Stop()

	for {
		select {
		case <-aer.ctx.Done():
			logger.Info("[edge_registry] ping loop stopping.")
			return

		case <-fastRefreshTicker.C:
			aer.mu.Lock()
			shouldRefresh := (len(aer.stats) == 0 || aer.recoveryInProgress) && aer.online
			aer.mu.Unlock()

			if shouldRefresh && len(aer.relayMgr.GetActive()) > 0 {
				logger.Info("[edge_registry] fast refresh: attempting to fetch backends...")
				stats, err := aer.fetchTableFromRelays(aer.ctx)
				if err == nil && len(stats) > 0 {
					aer.mu.Lock()
					// Merge, don't replace (in case gossip added some)
					for pid, stat := range stats {
						if _, exists := aer.stats[pid]; !exists {
							aer.stats[pid] = stat
						}
					}
					aer.mu.Unlock()
					logger.Info("[edge_registry] fast refresh: got backends", "count", len(stats))
				}
			}

		case <-ticker.C:
			aer.mu.Lock()
			isOnline := aer.online
			aer.mu.Unlock()

			if !isOnline {
				continue
			}

			tried := make(map[peer.ID]struct{})

			for range shared.MaxPingRetries {
				aer.mu.Lock()
				if !aer.online {
					aer.mu.Unlock()
					break
				}
				ps, _ := aer.selectPeerToPing(aer.stats, tried)
				aer.mu.Unlock()

				if ps == nil {
					break
				}
				tried[ps.pi.ID] = struct{}{}

				rtt, err := aer.performHealthCheck(ps.pi.ID)

				aer.mu.Lock()
				canonical, exists := aer.stats[ps.pi.ID]
				if exists {
					canonical.lastCheckTime = time.Now()
					if err != nil {
						canonical.failures++
						if canonical.failures >= shared.MaxPeerFailures {
							delete(aer.stats, ps.pi.ID)
							if ps.pi.ID == aer.activeBackendPID {
								aer.activeBackendPID = ""
								logger.Warn("[edge_registry] Evicting active backend due to health check failures", "peerID", ps.pi.ID.ShortString())
							}
							if ps.pi.ID == aer.preferredBackendID {
								aer.preferredBackendID = ""
								logger.Warn("[edge_registry] Evicting preferred backend due to health check failures", "peerID", ps.pi.ID.ShortString())
							}
							logger.Warn("[edge_registry] removing peer after failures", "peerID", ps.pi.ID.ShortString(), "failures", canonical.failures)

							if len(aer.stats) == 0 {
								logger.Info("[edge_registry] Last known backend evicted. Triggering immediate refresh.")
								go aer.triggerImmediateRefresh()
							}
						}
					} else {
						canonical.failures = 0
						canonical.lastRTT = rtt
					}
				}
				aer.mu.Unlock()

				if err == nil {
					break
				}
			}
		}
	}
}

func (aer *AdmiralEdgeRegistry) triggerImmediateRefresh() {
	if len(aer.relayMgr.GetActive()) == 0 {
		logger.Warn("[edge_registry] Cannot refresh - no active relays")
		return
	}

	stats, err := aer.fetchTableFromRelays(aer.ctx)
	if err != nil {
		logger.Error("[edge_registry] Immediate refresh failed", "error", err)
		return
	}

	aer.mu.Lock()
	for pid, stat := range stats {
		if _, exists := aer.stats[pid]; !exists {
			aer.stats[pid] = stat
		}
	}
	count := len(aer.stats)
	aer.mu.Unlock()

	logger.Info("[edge_registry] Immediate refresh completed", "backendCount", count)
}

func (aer *AdmiralEdgeRegistry) selectPeerToPing(currentStats map[peer.ID]*peerStat, tried map[peer.ID]struct{}) (*peerStat, bool) {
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

	// Prioritize peers that haven't been checked recently
	withRTT := make([]*peerStat, 0, len(candidates))
	noRTT := make([]*peerStat, 0, len(candidates))
	for _, ps := range candidates {
		if ps.lastRTT > 0 {
			withRTT = append(withRTT, ps)
		} else {
			noRTT = append(noRTT, ps)
		}
	}

	// Prioritize unknown peers
	if len(noRTT) > 0 {
		idx := rand.Intn(len(noRTT))
		return noRTT[idx], true
	}

	if len(withRTT) > 0 {
		sort.Slice(withRTT, func(i, j int) bool {
			return withRTT[i].lastRTT < withRTT[j].lastRTT
		})
		return withRTT[0], true
	}

	return nil, false
}

// GetBackendPeer selects the best available backend peer.
func (aer *AdmiralEdgeRegistry) GetBackendPeer(exclude map[peer.ID]struct{}) (peer.AddrInfo, error) {
	aer.mu.Lock()
	defer aer.mu.Unlock()

	if exclude == nil {
		exclude = make(map[peer.ID]struct{})
	}

	// Check preferred backend first
	if aer.preferredBackendID != "" {
		if _, isExcluded := exclude[aer.preferredBackendID]; !isExcluded {
			if stat, ok := aer.stats[aer.preferredBackendID]; ok && stat.failures < shared.MaxPeerFailures {
				logger.Debug("[edge_registry] GetBackendPeer: using preferred backend", "peerID", aer.preferredBackendID.ShortString())
				aer.activeBackendPID = aer.preferredBackendID
				return stat.pi, nil
			} else if ok {
				logger.Warn("[edge_registry] Preferred backend unhealthy", "peerID", aer.preferredBackendID.ShortString(), "failures", stat.failures)
				exclude[aer.preferredBackendID] = struct{}{}
			} else {
				logger.Warn("[edge_registry] Preferred backend not found in registry", "peerID", aer.preferredBackendID.ShortString())
				exclude[aer.preferredBackendID] = struct{}{}
			}
		}
	}

	var selectedPeer *peerStat

	// Check current active backend
	if aer.activeBackendPID != "" {
		if _, isExcluded := exclude[aer.activeBackendPID]; !isExcluded {
			if stat, ok := aer.stats[aer.activeBackendPID]; ok && stat.failures < shared.MaxPeerFailures {
				selectedPeer = stat
				logger.Debug("[edge_registry] GetBackendPeer: reusing active backend", "peerID", aer.activeBackendPID.ShortString())
			}
		}
	}

	// Select new peer if needed
	if selectedPeer == nil {
		ps, ok := aer.selectPeerToPing(aer.stats, exclude)
		if !ok {
			return peer.AddrInfo{}, errors.New("shared.EdgeRegistry: no healthy backends available")
		}
		selectedPeer = ps
		logger.Debug("[edge_registry] GetBackendPeer: selected new candidate", "peerID", selectedPeer.pi.ID.ShortString(), "rtt", selectedPeer.lastRTT)
	}

	aer.activeBackendPID = selectedPeer.pi.ID
	return selectedPeer.pi, nil
}

// GetBackendStream attempts to open a stream to a healthy backend peer.
func (aer *AdmiralEdgeRegistry) GetBackendStream(ctx context.Context, proto protocol.ID) (network.Stream, error) {
	aer.mu.Lock()
	isOnline := aer.online
	fetchDoneCh := aer.initialFetchDone
	hasData := len(aer.stats) > 0
	aer.mu.Unlock()

	if !isOnline {
		return nil, errors.New("edge node is offline")
	}

	// FIX: Only wait if we have NO data
	if !hasData {
		select {
		case <-fetchDoneCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(30 * time.Second):
			logger.Warn("[edge_registry] Timed out waiting for initial fetch, proceeding anyway")
		}
	}

	tried := make(map[peer.ID]struct{})
	var lastErr error
	const maxAttempts = 5

	for attempt := 0; attempt < maxAttempts; attempt++ {
		targetPeerInfo, err := aer.GetBackendPeer(tried)
		if err != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("no healthy backends after %d attempts; last error: %w", attempt, lastErr)
			}
			return nil, err
		}

		tried[targetPeerInfo.ID] = struct{}{}

		sCtx, cancel := context.WithTimeout(ctx, shared.DefaultNetworkTimeout)
		logger.Debug("[edge_registry] attempting stream to backend", "peerID", targetPeerInfo.ID.ShortString(), "protocol", proto, "attempt", attempt+1)
		stream, err := aer.h.NewStream(sCtx, targetPeerInfo.ID, proto)
		cancel()

		if err == nil {
			aer.mu.Lock()
			aer.activeBackendPID = targetPeerInfo.ID
			if stat, ok := aer.stats[targetPeerInfo.ID]; ok {
				stat.failures = 0
			}
			aer.mu.Unlock()
			logger.Debug("[edge_registry] successfully opened stream", "peerID", targetPeerInfo.ID.ShortString())
			return stream, nil
		}

		// Handle fatal errors
		errStr := strings.ToLower(err.Error())
		isFatal := strings.Contains(errStr, "go away") ||
			strings.Contains(errStr, "goaway") ||
			strings.Contains(errStr, "connection reset") ||
			strings.Contains(errStr, "no reservation")

		if isFatal {
			logger.Warn("[edge_registry] Fatal transport error, forcing eviction", "peerID", targetPeerInfo.ID.ShortString(), "error", err)
			aer.mu.Lock()
			if stat, exists := aer.stats[targetPeerInfo.ID]; exists {
				stat.failures = shared.MaxPeerFailures + 1
			}
			aer.h.Network().ClosePeer(targetPeerInfo.ID)
			aer.mu.Unlock()
		}

		lastErr = err
		logger.Error("[edge_registry] failed to open stream", "peerID", targetPeerInfo.ID.ShortString(), "error", err, "attempt", attempt+1)

		aer.mu.Lock()
		if stat, exists := aer.stats[targetPeerInfo.ID]; exists {
			stat.failures++
			if stat.failures >= shared.MaxPeerFailures {
				delete(aer.stats, targetPeerInfo.ID)
				logger.Warn("[edge_registry] Evicting backend after max failures", "peerID", targetPeerInfo.ID.ShortString())

				if targetPeerInfo.ID == aer.preferredBackendID {
					aer.preferredBackendID = ""
				}

				if len(aer.stats) == 0 {
					go aer.triggerImmediateRefresh()
				}
			}
		}

		if aer.activeBackendPID == targetPeerInfo.ID {
			aer.activeBackendPID = ""
		}
		aer.mu.Unlock()
	}

	return nil, fmt.Errorf("failed to connect to any backend after %d attempts; last error: %w", maxAttempts, lastErr)
}

func (aer *AdmiralEdgeRegistry) Close() {
	logger.Info("[edge_registry] closing...")
	if aer.topic != nil {
		if err := aer.topic.Close(); err != nil {
			if !errors.Is(err, context.Canceled) {
				logger.Error("[edge_registry] error closing topic", "error", err)
			}
		}
	}
	if aer.sub != nil {
		aer.sub.Cancel()
	}
	aer.cancel()
}
