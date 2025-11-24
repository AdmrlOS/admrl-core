package relay

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-core/api/core"
	"github.com/qdynamicsco/admrl-core/logger"
	"github.com/qdynamicsco/admrl-core/shared"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
)

// Config configures the Relay Manager behavior.
type Config struct {
	Host                   host.Host
	Target                 int
	IsEdge                 bool // If true, enables advanced selection logic.
	PingTimeout            time.Duration
	ConnectTimeout         time.Duration
	ReserveTimeout         time.Duration
	CheckInterval          time.Duration
	ReservationRefreshLead time.Duration
}

// RelayStats provides an overview of the manager's state.
type RelayStats struct {
	ActiveConnections int
	TargetReached     bool
	TargetCount       int
	KnownCandidates   int // Number of relays in the pool (potential candidates)
	ActiveRelays      []peer.AddrInfo
}

// relayState holds runtime info.
type relayState struct {
	AddrInfo    peer.AddrInfo
	Reservation *circuit.Reservation
	Connected   bool
	LastPing    time.Duration
	ExpiresAt   time.Time
	// -- Edge selection fields --
	rttHistory []time.Duration
	rttStdDev  float64 // Std dev in microseconds
	score      float64
}

// Manager keeps a pool of relays, measures them and maintains N best.
type Manager struct {
	cfg             Config
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	mu              sync.Mutex
	pool            map[peer.ID]peer.AddrInfo
	actives         map[peer.ID]*relayState
	activesModified chan struct{}
	probeTicker     *time.Ticker
	online          bool
}

// Ensure Manager implements network.Notifiee to catch disconnects explicitly
var _ network.Notifiee = (*Manager)(nil)

// NewManager constructs a Manager. initialRelays may be empty.
func NewManager(ctx context.Context, cfg Config, initial []peer.AddrInfo) (*Manager, error) {
	if cfg.Host == nil {
		return nil, fmt.Errorf("host required")
	}
	if cfg.Target <= 0 {
		cfg.Target = 1
	}
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = shared.DefaultRelayPingTimeout
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = shared.DefaultRelayConnectTimeout
	}
	if cfg.ReserveTimeout == 0 {
		cfg.ReserveTimeout = shared.DefaultRelayReserveTimeout
	}
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = shared.DefaultRelayCheckInterval
	}
	if cfg.ReservationRefreshLead == 0 {
		cfg.ReservationRefreshLead = shared.DefaultRelayReservationRefreshLead
	}

	mctx, cancel := context.WithCancel(ctx)
	rm := &Manager{
		cfg:             cfg,
		ctx:             mctx,
		cancel:          cancel,
		pool:            make(map[peer.ID]peer.AddrInfo),
		actives:         make(map[peer.ID]*relayState),
		activesModified: make(chan struct{}, 1),
		online:          false,
	}

	// Register as a Notifiee to handle disconnects immediately
	rm.cfg.Host.Network().Notify(rm)

	if cfg.IsEdge {
		// For edges, we use a separate ticker to probe candidates
		rm.probeTicker = time.NewTicker(shared.EdgeRelayProbeInterval)
	}

	// seed pool + peerstore
	for _, pi := range initial {
		if len(pi.Addrs) > 0 && pi.ID != "" {
			rm.pool[pi.ID] = pi
			rm.cfg.Host.Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)
		}
	}
	return rm, nil
}

// ActivesModified returns a channel that is sent on after the active relay list is potentially updated.
func (rm *Manager) ActivesModified() <-chan struct{} {
	return rm.activesModified
}

// SetOnline sets the manager's connectivity state and triggers relevant actions.
func (rm *Manager) SetOnline(newStatus bool) {
	rm.mu.Lock()
	if rm.online == newStatus {
		rm.mu.Unlock()
		return
	}
	rm.online = newStatus
	logger.Info("[RelayManager] Online status set externally", "online", newStatus)

	if !newStatus {
		// Going offline. Disconnect from active relays to save resources.
		peersToClose := make([]peer.ID, 0, len(rm.actives))
		for pid := range rm.actives {
			peersToClose = append(peersToClose, pid)
		}
		rm.actives = make(map[peer.ID]*relayState) // Clear the map under lock
		rm.mu.Unlock()

		// Disconnect outside the lock
		for _, pid := range peersToClose {
			if err := rm.cfg.Host.Network().ClosePeer(pid); err != nil {
				logger.Error("[RelayManager] Error closing connection to relay on going offline", "peerID", pid.ShortString(), "error", err)
			}
		}
		// Signal modification after clearing
		select {
		case rm.activesModified <- struct{}{}:
		default:
		}
	} else {
		rm.mu.Unlock()
		// Coming back online. Trigger an immediate check.
		if rm.cfg.IsEdge {
			logger.Info("[RelayManager] Now online. Probing for relays.")
			go rm.probeAndReplace()
		} else {
			logger.Info("[RelayManager] Now online. Maintaining relays.")
			rm.maintain()
		}
	}
}

// AddRelays adds new relay candidates at runtime.
func (rm *Manager) AddRelays(relays ...peer.AddrInfo) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	for _, pi := range relays {
		if len(pi.Addrs) == 0 || pi.ID == "" {
			continue
		}
		rm.pool[pi.ID] = pi
		rm.cfg.Host.Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)
	}
}

// UpdateRelayCandidates replaces the current pool of relay candidates with a new set.
// It adds new relays to the pool and prunes any that are no longer present.
func (rm *Manager) UpdateRelayCandidates(newRelays []peer.AddrInfo) {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	newPool := make(map[peer.ID]peer.AddrInfo, len(newRelays))
	newRelayIDs := make(map[peer.ID]struct{}, len(newRelays))

	// Add new relays to the pool and peerstore
	for _, pi := range newRelays {
		if len(pi.Addrs) > 0 && pi.ID != "" {
			newPool[pi.ID] = pi
			newRelayIDs[pi.ID] = struct{}{}
			if _, exists := rm.pool[pi.ID]; !exists {
				logger.Info("[RelayManager] Discovered new relay candidate", "peerID", pi.ID.ShortString())
				rm.cfg.Host.Peerstore().AddAddrs(pi.ID, pi.Addrs, peerstore.PermanentAddrTTL)
			}
		}
	}

	// Prune old relays that are no longer in the list
	for oldID := range rm.pool {
		if _, exists := newRelayIDs[oldID]; !exists {
			logger.Info("[RelayManager] Pruning decommissioned relay", "peerID", oldID.ShortString())
			// Close the connection if it's an active relay
			if _, active := rm.actives[oldID]; active {
				delete(rm.actives, oldID)
				// ClosePeer will trigger disconnection notifications and cleanup
				if err := rm.cfg.Host.Network().ClosePeer(oldID); err != nil {
					logger.Error("[RelayManager] Error closing connection to pruned relay", "peerID", oldID.ShortString(), "error", err)
				}
			}
		}
	}

	// Replace the old pool with the new one
	rm.pool = newPool
}

// SetTarget dynamically updates the target number of active relays.
func (rm *Manager) SetTarget(target int) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if target <= 0 {
		// To prevent a target of 0, which might happen transiently
		target = 1
	}
	rm.cfg.Target = target
	logger.Info("[RelayManager] Target number of relays updated", "target", target)
}

// Start the background management loop.
func (rm *Manager) Start() {
	// The initial, blocking probe has been removed. Startup is now fully asynchronous
	// and respects the online status from the beginning.
	rm.wg.Add(1)
	go func() {
		defer rm.wg.Done()
		ticker := time.NewTicker(rm.cfg.CheckInterval)
		defer ticker.Stop()

		probeCh := make(<-chan time.Time)
		if rm.probeTicker != nil {
			probeCh = rm.probeTicker.C
		}

		for {
			select {
			case <-rm.ctx.Done():
				return
			case <-ticker.C:
				rm.mu.Lock()
				isOnline := rm.online
				rm.mu.Unlock()
				if isOnline {
					rm.maintain()
				}
			case <-probeCh:
				rm.mu.Lock()
				isOnline := rm.online
				rm.mu.Unlock()
				if isOnline && rm.cfg.IsEdge {
					go rm.probeAndReplace() // Subsequent probes are async
				}
			}
		}
	}()
}

// Stop signals the loop to exit and waits.
func (rm *Manager) Stop() {
	rm.cancel()
	if rm.probeTicker != nil {
		rm.probeTicker.Stop()
	}
	rm.wg.Wait()
}

// GetActive returns the AddrInfo of current healthy relays.
func (rm *Manager) GetActive() []peer.AddrInfo {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	out := make([]peer.AddrInfo, 0, len(rm.actives))
	for _, st := range rm.actives {
		if st.Connected && len(st.AddrInfo.Addrs) > 0 {
			out = append(out, st.AddrInfo)
		}
	}
	return out
}

// CurrentRelays returns the AddrInfo of current healthy and active relays.
// This is functionally similar to GetActive but provided for clearer semantic use in tests.
func (rm *Manager) CurrentRelays() []peer.AddrInfo {
	return rm.GetActive()
}

// Stats returns the current operational statistics of the relay manager.
func (rm *Manager) Stats() RelayStats {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	activeInfos := make([]peer.AddrInfo, 0, len(rm.actives))
	activeConnectionsCount := 0
	for _, st := range rm.actives {
		if st.Connected && len(st.AddrInfo.Addrs) > 0 {
			activeConnectionsCount++
			activeInfos = append(activeInfos, st.AddrInfo)
		}
	}

	return RelayStats{
		ActiveConnections: activeConnectionsCount,
		TargetReached:     activeConnectionsCount >= rm.cfg.Target,
		TargetCount:       rm.cfg.Target,
		KnownCandidates:   len(rm.pool),
		ActiveRelays:      activeInfos,
	}
}

// maintain prunes bad relays, measures candidates, and replenishes actives.
func (rm *Manager) maintain() {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.cfg.IsEdge {
		rm.maintainActives()
		// Replenishment for edges happens in probeAndReplace
		if len(rm.actives) < rm.cfg.Target {
			go rm.probeAndReplace()
		}
	} else {
		rm.maintainForBackend()
	}
}

// maintainForBackend is the original logic for simple replenishment.
func (rm *Manager) maintainForBackend() {
	// Phase 1: Check active relays, ping them, refresh reservations, and evict if necessary
	for pid, st := range rm.actives {
		// Check 1: Libp2p direct connection state and active streams
		connState := rm.cfg.Host.Network().Connectedness(pid)
		if connState != network.Connected {
			// If not connected, or streams exhausted etc. mark as disconnected
			st.Connected = false
			// And remove it from the active map.
			delete(rm.actives, pid)
			// Also prune from peerstore to ensure stale addresses don't get used.
			logger.Info("[RelayManager] Evicting relay, no longer connected", "peerID", pid.ShortString(), "state", connState.String())
			continue // Go to the next active relay
		}

		// Ping the active relay to confirm liveness and measure RTT
		pingCtx, pingCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
		rtt, err := core.PingPeer(pingCtx, rm.cfg.Host, pid)
		pingCancel()
		if err != nil {
			st.Connected = false // Mark as disconnected
			delete(rm.actives, pid)
			logger.Info("[RelayManager] Evicting relay, ping failed", "peerID", pid.ShortString(), "error", err)
			continue
		}
		st.LastPing = rtt
		st.Connected = true // Confirm connected.

		// Check 3: Refresh reservation if nearing expiry
		if st.Reservation == nil {
			// If an active relay suddenly has no reservation, it's problematic. Evict.
			st.Connected = false
			delete(rm.actives, pid)
			logger.Warn("[RelayManager] Evicting relay, no reservation found", "peerID", pid.ShortString())
			continue
		}

		if time.Until(st.ExpiresAt) < rm.cfg.ReservationRefreshLead {
			logger.Info("[RelayManager] Refreshing reservation for relay", "peerID", pid.ShortString(), "expires", st.ExpiresAt.Format(time.RFC3339))
			ctxR, cancelR := context.WithTimeout(rm.ctx, rm.cfg.ReserveTimeout)
			newResv, err := circuit.Reserve(ctxR, rm.cfg.Host, st.AddrInfo)
			cancelR()
			if err != nil {
				st.Connected = false
				delete(rm.actives, pid)
				logger.Error("[RelayManager] Reservation refresh failed for relay, evicting", "peerID", pid.ShortString(), "error", err)
				continue
			}
			st.Reservation = newResv
			st.ExpiresAt = newResv.Expiration
			logger.Info("[RelayManager] Reservation refreshed for relay", "peerID", pid.ShortString(), "newExpiry", newResv.Expiration.Format(time.RFC3339))
		}
	}

	// Phase 2: if below target, probe and add new relays
	need := rm.cfg.Target - len(rm.actives)
	if need <= 0 {
		// After a maintenance cycle, signal that the active list may have been updated.
		select {
		case rm.activesModified <- struct{}{}:
		default: // non-blocking send
		}
		return
	}

	// build candidate list
	cands := make([]peer.AddrInfo, 0, len(rm.pool))
	for pidCandidate, pi := range rm.pool {
		if _, ok := rm.actives[pidCandidate]; !ok {
			cands = append(cands, pi)
		}
	}
	rand.Shuffle(len(cands), func(i, j int) { cands[i], cands[j] = cands[j], cands[i] })

	type scored struct {
		pi  peer.AddrInfo
		rtt time.Duration
	}
	var (
		scoredList []scored
		wg         sync.WaitGroup
		mu2        sync.Mutex
	)

	probesToAttempt := 0
	if len(cands) > 0 {
		probesToAttempt = min(need*3, len(cands))
	}

	if probesToAttempt == 0 {
		logger.Info("[RelayManager] No candidates to probe or calculated probes to attempt is zero.")
		// After a maintenance cycle, signal that the active list may have been updated.
		select {
		case rm.activesModified <- struct{}{}:
		default: // non-blocking send
		}
		return
	}

	for i := range probesToAttempt {
		pi := cands[i]
		wg.Add(1)
		go func(p peer.AddrInfo) {
			defer wg.Done()
			probeCtx, probeCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
			rtt, err := core.PingPeer(probeCtx, rm.cfg.Host, p.ID)
			probeCancel()
			if err != nil {
				logger.Info("[RelayManager] Candidate ping failed", "peerID", p.ID.ShortString(), "error", err)
				return
			}
			mu2.Lock()
			scoredList = append(scoredList, scored{p, rtt})
			mu2.Unlock()
		}(pi)
	}
	wg.Wait()

	if len(scoredList) == 0 {
		logger.Info("[RelayManager] No candidates responded to ping.")
		// After a maintenance cycle, signal that the active list may have been updated.
		select {
		case rm.activesModified <- struct{}{}:
		default: // non-blocking send
		}
		return
	}
	sort.Slice(scoredList, func(i, j int) bool {
		return scoredList[i].rtt < scoredList[j].rtt
	})

	// pick top-N, connect + reserve
	for i := 0; i < need && i < len(scoredList); i++ {
		sel := scoredList[i].pi
		rm.connectToRelay(sel, scoredList[i].rtt)
	}

	// After a maintenance cycle, signal that the active list may have been updated.
	select {
	case rm.activesModified <- struct{}{}:
	default: // non-blocking send
	}

}

// --- network.Notifiee Implementation ---

func (rm *Manager) Listen(n network.Network, a ma.Multiaddr)         {}
func (rm *Manager) ListenClose(n network.Network, a ma.Multiaddr)    {}
func (rm *Manager) Connected(n network.Network, c network.Conn)      {}
func (rm *Manager) OpenedStream(n network.Network, s network.Stream) {}
func (rm *Manager) ClosedStream(n network.Network, s network.Stream) {}

// Disconnected is the critical fix for NO_RESERVATION (204).
// If an active relay disconnects, our reservation is likely invalid on their end.
// We must clear our internal state immediately so the manager picks a new relay
// or re-establishes a fresh reservation with this one.
func (rm *Manager) Disconnected(n network.Network, c network.Conn) {
	p := c.RemotePeer()

	rm.mu.Lock()
	defer rm.mu.Unlock()

	// If the peer that disconnected is one of our active relays...
	if _, ok := rm.actives[p]; ok {
		// Verify we have zero connections left to this peer
		if rm.cfg.Host.Network().Connectedness(p) != network.Connected {
			logger.Info("[RelayManager] Active relay disconnected, invalidating reservation", "peerID", p.ShortString())

			// Remove from active list. This forces 'probeAndReplace' or 'maintain'
			// to treat it as a fresh candidate and get a NEW reservation.
			delete(rm.actives, p)

			// Signal that the active list changed
			select {
			case rm.activesModified <- struct{}{}:
			default:
			}

			// If we are an Edge and online, try to replenish immediately
			if rm.cfg.IsEdge && rm.online {
				go rm.probeAndReplace()
			}
		}
	}
}

// --- Edge Specific Logic ---

// maintainActives is called for edges to check health and update scores of connected relays.
func (rm *Manager) maintainActives() {
	// Phase 1 for Edges: Check active relays, ping them, update metrics, and evict if necessary
	for pid, st := range rm.actives {
		// Connection check logic
		connState := rm.cfg.Host.Network().Connectedness(pid)
		if connState != network.Connected {
			delete(rm.actives, pid)
			logger.Info("[RelayManager-Edge] Evicting relay, no longer connected", "peerID", pid.ShortString(), "state", connState.String())
			continue
		}

		// Ping and update metrics
		pingCtx, pingCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
		rtt, err := core.PingPeer(pingCtx, rm.cfg.Host, pid)
		pingCancel()
		if err != nil {
			delete(rm.actives, pid)
			logger.Info("[RelayManager-Edge] Evicting relay, ping failed", "peerID", pid.ShortString(), "error", err)
			continue
		}
		updateStateMetrics(st, rtt) // Update RTT history, stddev, and score

		// Reservation refresh logic
		if st.Reservation == nil {
			delete(rm.actives, pid)
			logger.Warn("[RelayManager-Edge] Evicting relay, no reservation found", "peerID", pid.ShortString())
			continue
		}

		if time.Until(st.ExpiresAt) < rm.cfg.ReservationRefreshLead {
			logger.Info("[RelayManager-Edge] Refreshing reservation for relay", "peerID", pid.ShortString(), "expires", st.ExpiresAt.Format(time.RFC3339))
			ctxR, cancelR := context.WithTimeout(rm.ctx, rm.cfg.ReserveTimeout)
			newResv, err := circuit.Reserve(ctxR, rm.cfg.Host, st.AddrInfo)
			cancelR()
			if err != nil {
				delete(rm.actives, pid)
				logger.Error("[RelayManager-Edge] Reservation refresh failed for relay, evicting", "peerID", pid.ShortString(), "error", err)
				continue
			}
			st.Reservation = newResv
			st.ExpiresAt = newResv.Expiration
			logger.Info("[RelayManager-Edge] Reservation refreshed for relay", "peerID", pid.ShortString(), "newExpiry", newResv.Expiration.Format(time.RFC3339))
		}
	}
	// After a maintenance cycle, signal that the active list may have been updated.
	select {
	case rm.activesModified <- struct{}{}:
	default: // non-blocking send
	}
}

// probeAndReplace is the core of the advanced edge selection logic.
func (rm *Manager) probeAndReplace() {
	rm.mu.Lock()
	need := rm.cfg.Target - len(rm.actives)
	if need < 0 {
		need = 0
	}

	// Build candidate list, excluding current actives
	cands := make([]peer.AddrInfo, 0, len(rm.pool))
	for pidCandidate, pi := range rm.pool {
		if _, ok := rm.actives[pidCandidate]; !ok {
			cands = append(cands, pi)
		}
	}
	rm.mu.Unlock() // Unlock while probing

	if len(cands) == 0 && need == 0 {
		return
	}

	// Probe a random subset of candidates
	rand.Shuffle(len(cands), func(i, j int) { cands[i], cands[j] = cands[j], cands[i] })
	probesToAttempt := min(rm.cfg.Target*2, len(cands))
	probedCandidates := rm.probeCandidates(cands[:probesToAttempt])

	if len(probedCandidates) == 0 && need > 0 {
		logger.Info("[RelayManager-Edge] No candidates responded to ping, cannot replenish.")
		return
	}

	sort.Slice(probedCandidates, func(i, j int) bool { return probedCandidates[i].score < probedCandidates[j].score })

	rm.mu.Lock()
	defer rm.mu.Unlock()

	// --- Phase 1: Replenishment ---
	// First, prioritize filling any open slots to meet the target.
	if len(rm.actives) < rm.cfg.Target {
		for i := 0; i < len(probedCandidates); i++ {
			// Stop if we've reached the target
			if len(rm.actives) >= rm.cfg.Target {
				break
			}
			cand := probedCandidates[i]
			// connectToRelay has an internal check to prevent adding a duplicate,
			// which is a safeguard against race conditions.
			rm.connectToRelay(cand.pi, cand.rtt)
		}
	}

	// If we are still below target, our job is done for this cycle.
	// Replacement logic should only run when we are at a stable number of relays.
	if len(rm.actives) < rm.cfg.Target {
		return
	}

	// --- Phase 2: Replacement ---
	// Now that we're at capacity, check if any non-active candidate is significantly
	// better than our worst active relay.

	// Find the best candidate that is NOT currently active.
	var bestNonActiveCandidate *scoredCandidate
	for i := range probedCandidates {
		cand := &probedCandidates[i]
		if _, exists := rm.actives[cand.pi.ID]; !exists {
			bestNonActiveCandidate = cand
			break // since probedCandidates is sorted by best score
		}
	}

	// If there are no non-active candidates to consider, we're done.
	if bestNonActiveCandidate == nil {
		return
	}

	// Find the worst active relay to potentially replace.
	activesList := make([]*relayState, 0, len(rm.actives))
	for _, st := range rm.actives {
		activesList = append(activesList, st)
	}
	// Sort by score (higher is worse) to find the worst performer.
	sort.Slice(activesList, func(i, j int) bool { return activesList[i].score > activesList[j].score })

	// Guard against empty list, although it should be prevented by checks above.
	if len(activesList) == 0 {
		return
	}
	worstActive := activesList[0]

	// Hysteresis check: replace only if the candidate is significantly better.
	// We compare the candidate's score (RTT) against the active relay's last RTT,
	// not its full score, for a fair "apples-to-apples" RTT comparison.
	worstActiveComparableScore := float64(worstActive.LastPing.Microseconds())
	if bestNonActiveCandidate.score < worstActiveComparableScore*(1.0-shared.EdgeRelayReplacementHysteresis) {
		logger.Info("[RelayManager-Edge] Replacing relay",
			"oldPeer", worstActive.AddrInfo.ID.ShortString(),
			"oldScore", fmt.Sprintf("%.2f", worstActive.score),
			"newPeer", bestNonActiveCandidate.pi.ID.ShortString(),
			"newScore", fmt.Sprintf("%.2f", bestNonActiveCandidate.score),
			"targetThreshold", fmt.Sprintf("%.2f", worstActiveComparableScore*(1.0-shared.EdgeRelayReplacementHysteresis)),
		)
		// Evict worst and connect to best
		delete(rm.actives, worstActive.AddrInfo.ID)
		if err := rm.cfg.Host.Network().ClosePeer(worstActive.AddrInfo.ID); err != nil {
			logger.Error("[RelayManager-Edge] Error closing connection to replaced relay", "peerID", worstActive.AddrInfo.ID.ShortString(), "error", err)
		}
		rm.connectToRelay(bestNonActiveCandidate.pi, bestNonActiveCandidate.rtt)
	}

	// After a probe cycle, signal that the active list may have been updated.
	select {
	case rm.activesModified <- struct{}{}:
	default: // non-blocking send
	}
}

type scoredCandidate struct {
	pi    peer.AddrInfo
	rtt   time.Duration
	score float64
}

func (rm *Manager) probeCandidates(candidates []peer.AddrInfo) []scoredCandidate {
	var (
		scoredList []scoredCandidate
		wg         sync.WaitGroup
		mu         sync.Mutex
	)

	for _, pi := range candidates {
		wg.Add(1)
		go func(p peer.AddrInfo) {
			defer wg.Done()
			select {
			case <-rm.ctx.Done():
				return
			default:
			}

			probeCtx, probeCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
			defer probeCancel()
			rtt, err := core.PingPeer(probeCtx, rm.cfg.Host, p.ID)
			if err != nil {
				return
			}
			// For a new candidate, stddev is 0. Score is just RTT.
			score := float64(rtt.Microseconds())
			mu.Lock()
			scoredList = append(scoredList, scoredCandidate{p, rtt, score})
			mu.Unlock()
		}(pi)
	}
	wg.Wait()
	return scoredList
}

// connectToRelay connects, reserves, and adds a relay to the active map.
// This must be called under the manager's lock.
func (rm *Manager) connectToRelay(pi peer.AddrInfo, rtt time.Duration) {
	// Check if already active, just in case of race
	if _, exists := rm.actives[pi.ID]; exists {
		return
	}

	ctxC, cancelC := context.WithTimeout(rm.ctx, rm.cfg.ConnectTimeout)
	if err := rm.cfg.Host.Connect(ctxC, pi); err != nil {
		cancelC()
		logger.Info("[RelayManager] Failed to connect to candidate", "peerID", pi.ID.ShortString(), "error", err)
		return
	}
	cancelC()

	ctxR, cancelR := context.WithTimeout(rm.ctx, rm.cfg.ReserveTimeout)
	resv, err := circuit.Reserve(ctxR, rm.cfg.Host, pi)
	cancelR()
	if err != nil {
		logger.Info("[RelayManager] Failed to reserve with new candidate", "peerID", pi.ID.ShortString(), "error", err)
		return
	}

	// update AddrInfo from peerstore to get latest addresses
	pi2 := rm.cfg.Host.Peerstore().PeerInfo(pi.ID)
	finalAddrInfo := pi // Fallback if peerstore info is not richer
	if len(pi2.Addrs) > 0 {
		finalAddrInfo = pi2
	}

	newState := &relayState{
		AddrInfo:    finalAddrInfo,
		Reservation: resv,
		Connected:   true,
		ExpiresAt:   resv.Expiration,
	}
	updateStateMetrics(newState, rtt)

	rm.actives[pi.ID] = newState
	logger.Info("[RelayManager] Added new relay",
		"peerID", pi.ID.ShortString(),
		"rtt", rtt,
		"score", fmt.Sprintf("%.2f", newState.score),
		"expires", newState.ExpiresAt.Format(time.RFC3339),
	)
}

// --- Utility Functions ---

func calculateStdDev(data []time.Duration) float64 {
	if len(data) < 2 {
		return 0
	}
	var sum, mean, sd float64
	for _, val := range data {
		sum += float64(val.Microseconds())
	}
	mean = sum / float64(len(data))
	for _, val := range data {
		sd += math.Pow(float64(val.Microseconds())-mean, 2)
	}
	sd = math.Sqrt(sd / float64(len(data)))
	return sd
}

func calculateScore(rtt time.Duration, stddev float64) float64 {
	// Score is RTT in microseconds plus a weighted standard deviation
	return float64(rtt.Microseconds()) + (stddev * shared.EdgeRelayScoreStdDevWeight)
}

func updateStateMetrics(st *relayState, newRtt time.Duration) {
	st.LastPing = newRtt
	// Add to history
	st.rttHistory = append(st.rttHistory, newRtt)
	if len(st.rttHistory) > shared.EdgeRelayRttHistorySize {
		st.rttHistory = st.rttHistory[len(st.rttHistory)-shared.EdgeRelayRttHistorySize:]
	}
	// Recalculate
	st.rttStdDev = calculateStdDev(st.rttHistory)
	st.score = calculateScore(st.LastPing, st.rttStdDev)
}
