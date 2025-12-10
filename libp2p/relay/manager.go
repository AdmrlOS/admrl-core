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

	// Recovery state
	lastOnlineTransition time.Time
	recoveryInProgress   bool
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

// signalActivesModified is a helper to non-blocking send on the channel
func (rm *Manager) signalActivesModified() {
	select {
	case rm.activesModified <- struct{}{}:
	default:
	}
}

// SetOnline sets the manager's connectivity state and triggers relevant actions.
func (rm *Manager) SetOnline(newStatus bool) {
	rm.mu.Lock()
	wasOnline := rm.online
	if wasOnline == newStatus {
		rm.mu.Unlock()
		return
	}
	rm.online = newStatus
	rm.lastOnlineTransition = time.Now()
	logger.Info("[RelayManager] Online status changed", "online", newStatus, "wasOnline", wasOnline)

	if !newStatus {
		// === GOING OFFLINE ===
		// Aggressively clear ALL state - reservations are now invalid
		logger.Info("[RelayManager] Going offline - invalidating all relay state", "activeCount", len(rm.actives))

		// Collect peers to disconnect
		peersToClose := make([]peer.ID, 0, len(rm.actives))
		for pid := range rm.actives {
			peersToClose = append(peersToClose, pid)
		}

		// Clear the actives map completely
		rm.actives = make(map[peer.ID]*relayState)
		rm.recoveryInProgress = false
		rm.mu.Unlock()

		// Close connections outside the lock
		for _, pid := range peersToClose {
			if err := rm.cfg.Host.Network().ClosePeer(pid); err != nil {
				logger.Debug("[RelayManager] Error closing relay connection on offline", "peerID", pid.ShortString(), "error", err)
			}
		}

		rm.signalActivesModified()
	} else {
		// === COMING ONLINE ===
		rm.recoveryInProgress = true
		rm.mu.Unlock()

		logger.Info("[RelayManager] Coming online - starting aggressive recovery")
		go rm.aggressiveRecovery()
	}
}

// aggressiveRecovery runs multiple probe cycles to quickly re-establish relay connections
func (rm *Manager) aggressiveRecovery() {
	// Recovery parameters
	const (
		maxRecoveryAttempts = 5
		attemptInterval     = 3 * time.Second
		initialDelay        = 500 * time.Millisecond
	)

	// Small initial delay to let network stack stabilize
	select {
	case <-rm.ctx.Done():
		return
	case <-time.After(initialDelay):
	}

	for attempt := 1; attempt <= maxRecoveryAttempts; attempt++ {
		rm.mu.Lock()
		if !rm.online {
			rm.recoveryInProgress = false
			rm.mu.Unlock()
			logger.Info("[RelayManager] Recovery aborted - went offline again")
			return
		}

		currentActives := len(rm.actives)
		target := rm.cfg.Target
		rm.mu.Unlock()

		logger.Info("[RelayManager] Recovery attempt", "attempt", attempt, "currentActives", currentActives, "target", target)

		if currentActives >= target {
			logger.Info("[RelayManager] Recovery complete - target reached", "actives", currentActives, "target", target)
			rm.mu.Lock()
			rm.recoveryInProgress = false
			rm.mu.Unlock()
			return
		}

		// Run the appropriate maintenance/probe cycle
		if rm.cfg.IsEdge {
			rm.probeAndReplace()
		} else {
			rm.maintain()
		}

		// Check if we've reached target after this attempt
		rm.mu.Lock()
		if len(rm.actives) >= rm.cfg.Target {
			rm.recoveryInProgress = false
			rm.mu.Unlock()
			logger.Info("[RelayManager] Recovery complete after attempt", "attempt", attempt, "actives", len(rm.actives))
			return
		}
		rm.mu.Unlock()

		// Wait before next attempt
		select {
		case <-rm.ctx.Done():
			return
		case <-time.After(attemptInterval):
		}
	}

	rm.mu.Lock()
	rm.recoveryInProgress = false
	finalActives := len(rm.actives)
	rm.mu.Unlock()

	if finalActives < rm.cfg.Target {
		logger.Warn("[RelayManager] Recovery incomplete after max attempts", "actives", finalActives, "target", rm.cfg.Target)
	} else {
		logger.Info("[RelayManager] Recovery eventually succeeded", "actives", finalActives)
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
	rm.wg.Add(1)
	go func() {
		defer rm.wg.Done()
		ticker := time.NewTicker(rm.cfg.CheckInterval)
		defer ticker.Stop()

		// Fast ticker for recovery situations
		fastTicker := time.NewTicker(5 * time.Second)
		defer fastTicker.Stop()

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
				isRecovering := rm.recoveryInProgress
				rm.mu.Unlock()

				if isOnline && !isRecovering {
					rm.maintain()
				}
			case <-fastTicker.C:
				// Fast path: check if we need urgent maintenance
				rm.mu.Lock()
				isOnline := rm.online
				needsUrgent := len(rm.actives) == 0 && len(rm.pool) > 0
				isRecovering := rm.recoveryInProgress
				rm.mu.Unlock()

				if isOnline && needsUrgent && !isRecovering {
					logger.Info("[RelayManager] Urgent: No active relays, triggering immediate maintenance")
					if rm.cfg.IsEdge {
						go rm.probeAndReplace()
					} else {
						rm.maintain()
					}
				}
			case <-probeCh:
				rm.mu.Lock()
				isOnline := rm.online
				isRecovering := rm.recoveryInProgress
				rm.mu.Unlock()

				if isOnline && rm.cfg.IsEdge && !isRecovering {
					go rm.probeAndReplace()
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

// IsRecovering returns true if the manager is currently in recovery mode
func (rm *Manager) IsRecovering() bool {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.recoveryInProgress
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

// validateActiveRelay checks if an active relay is still healthy
// Returns false if the relay should be evicted
func (rm *Manager) validateActiveRelay(pid peer.ID, st *relayState) bool {
	// Check 1: Libp2p direct connection state
	connState := rm.cfg.Host.Network().Connectedness(pid)
	if connState != network.Connected {
		logger.Info("[RelayManager] Evicting relay, no longer connected", "peerID", pid.ShortString(), "state", connState.String())
		return false
	}

	// Check 2: Ping the active relay to confirm liveness
	pingCtx, pingCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
	rtt, err := core.PingPeer(pingCtx, rm.cfg.Host, pid)
	pingCancel()

	if err != nil {
		logger.Info("[RelayManager] Evicting relay, ping failed", "peerID", pid.ShortString(), "error", err)
		return false
	}
	st.LastPing = rtt
	st.Connected = true

	// Check 3: Verify reservation exists
	if st.Reservation == nil {
		logger.Warn("[RelayManager] Evicting relay, no reservation found", "peerID", pid.ShortString())
		return false
	}

	// Check 4: Refresh reservation if nearing expiry
	if time.Until(st.ExpiresAt) < rm.cfg.ReservationRefreshLead {
		logger.Info("[RelayManager] Refreshing reservation for relay", "peerID", pid.ShortString(), "expires", st.ExpiresAt.Format(time.RFC3339))
		ctxR, cancelR := context.WithTimeout(rm.ctx, rm.cfg.ReserveTimeout)
		newResv, err := circuit.Reserve(ctxR, rm.cfg.Host, st.AddrInfo)
		cancelR()

		if err != nil {
			logger.Error("[RelayManager] Reservation refresh failed for relay, evicting", "peerID", pid.ShortString(), "error", err)
			return false
		}
		st.Reservation = newResv
		st.ExpiresAt = newResv.Expiration
		logger.Info("[RelayManager] Reservation refreshed for relay", "peerID", pid.ShortString(), "newExpiry", newResv.Expiration.Format(time.RFC3339))
	}

	return true
}

// maintainForBackend is the original logic for simple replenishment.
func (rm *Manager) maintainForBackend() {
	// Phase 1: Check active relays, ping them, refresh reservations, and evict if necessary
	toEvict := make([]peer.ID, 0)
	for pid, st := range rm.actives {
		if !rm.validateActiveRelay(pid, st) {
			toEvict = append(toEvict, pid)
		}
	}

	// Evict unhealthy relays
	for _, pid := range toEvict {
		delete(rm.actives, pid)
	}

	// Phase 2: if below target, probe and add new relays
	need := rm.cfg.Target - len(rm.actives)
	if need <= 0 {
		rm.signalActivesModified()
		return
	}

	// build candidate list
	cands := make([]peer.AddrInfo, 0, len(rm.pool))
	for pidCandidate, pi := range rm.pool {
		if _, ok := rm.actives[pidCandidate]; !ok {
			cands = append(cands, pi)
		}
	}

	if len(cands) == 0 {
		logger.Info("[RelayManager] No candidates available to probe.")
		rm.signalActivesModified()
		return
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

	probesToAttempt := min(need*3, len(cands))
	if probesToAttempt == 0 {
		rm.signalActivesModified()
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
				logger.Debug("[RelayManager] Candidate ping failed", "peerID", p.ID.ShortString(), "error", err)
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
		rm.signalActivesModified()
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

	rm.signalActivesModified()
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
	// REMOVED: defer rm.mu.Unlock() -- handle manually

	// If the peer that disconnected is one of our active relays...
	if _, ok := rm.actives[p]; ok {
		// Verify we have zero connections left to this peer
		if rm.cfg.Host.Network().Connectedness(p) != network.Connected {
			logger.Info("[RelayManager] Active relay disconnected, invalidating reservation", "peerID", p.ShortString())

			delete(rm.actives, p)

			// Snapshot state for async decisions
			isOnline := rm.online
			isRecovering := rm.recoveryInProgress
			isEdge := rm.cfg.IsEdge

			rm.mu.Unlock() // Unlock BEFORE async tasks

			rm.signalActivesModified()

			// If we are online and not already recovering, try to replenish immediately
			if isOnline && !isRecovering {
				if isEdge {
					go rm.probeAndReplace()
				} else {
					go func() {
						rm.maintainForBackend() // This function acquires lock
					}()
				}
			}
			return
		}
	}
	rm.mu.Unlock()
}

// --- Edge Specific Logic ---

// maintainActives is called for edges to check health and update scores of connected relays.
func (rm *Manager) maintainActives() {
	toEvict := make([]peer.ID, 0)

	for pid, st := range rm.actives {
		// Connection check logic
		connState := rm.cfg.Host.Network().Connectedness(pid)
		if connState != network.Connected {
			toEvict = append(toEvict, pid)
			logger.Info("[RelayManager-Edge] Evicting relay, no longer connected", "peerID", pid.ShortString(), "state", connState.String())
			continue
		}

		// Ping and update metrics
		pingCtx, pingCancel := context.WithTimeout(rm.ctx, rm.cfg.PingTimeout)
		rtt, err := core.PingPeer(pingCtx, rm.cfg.Host, pid)
		pingCancel()

		if err != nil {
			toEvict = append(toEvict, pid)
			logger.Info("[RelayManager-Edge] Evicting relay, ping failed", "peerID", pid.ShortString(), "error", err)
			continue
		}
		updateStateMetrics(st, rtt)

		// Reservation refresh logic
		if st.Reservation == nil {
			toEvict = append(toEvict, pid)
			logger.Warn("[RelayManager-Edge] Evicting relay, no reservation found", "peerID", pid.ShortString())
			continue
		}

		if time.Until(st.ExpiresAt) < rm.cfg.ReservationRefreshLead {
			logger.Info("[RelayManager-Edge] Refreshing reservation for relay", "peerID", pid.ShortString(), "expires", st.ExpiresAt.Format(time.RFC3339))
			ctxR, cancelR := context.WithTimeout(rm.ctx, rm.cfg.ReserveTimeout)
			newResv, err := circuit.Reserve(ctxR, rm.cfg.Host, st.AddrInfo)
			cancelR()

			if err != nil {
				toEvict = append(toEvict, pid)
				logger.Error("[RelayManager-Edge] Reservation refresh failed for relay, evicting", "peerID", pid.ShortString(), "error", err)
				continue
			}
			st.Reservation = newResv
			st.ExpiresAt = newResv.Expiration
			logger.Info("[RelayManager-Edge] Reservation refreshed for relay", "peerID", pid.ShortString(), "newExpiry", newResv.Expiration.Format(time.RFC3339))
		}
	}

	// Evict unhealthy relays
	for _, pid := range toEvict {
		delete(rm.actives, pid)
	}

	rm.signalActivesModified()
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
	if probesToAttempt == 0 {
		probesToAttempt = len(cands)
	}
	probedCandidates := rm.probeCandidates(cands[:probesToAttempt])

	if len(probedCandidates) == 0 && need > 0 {
		logger.Info("[RelayManager-Edge] No candidates responded to ping, cannot replenish.")
		return
	}

	sort.Slice(probedCandidates, func(i, j int) bool { return probedCandidates[i].score < probedCandidates[j].score })

	rm.mu.Lock()
	defer rm.mu.Unlock()

	// --- Phase 1: Replenishment ---
	if len(rm.actives) < rm.cfg.Target {
		for i := 0; i < len(probedCandidates); i++ {
			if len(rm.actives) >= rm.cfg.Target {
				break
			}
			cand := probedCandidates[i]
			rm.connectToRelay(cand.pi, cand.rtt)
		}
	}

	if len(rm.actives) < rm.cfg.Target {
		return
	}

	// --- Phase 2: Replacement ---
	var bestNonActiveCandidate *scoredCandidate
	for i := range probedCandidates {
		cand := &probedCandidates[i]
		if _, exists := rm.actives[cand.pi.ID]; !exists {
			bestNonActiveCandidate = cand
			break
		}
	}

	if bestNonActiveCandidate == nil {
		return
	}

	activesList := make([]*relayState, 0, len(rm.actives))
	for _, st := range rm.actives {
		activesList = append(activesList, st)
	}
	sort.Slice(activesList, func(i, j int) bool { return activesList[i].score > activesList[j].score })

	if len(activesList) == 0 {
		return
	}
	worstActive := activesList[0]

	worstActiveComparableScore := float64(worstActive.LastPing.Microseconds())
	if bestNonActiveCandidate.score < worstActiveComparableScore*(1.0-shared.EdgeRelayReplacementHysteresis) {
		logger.Info("[RelayManager-Edge] Replacing relay",
			"oldPeer", worstActive.AddrInfo.ID.ShortString(),
			"oldScore", fmt.Sprintf("%.2f", worstActive.score),
			"newPeer", bestNonActiveCandidate.pi.ID.ShortString(),
			"newScore", fmt.Sprintf("%.2f", bestNonActiveCandidate.score),
		)
		delete(rm.actives, worstActive.AddrInfo.ID)
		if err := rm.cfg.Host.Network().ClosePeer(worstActive.AddrInfo.ID); err != nil {
			logger.Error("[RelayManager-Edge] Error closing connection to replaced relay", "peerID", worstActive.AddrInfo.ID.ShortString(), "error", err)
		}
		rm.connectToRelay(bestNonActiveCandidate.pi, bestNonActiveCandidate.rtt)
	}

	rm.signalActivesModified()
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
	finalAddrInfo := pi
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
	return float64(rtt.Microseconds()) + (stddev * shared.EdgeRelayScoreStdDevWeight)
}

func updateStateMetrics(st *relayState, newRtt time.Duration) {
	st.LastPing = newRtt
	st.rttHistory = append(st.rttHistory, newRtt)
	if len(st.rttHistory) > shared.EdgeRelayRttHistorySize {
		st.rttHistory = st.rttHistory[len(st.rttHistory)-shared.EdgeRelayRttHistorySize:]
	}
	st.rttStdDev = calculateStdDev(st.rttHistory)
	st.score = calculateScore(st.LastPing, st.rttStdDev)
}
