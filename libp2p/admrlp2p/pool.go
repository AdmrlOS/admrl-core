package admrlp2p

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"go.uber.org/zap"
)

// Default tuning params
const (
	DefaultLatencyWeight     = 0.7
	DefaultStdDevWeight      = 0.3
	DefaultRebalanceInterval = 30 * time.Second
)

// Result of the relay selection process
type RelaySelectionResult struct {
	ActiveRelays []*RelayManager
	Error        error
}

// PoolOption customizes the Pool.
type PoolOption func(*Pool)

func WithWeights(latency, stddev float64) PoolOption {
	return func(p *Pool) {
		p.latencyWeight = latency
		p.stddevWeight = stddev
	}
}

func WithRebalanceInterval(d time.Duration) PoolOption {
	return func(p *Pool) {
		p.rebalanceInterval = d
	}
}

func WithAbsoluteSwapThreshold(d time.Duration) PoolOption {
	return func(p *Pool) {
		p.absoluteSwapThreshold = d
	}
}

// If all active relays remain in the top (keep + margin) positions,
// we consider them "good enough" and skip swapping in minor gains.
func WithPositionMargin(m int) PoolOption {
	return func(p *Pool) {
		p.positionMargin = m
	}
}

func WithPoolLogger(l *zap.Logger) PoolOption {
	return func(p *Pool) {
		if l != nil {
			p.logger = l.Named("admrlp2p")
		}
	}
}

func WithDesiredRegion(region string) PoolOption {
	return func(p *Pool) {
		p.desiredRegion = region
	}
}

// WithPoolNodeType sets the type of node for the entire pool
func WithPoolNodeType(nodeType NodeType) PoolOption {
	return func(p *Pool) {
		p.nodeType = nodeType
	}
}

// Pool maintains the best N relays.
type Pool struct {
	host                  host.Host
	managers              []*RelayManager
	keep                  int
	latencyWeight         float64
	stddevWeight          float64
	rebalanceInterval     time.Duration
	absoluteSwapThreshold time.Duration
	positionMargin        int
	logger                *zap.Logger
	desiredRegion         string   // Region for selecting relays
	nodeType              NodeType // Type of node (client or backend)

	mu       sync.RWMutex
	active   []*RelayManager
	stopOnce sync.Once
	done     chan struct{}
}

// EnableRelays constructs a Pool, does an initial connect/measure/select/start,
// then every rebalanceInterval re‑measures and swaps in better relays.
func EnableRelays(
	ctx context.Context,
	h host.Host,
	relayAddrs []string,
	keep int,
	opts ...PoolOption,
) (*Pool, error) {
	if keep <= 0 {
		return nil, errors.New("keep must be >0")
	}

	p := &Pool{
		host:                  h,
		keep:                  keep,
		latencyWeight:         DefaultLatencyWeight,
		stddevWeight:          DefaultStdDevWeight,
		rebalanceInterval:     DefaultRebalanceInterval,
		absoluteSwapThreshold: 20 * time.Millisecond, // zero = swap on any improvement
		positionMargin:        3,                     // zero = active must stay in top‐keep
		nodeType:              ClientNode,            // Default to client node type
		logger:                zap.NewNop(),
		done:                  make(chan struct{}),
	}

	for _, opt := range opts {
		opt(p)
	}

	p.logger.Info("EnableRelays starting",
		zap.Int("keep", keep),
		zap.Int("candidates", len(relayAddrs)),
		zap.String("nodeType", nodeTypeString(p.nodeType)),
	)

	if p.desiredRegion != "" {
		p.logger.Info("Using region-based relay selection", zap.String("region", p.desiredRegion))
	}

	// build RelayManagers
	for _, addr := range relayAddrs {
		rm, err := NewRelayManager(h, addr,
			WithNodeType(p.nodeType),
			WithRegion(p.desiredRegion),
			WithLogger(p.logger),
		)
		if err != nil {
			return nil, err
		}
		p.managers = append(p.managers, rm)
	}

	// For backend nodes with a desired region, filter for relays in that region
	if p.nodeType == BackendNode && p.desiredRegion != "" {
		result := p.selectRegionalRelays(ctx, p.desiredRegion, keep)
		if result.Error != nil {
			return nil, result.Error
		}
		p.mu.Lock()
		p.active = result.ActiveRelays
		p.mu.Unlock()

		// Start the selected relays
		for _, rm := range p.active {
			p.logger.Info("starting relay", zap.String("peer", rm.info.ID.String()), zap.String("region", rm.region))
			rm.Start(ctx)
		}
	} else {
		// For client nodes or backend nodes without region preference, use standard rebalance
		if err := p.rebalanceOnce(ctx); err != nil {
			return nil, err
		}

		// Only spawn periodic rebalance for client nodes
		if p.nodeType == ClientNode {
			go p.loop(ctx)
		}
	}

	return p, nil
}

// nodeTypeString returns a string representation of the node type
func nodeTypeString(nt NodeType) string {
	switch nt {
	case ClientNode:
		return "client"
	case BackendNode:
		return "backend"
	default:
		return "unknown"
	}
}

// selectRegionalRelays selects the best relays in a specific region
func (p *Pool) selectRegionalRelays(ctx context.Context, region string, count int) RelaySelectionResult {
	// Find all relays matching the requested region
	var regionalManagers []*RelayManager
	for _, rm := range p.managers {
		if rm.region == region {
			regionalManagers = append(regionalManagers, rm)
		}
	}

	p.logger.Info("Found region-matching relays",
		zap.String("region", region),
		zap.Int("count", len(regionalManagers)))

	// If we don't have enough relays, return an error
	if len(regionalManagers) < count {
		return RelaySelectionResult{
			Error: fmt.Errorf("insufficient relays in region %s: found %d, need %d",
				region, len(regionalManagers), count),
		}
	}

	// Measure and select the best relays in the region
	type scored struct {
		rm    *RelayManager
		avg   time.Duration
		sd    time.Duration
		score float64
	}

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		scoredList []scored
		errors     []error
	)

	for _, rm := range regionalManagers {
		wg.Add(1)
		go func(rm *RelayManager) {
			defer wg.Done()
			stats, err := rm.ConnectAndMeasureLatency(ctx)
			if err != nil {
				p.logger.Warn("measure failed",
					zap.String("peer", rm.info.ID.String()), zap.Error(err))
				mu.Lock()
				errors = append(errors, err)
				mu.Unlock()
				return
			}
			sc := float64(stats.Average)*p.latencyWeight +
				float64(stats.StdDev)*p.stddevWeight
			mu.Lock()
			scoredList = append(scoredList, scored{rm, stats.Average, stats.StdDev, sc})
			mu.Unlock()
		}(rm)
	}
	wg.Wait()

	if len(scoredList) < count {
		return RelaySelectionResult{
			Error: fmt.Errorf("not enough healthy relays in region %s: found %d, need %d",
				region, len(scoredList), count),
		}
	}

	sort.Slice(scoredList, func(i, j int) bool {
		return scoredList[i].score < scoredList[j].score
	})

	// Take the best 'count' relays
	var selectedRelays []*RelayManager
	for i := 0; i < count && i < len(scoredList); i++ {
		selectedRelays = append(selectedRelays, scoredList[i].rm)
	}

	return RelaySelectionResult{
		ActiveRelays: selectedRelays,
	}
}

// Stop tears down all active relays.
func (p *Pool) Stop() {
	p.logger.Info("Pool stopping...")
	p.stopOnce.Do(func() {
		// Signal loop to exit
		close(p.done)
		p.logger.Info("Signaled background loop to exit")

		// Acquire the mutex before modifying active
		p.mu.RLock()
		activeManagers := make([]*RelayManager, len(p.active))
		copy(activeManagers, p.active)
		p.mu.RUnlock()

		p.logger.Info("Stopping active relay managers", zap.Int("count", len(activeManagers)))

		// Create a timeout context for stopping relay managers
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()

		// Use a WaitGroup with timeout
		var wg sync.WaitGroup
		for _, rm := range activeManagers {
			wg.Add(1)
			go func(manager *RelayManager) {
				defer wg.Done()
				manager.Stop()
			}(rm)
		}

		// Wait with timeout
		wgDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(wgDone)
		}()

		select {
		case <-wgDone:
			p.logger.Info("All relay managers stopped gracefully")
		case <-stopCtx.Done():
			p.logger.Warn("Some relay managers did not stop within timeout, continuing shutdown")
		}

		p.logger.Info("Pool stopped")
	})
}

func (p *Pool) loop(ctx context.Context) {
	ticker := time.NewTicker(p.rebalanceInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.done:
			return
		case <-ticker.C:
			if err := p.rebalanceOnce(ctx); err != nil {
				p.logger.Error("rebalance failed", zap.Error(err))
			}
		}
	}
}

// rebalanceOnce measure‑selects the best `keep` relays,
// starts any newly chosen ones, stops any dropped ones.
func (p *Pool) rebalanceOnce(ctx context.Context) error {
	type scored struct {
		rm    *RelayManager
		avg   time.Duration
		sd    time.Duration
		score float64
	}

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		scoredList []scored
	)

	for _, rm := range p.managers {
		wg.Add(1)
		go func(rm *RelayManager) {
			defer wg.Done()
			stats, err := rm.ConnectAndMeasureLatency(ctx)
			if err != nil {
				p.logger.Warn("measure failed",
					zap.String("peer", rm.info.ID.String()), zap.Error(err))
				return
			}
			sc := float64(stats.Average)*p.latencyWeight +
				float64(stats.StdDev)*p.stddevWeight
			mu.Lock()
			scoredList = append(scoredList, scored{rm, stats.Average, stats.StdDev, sc})
			mu.Unlock()
		}(rm)
	}
	wg.Wait()

	if len(scoredList) < p.keep {
		return errors.New("not enough healthy relays")
	}

	sort.Slice(scoredList, func(i, j int) bool {
		return scoredList[i].score < scoredList[j].score
	})

	// copy old active set
	p.mu.RLock()
	oldActive := append([]*RelayManager(nil), p.active...)
	p.mu.RUnlock()

	// 2) if any active is currently disconnected → force swap
	forceSwap := false
	for _, rm := range oldActive {
		if !rm.isConnected.Load() {
			p.logger.Info("active relay disconnected, forcing rebalance",
				zap.String("peer", rm.info.ID.String()))
			forceSwap = true
			break
		}
	}

	// 3) find worst‐active (highest index) and best‐outside (first non‐active)
	var (
		worstIdx, bestOutIdx  = -1, -1
		worstScore, bestScore float64
	)

	// build a quick lookup for oldActive
	activeSet := make(map[*RelayManager]struct{}, len(oldActive))
	for _, a := range oldActive {
		activeSet[a] = struct{}{}
	}

	for idx, sc := range scoredList {
		if _, isActive := activeSet[sc.rm]; isActive {
			if idx > worstIdx {
				worstIdx = idx
				worstScore = sc.score
			}
		} else if bestOutIdx < 0 {
			bestOutIdx = idx
			bestScore = sc.score
		}
	}

	// 4) decide if we skip a minor swap
	if !forceSwap && worstIdx >= 0 && bestOutIdx >= 0 {
		// how much better is outside?
		diff := worstScore - bestScore // >0 means outside is better

		// skip if:
		//   diff <= threshold  AND  worstIdx < keep+margin
		if diff <= float64(p.absoluteSwapThreshold) && worstIdx < p.keep+p.positionMargin {
			p.logger.Debug("skipping rebalance: minor improvement",
				zap.Float64("diff_ns", diff),
				zap.Duration("threshold", p.absoluteSwapThreshold),
				zap.Int("worstPos", worstIdx),
				zap.Int("keep+margin", p.keep+p.positionMargin),
			)
			return nil
		}
	}

	// 5) perform the swap (same as before)
	best := make([]*RelayManager, p.keep)
	for i := 0; i < p.keep; i++ {
		best[i] = scoredList[i].rm
	}

	p.mu.Lock()
	toStop := difference(p.active, best)
	toStart := difference(best, p.active)
	p.active = best
	p.mu.Unlock()

	for _, rm := range toStop {
		p.logger.Info("stopping relay", zap.String("peer", rm.info.ID.String()))
		rm.Stop()
	}
	for _, rm := range toStart {
		p.logger.Info("starting relay", zap.String("peer", rm.info.ID.String()))
		rm.Start(ctx)
	}

	// log final active list
	peers := make([]string, len(best))
	for i, rm := range best {
		peers[i] = rm.info.ID.String()
	}
	p.logger.Info("rebalance complete", zap.Strings("active", peers))
	return nil
}

func difference(a, b []*RelayManager) []*RelayManager {
	var out []*RelayManager
	for _, x := range a {
		found := false
		for _, y := range b {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			out = append(out, x)
		}
	}
	return out
}
