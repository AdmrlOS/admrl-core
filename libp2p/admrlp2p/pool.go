package admrlp2p

import (
	"context"
	"errors"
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

// Option customizes the Pool.
type Option func(*Pool)

func WithWeights(latency, stddev float64) Option {
	return func(p *Pool) {
		p.latencyWeight = latency
		p.stddevWeight = stddev
	}
}
func WithRebalanceInterval(d time.Duration) Option {
	return func(p *Pool) {
		p.rebalanceInterval = d
	}
}
func WithAbsoluteSwapThreshold(d time.Duration) Option {
	return func(p *Pool) {
		p.absoluteSwapThreshold = d
	}
}

// If all active relays remain in the top (keep + margin) positions,
// we consider them "good enough" and skip swapping in minor gains.
func WithPositionMargin(m int) Option {
	return func(p *Pool) {
		p.positionMargin = m
	}
}
func WithLogger(l *zap.Logger) Option {
	return func(p *Pool) {
		if l != nil {
			p.logger = l.Named("admrlp2p")
		}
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
	opts ...Option,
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
		logger:                zap.NewNop(),
		done:                  make(chan struct{}),
	}
	for _, opt := range opts {
		opt(p)
	}
	p.logger.Info("EnableRelays starting",
		zap.Int("keep", keep),
		zap.Int("candidates", len(relayAddrs)),
	)

	// build RelayManagers
	for _, addr := range relayAddrs {
		rm, err := NewRelayManager(h, addr, p.logger)
		if err != nil {
			return nil, err
		}
		p.managers = append(p.managers, rm)
	}

	// initial rebalance: connect+measure all, pick top‑keep, start/stop
	if err := p.rebalanceOnce(ctx); err != nil {
		return nil, err
	}
	// spawn periodic rebalance
	go p.loop(ctx)
	return p, nil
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
