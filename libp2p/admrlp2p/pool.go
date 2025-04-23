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

const (
	DefaultLatencyWeight     = 0.7
	DefaultStdDevWeight      = 0.3
	DefaultRebalanceInterval = 30 * time.Second
)

type Option func(*Pool)

// WithWeights lets you tune the scoring function.
func WithWeights(latency, stddev float64) Option {
	return func(p *Pool) {
		p.latencyWeight = latency
		p.stddevWeight = stddev
	}
}

// WithRebalanceInterval changes how often we re‑measure & swap relays.
func WithRebalanceInterval(d time.Duration) Option {
	return func(p *Pool) {
		p.rebalanceInterval = d
	}
}

// WithLogger injects your zap.Logger (default is zap.NewNop()).
func WithLogger(l *zap.Logger) Option {
	return func(p *Pool) {
		if l != nil {
			p.logger = l.Named("admrlp2p")
		}
	}
}

type Pool struct {
	host              host.Host
	candidates        []string
	managers          []*RelayManager
	keep              int
	latencyWeight     float64
	stddevWeight      float64
	rebalanceInterval time.Duration
	logger            *zap.Logger

	mu       sync.RWMutex
	active   []*RelayManager
	stopOnce sync.Once
	done     chan struct{}
}

// EnableRelays spins up the relay‐pool manager.
// – ctx         : your top‐level context
// – h           : your libp2p host
// – relayAddrs  : slice of multiaddr strings
// – keep        : how many relays to keep connected
// – opts        : optional knobs (weights, interval, logger)
func EnableRelays(
	ctx context.Context,
	h host.Host,
	relayAddrs []string,
	keep int,
	opts ...Option,
) (*Pool, error) {
	if keep <= 0 {
		return nil, errors.New("keep must be > 0")
	}
	p := &Pool{
		host:              h,
		candidates:        relayAddrs,
		keep:              keep,
		latencyWeight:     DefaultLatencyWeight,
		stddevWeight:      DefaultStdDevWeight,
		rebalanceInterval: DefaultRebalanceInterval,
		logger:            zap.NewNop(),
		done:              make(chan struct{}),
	}
	for _, opt := range opts {
		opt(p)
	}
	p.logger.Info("starting EnableRelays",
		zap.Int("candidates", len(relayAddrs)),
		zap.Int("keep", keep),
	)

	// build managers
	for _, addr := range relayAddrs {
		rm, err := NewRelayManager(h, addr, p.logger)
		if err != nil {
			return nil, err
		}
		p.managers = append(p.managers, rm)
	}

	// initial measurement + connect + start
	if err := p.rebalanceOnce(ctx); err != nil {
		return nil, err
	}

	// periodic rebalancer
	go p.loop(ctx)
	return p, nil
}

// Stop tears down all active relays.
func (p *Pool) Stop() {
	p.stopOnce.Do(func() {
		close(p.done)
		p.mu.RLock()
		defer p.mu.RUnlock()
		for _, rm := range p.active {
			rm.Stop()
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
				p.logger.Error("rebalanceOnce failed", zap.Error(err))
			}
		}
	}
}

// rebalanceOnce measures *all* candidates in parallel,
// picks the best `keep`, starts new ones, stops dropped ones.
func (p *Pool) rebalanceOnce(ctx context.Context) error {
	p.logger.Debug("rebalanceOnce start")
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
				p.logger.Warn("measurement failed",
					zap.String("peer", rm.info.ID.String()),
					zap.Error(err),
				)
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
		return errors.New("not enough healthy relays to pick from")
	}
	sort.Slice(scoredList, func(i, j int) bool {
		return scoredList[i].score < scoredList[j].score
	})

	best := make([]*RelayManager, p.keep)
	for i := 0; i < p.keep; i++ {
		best[i] = scoredList[i].rm
	}

	// compute who to stop/start
	p.mu.Lock()
	toStop := difference(p.active, best)
	toStart := difference(best, p.active)
	p.active = best
	p.mu.Unlock()

	for _, rm := range toStart {
		p.logger.Info("starting relay", zap.String("peer", rm.info.ID.String()))
		rm.Start(ctx)
	}
	for _, rm := range toStop {
		p.logger.Info("stopping relay", zap.String("peer", rm.info.ID.String()))
		rm.Stop()
	}

	peers := make([]string, len(best))
	for i, rm := range best {
		peers[i] = rm.info.ID.String()
	}
	p.logger.Info("rebalance complete",
		zap.Strings("activePeers", peers),
	)
	return nil
}

// difference(a,b) = elements in a NOT in b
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
