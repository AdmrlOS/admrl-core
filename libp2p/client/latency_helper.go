package client

import (
	"math"
	"sort"
	"time"
)

type RelayLatencyStats struct {
	Manager *RelayManager
	Stats   *LatencyStats
}

type LatencyStats struct {
	Measurements []time.Duration
	Average      time.Duration
	StdDev       time.Duration
}

// calculateStats calculates latency statistics efficiently
func calculateStats(measurements []time.Duration) *LatencyStats {
	if len(measurements) == 0 {
		return &LatencyStats{}
	}

	var sum time.Duration
	for _, m := range measurements {
		sum += m
	}
	avg := sum / time.Duration(len(measurements))

	var variance float64
	for _, m := range measurements {
		diff := float64(m - avg)
		variance += diff * diff
	}
	variance /= float64(len(measurements))

	return &LatencyStats{
		Measurements: measurements,
		Average:      avg,
		StdDev:       time.Duration(math.Sqrt(variance)),
	}
}

func selectBestRelays(stats []RelayLatencyStats, count int) []*RelayManager {
	// Calculate scores for each relay
	type ScoredRelay struct {
		Manager *RelayManager
		Score   float64
	}

	var scoredRelays []ScoredRelay

	// Weights for scoring (adjust these to change the balance between speed and stability)
	const (
		latencyWeight = 0.7 // Higher weight for latency
		stdDevWeight  = 0.3 // Lower weight for standard deviation
	)

	// Calculate normalized scores
	var maxLatency, maxStdDev time.Duration
	for _, stat := range stats {
		if stat.Stats.Average > maxLatency {
			maxLatency = stat.Stats.Average
		}
		if stat.Stats.StdDev > maxStdDev {
			maxStdDev = stat.Stats.StdDev
		}
	}

	for _, stat := range stats {
		// Normalize values between 0 and 1
		normalizedLatency := float64(stat.Stats.Average) / float64(maxLatency)
		normalizedStdDev := float64(stat.Stats.StdDev) / float64(maxStdDev)

		// Calculate final score (lower is better)
		score := (latencyWeight * normalizedLatency) + (stdDevWeight * normalizedStdDev)

		scoredRelays = append(scoredRelays, ScoredRelay{
			Manager: stat.Manager,
			Score:   score,
		})
	}

	// Sort by score (lower is better)
	sort.Slice(scoredRelays, func(i, j int) bool {
		return scoredRelays[i].Score < scoredRelays[j].Score
	})

	// Select top relays
	var selected []*RelayManager
	for i := 0; i < len(scoredRelays) && i < count; i++ {
		selected = append(selected, scoredRelays[i].Manager)
	}

	return selected
}

func getStatsForRelay(stats []RelayLatencyStats, rm *RelayManager) RelayLatencyStats {
	for _, stat := range stats {
		if stat.Manager == rm {
			return stat
		}
	}
	return RelayLatencyStats{} // Should never happen if used correctly
}

func containsRelay(relays []*RelayManager, target *RelayManager) bool {
	for _, rm := range relays {
		if rm == target {
			return true
		}
	}
	return false
}

func selectFastestRelays(latencies map[*RelayManager]time.Duration, count int) []*RelayManager {
	type relayLatency struct {
		rm      *RelayManager
		latency time.Duration
	}

	var relayLatencies []relayLatency
	for rm, latency := range latencies {
		relayLatencies = append(relayLatencies, relayLatency{rm, latency})
	}

	// Sort by latency in ascending order
	sort.Slice(relayLatencies, func(i, j int) bool {
		return relayLatencies[i].latency < relayLatencies[j].latency
	})

	var fastestRelays []*RelayManager
	for i := 0; i < len(relayLatencies) && i < count; i++ {
		fastestRelays = append(fastestRelays, relayLatencies[i].rm)
	}

	return fastestRelays
}
