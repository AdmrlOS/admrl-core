package admrlp2p

import (
	"math"
	"time"
)

// LatencyStats holds samples plus avg/stddev.
type LatencyStats struct {
	Samples []time.Duration
	Average time.Duration
	StdDev  time.Duration
}

// calculateStats runs an O(N) pass to compute avg and stddev.
func calculateStats(measurements []time.Duration) *LatencyStats {
	n := len(measurements)
	if n == 0 {
		return &LatencyStats{}
	}
	var sum time.Duration
	for _, d := range measurements {
		sum += d
	}
	avg := sum / time.Duration(n)

	var vsq float64
	for _, d := range measurements {
		diff := float64(d - avg)
		vsq += diff * diff
	}
	vsq /= float64(n)

	return &LatencyStats{
		Samples: measurements,
		Average: avg,
		StdDev:  time.Duration(math.Sqrt(vsq)),
	}
}
