// Package timingtest gates statistical timing-flatness tests and provides
// Dudect-style Welch's t-test evaluation for kMOSAIC v3 constant-time checks.
//
// Statistical timing tests are skipped unless KMOSAIC_TIMING_TESTS=1 is set
// and should be run sequentially (`go test -p 1 -count=1`) on a quiet machine.
package timingtest

import (
	"math"
	"os"
	"sort"
	"testing"
)

// EnvVar enables timing-flatness tests when set to "1".
const EnvVar = "KMOSAIC_TIMING_TESTS"

// DefaultTThreshold is the standard Dudect Welch's |t| threshold (4.5).
const DefaultTThreshold = 4.5

// Gate skips t unless KMOSAIC_TIMING_TESTS=1 and neither -short nor -race is active.
func Gate(t testing.TB, raceEnabled bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("timing test skipped in -short mode")
	}
	if raceEnabled {
		t.Skip("timing test skipped under the race detector")
	}
	if os.Getenv(EnvVar) != "1" {
		t.Skipf("timing test skipped: set %s=1 and run with -p 1 on a quiet machine", EnvVar)
	}
}

// WelchT computes Welch's t-statistic between two timing sample slices (in ns).
// When trimPct > 0 (e.g., 0.05 = drop samples above the pooled 95th percentile),
// the cutoff threshold is computed on the POOLED distribution (a ∪ b) so rare
// secret-dependent slow branches in one class are never asymmetrically hidden.
//
// If both classes have zero variance and unequal means (a deterministic timing
// leak), WelchT returns +Inf or -Inf rather than 0.
func WelchT(a, b []int64, trimPct float64) float64 {
	if len(a) < 2 || len(b) < 2 {
		return 0
	}
	ta, tb := a, b
	if trimPct > 0 && trimPct < 0.5 {
		pooled := make([]int64, 0, len(a)+len(b))
		pooled = append(pooled, a...)
		pooled = append(pooled, b...)
		sort.Slice(pooled, func(i, j int) bool { return pooled[i] < pooled[j] })
		idx := int(math.Floor(float64(len(pooled)-1) * (1.0 - trimPct)))
		if idx >= len(pooled) {
			idx = len(pooled) - 1
		}
		if idx < 0 {
			idx = 0
		}
		tau := pooled[idx]
		ta = filterLE(a, tau)
		tb = filterLE(b, tau)
		// If pooled trimming collapses one class while the other retains >= 2
		// samples, the collapsed class lies overwhelmingly above the pooled
		// cutoff — a severe timing divergence rather than "no leak".
		if len(ta) < 2 && len(tb) >= 2 {
			return math.Inf(1)
		}
		if len(tb) < 2 && len(ta) >= 2 {
			return math.Inf(-1)
		}
	}
	if len(ta) < 2 || len(tb) < 2 {
		return 0
	}
	ma, va := meanVar(ta)
	mb, vb := meanVar(tb)
	denom := math.Sqrt(va/float64(len(ta)) + vb/float64(len(tb)))
	if denom == 0 {
		if ma == mb {
			return 0
		}
		if ma > mb {
			return math.Inf(1)
		}
		return math.Inf(-1)
	}
	return (ma - mb) / denom
}

// MaxAbsWelchT evaluates Dudect multi-percentile Welch's |t| across untrimmed,
// 99th, 95th, and 90th pooled percentiles and returns the maximum |t|.
func MaxAbsWelchT(a, b []int64) float64 {
	maxT := 0.0
	for _, trim := range []float64{0, 0.01, 0.05, 0.10} {
		v := math.Abs(WelchT(a, b, trim))
		if v > maxT {
			maxT = v
		}
	}
	return maxT
}

func filterLE(in []int64, tau int64) []int64 {
	out := make([]int64, 0, len(in))
	for _, x := range in {
		if x <= tau {
			out = append(out, x)
		}
	}
	return out
}

func meanVar(xs []int64) (mean, variance float64) {
	var sum float64
	for _, x := range xs {
		sum += float64(x)
	}
	mean = sum / float64(len(xs))
	var sq float64
	for _, x := range xs {
		d := float64(x) - mean
		sq += d * d
	}
	variance = sq / float64(len(xs)-1)
	return mean, variance
}
