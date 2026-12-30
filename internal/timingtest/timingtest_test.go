package timingtest

import (
	"math"
	"testing"
)

func TestWelchTDeterministicLeakAndPooledTrim(t *testing.T) {
	// Zero-variance deterministic timing leak MUST return +/-Inf, never 0.
	a := []int64{100, 100, 100, 100, 100}
	b := []int64{200, 200, 200, 200, 200}
	if got := WelchT(a, b, 0); !math.IsInf(got, -1) {
		t.Fatalf("WelchT deterministic leak = %v, want -Inf", got)
	}
	if got := WelchT(b, a, 0); !math.IsInf(got, 1) {
		t.Fatalf("WelchT deterministic leak = %v, want +Inf", got)
	}
	if got := WelchT(a, a, 0); got != 0 {
		t.Fatalf("WelchT identical = %v, want 0", got)
	}

	// Rare slow branch (3% of class B, N=1000 -> theoretical untrimmed t ≈ 5.56)
	// must NOT be hidden by pooled percentile trimming.
	c1 := make([]int64, 1000)
	c2 := make([]int64, 1000)
	for i := range c1 {
		c1[i] = 100 + int64(i%3)
		c2[i] = 100 + int64(i%3)
		if i < 30 {
			c2[i] = 50000
		}
	}
	if maxT := MaxAbsWelchT(c1, c2); maxT < DefaultTThreshold {
		t.Fatalf("MaxAbsWelchT missed 3%% rare slow branch: %v", maxT)
	}

	// If pooled trimming collapses one class to <2 samples while the other
	// survives, WelchT MUST report +/-Inf rather than falsely returning 0.
	fast := []int64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
	slow := []int64{1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009}
	if got := WelchT(slow, fast, 0.49); !math.IsInf(got, 1) {
		t.Fatalf("WelchT trim collapse (slow vs fast) = %v, want +Inf", got)
	}
	if got := WelchT(fast, slow, 0.49); !math.IsInf(got, -1) {
		t.Fatalf("WelchT trim collapse (fast vs slow) = %v, want -Inf", got)
	}
}
