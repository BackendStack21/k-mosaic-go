package mldsa

import (
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/timingtest"
)

func TestDudectMLDSASampleEta(t *testing.T) {
	timingtest.Gate(t, timingtest.RaceEnabled)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var seedA, seedB [64]byte
	for i := range seedB {
		seedB[i] = byte(0xA5 ^ i)
	}

	for _, eta := range []int32{2, 4} {
		var pA, pB poly
		for i := 0; i < 16; i++ {
			sampleEta(&pA, &seedA, 0, eta)
			sampleEta(&pB, &seedB, 0, eta)
		}

		const n = 500
		sched := make([]bool, 2*n)
		for i := 0; i < n; i++ {
			sched[i] = true
		}
		rng := rand.New(rand.NewPCG(uint64(eta), 99))
		rng.Shuffle(len(sched), func(i, j int) { sched[i], sched[j] = sched[j], sched[i] })

		a := make([]int64, 0, n)
		b := make([]int64, 0, n)
		prevGC := debug.SetGCPercent(-1)
		runtime.GC()

		for _, isA := range sched {
			start := time.Now()
			if isA {
				sampleEta(&pA, &seedA, 0, eta)
				a = append(a, time.Since(start).Nanoseconds())
			} else {
				sampleEta(&pB, &seedB, 0, eta)
				b = append(b, time.Since(start).Nanoseconds())
			}
		}
		debug.SetGCPercent(prevGC)

		maxT := timingtest.MaxAbsWelchT(a, b)
		t.Logf("mldsa.sampleEta(eta=%d) Dudect max |t| = %.3f (n=%d/class)", eta, maxT, n)
		if maxT >= timingtest.DefaultTThreshold {
			t.Fatalf("mldsa.sampleEta(eta=%d) timing leak: max |t| = %.3f >= %.1f", eta, maxT, timingtest.DefaultTThreshold)
		}
	}
}
