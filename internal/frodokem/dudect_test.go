package frodokem

import (
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/timingtest"
)

func TestDudectFrodoSampleN(t *testing.T) {
	timingtest.Gate(t, timingtest.RaceEnabled)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const elems = 1344 * 8
	zeroIn := make([]uint16, elems)
	highIn := make([]uint16, elems)
	for i := range highIn {
		highIn[i] = 0xFFFF
	}
	buf := make([]uint16, elems)

	for i := 0; i < 32; i++ {
		copy(buf, zeroIn)
		sampleN(buf)
		copy(buf, highIn)
		sampleN(buf)
	}

	const n = 1000
	sched := make([]bool, 2*n)
	for i := 0; i < n; i++ {
		sched[i] = true
	}
	rng := rand.New(rand.NewPCG(3, 4))
	rng.Shuffle(len(sched), func(i, j int) { sched[i], sched[j] = sched[j], sched[i] })

	a := make([]int64, 0, n)
	b := make([]int64, 0, n)
	prevGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prevGC)
	runtime.GC()

	for _, isA := range sched {
		if isA {
			copy(buf, zeroIn)
		} else {
			copy(buf, highIn)
		}
		start := time.Now()
		sampleN(buf)
		elapsed := time.Since(start).Nanoseconds()
		if isA {
			a = append(a, elapsed)
		} else {
			b = append(b, elapsed)
		}
	}
	maxT := timingtest.MaxAbsWelchT(a, b)
	t.Logf("frodokem.sampleN (0x0000 vs 0xFFFF) Dudect max |t| = %.3f (n=%d/class)", maxT, n)
	if maxT >= timingtest.DefaultTThreshold {
		t.Fatalf("frodokem.sampleN timing leak: max |t| = %.3f >= %.1f", maxT, timingtest.DefaultTThreshold)
	}
}
