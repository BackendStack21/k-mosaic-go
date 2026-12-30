package hqc

import (
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/BackendStack21/k-mosaic-go/v3/internal/timingtest"
)

func TestDudectHQCMicroKernels(t *testing.T) {
	timingtest.Gate(t, timingtest.RaceEnabled)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	p := HQC192
	// Class A: valid zero-error RS codeword; Class B: uncorrectable high-error codeword.
	msg := make([]byte, p.K)
	msg[0] = 0x5A
	validCW := make([]byte, p.N1)
	rsEncode(p, validCW, msg)

	badCW := append([]byte(nil), validCW...)
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range badCW {
		badCW[i] ^= byte(rng.Uint32() | 1)
	}
	outA := make([]byte, p.K)
	outB := make([]byte, p.K)
	bufA := make([]byte, p.N1)
	bufB := make([]byte, p.N1)

	for i := 0; i < 32; i++ {
		copy(bufA, validCW)
		rsDecode(p, outA, bufA)
		copy(bufB, badCW)
		rsDecode(p, outB, bufB)
	}

	const n = 1000
	sched := make([]bool, 2*n)
	for i := 0; i < n; i++ {
		sched[i] = true
	}
	rng.Shuffle(len(sched), func(i, j int) { sched[i], sched[j] = sched[j], sched[i] })

	a := make([]int64, 0, n)
	b := make([]int64, 0, n)
	prevGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(prevGC)
	runtime.GC()

	for _, isA := range sched {
		if isA {
			copy(bufA, validCW)
			start := time.Now()
			rsDecode(p, outA, bufA)
			a = append(a, time.Since(start).Nanoseconds())
		} else {
			copy(bufB, badCW)
			start := time.Now()
			rsDecode(p, outB, bufB)
			b = append(b, time.Since(start).Nanoseconds())
		}
	}
	maxT := timingtest.MaxAbsWelchT(a, b)
	t.Logf("hqc.rsDecode (0-error vs uncorrectable) Dudect max |t| = %.3f (n=%d/class)", maxT, n)
	if maxT >= timingtest.DefaultTThreshold {
		t.Fatalf("hqc.rsDecode timing leak: max |t| = %.3f >= %.1f", maxT, timingtest.DefaultTThreshold)
	}
}
