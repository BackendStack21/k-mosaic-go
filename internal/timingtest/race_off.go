//go:build !race

package timingtest

// RaceEnabled reports whether the binary was compiled with -race.
const RaceEnabled = false
