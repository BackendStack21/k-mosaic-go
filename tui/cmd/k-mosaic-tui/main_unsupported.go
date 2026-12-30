//go:build !linux && !darwin

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "k-mosaic-tui requires Linux or macOS (kTerminalUI); use k-mosaic-cli on this platform.")
	os.Exit(1)
}
