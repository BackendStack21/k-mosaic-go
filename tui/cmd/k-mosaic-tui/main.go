//go:build linux || darwin

// Command k-mosaic-tui launches the interactive post-quantum cryptography
// Terminal UI for kMOSAIC v3 powered by first-party BackendStack21/kTerminalUI.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/app"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	ktui "github.com/BackendStack21/kTerminalUI"
)

// tuiVersion is overridden at release build time via -ldflags "-X main.tuiVersion=...".
var tuiVersion = "3.0.1"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "-v" || os.Args[1] == "--version") {
		fmt.Printf("k-mosaic-tui v%s (Wire Format v5 · kTerminalUI)\n", tuiVersion)
		return
	}

	dirFlag := flag.String("dir", "", "initial workspace directory (default: current working directory)")
	minCat := flag.Int("min-cat", 3, "initial minimum NIST category policy (3 or 5)")
	finalizedOnly := flag.Bool("finalized-only", false, "start with FinalizedOnly policy enabled")
	flag.Parse()

	if *minCat != 3 && *minCat != 5 {
		fmt.Fprintf(os.Stderr, "k-mosaic-tui: -min-cat must be 3 or 5 (got %d)\n", *minCat)
		os.Exit(2)
	}

	wd := *dirFlag
	if wd == "" {
		var err error
		wd, err = os.Getwd()
		if err != nil {
			wd = "."
		}
	}

	t, err := ktui.Open(ktui.Options{
		Mouse: true,
		Tick:  100 * time.Millisecond,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "k-mosaic-tui: failed to open terminal: %v\n", err)
		os.Exit(1)
	}
	defer t.Close()
	t.Cursor = ktui.CursorBlinkingBar

	ui := app.New(app.Config{
		WorkDir: wd,
		Policy: suite.Policy{
			MinCategory:   *minCat,
			FinalizedOnly: *finalizedOnly,
		},
		Post:       t.Post,
		Suspend:    t.Suspend,
		TuiVersion: tuiVersion,
	})
	defer ui.Close()

	err = t.Run(ui.Draw, ui.Handle)
	if err != nil && !errors.Is(err, ktui.ErrTerminated) {
		fmt.Fprintf(os.Stderr, "k-mosaic-tui: %v\n", err)
		os.Exit(1)
	}
}
