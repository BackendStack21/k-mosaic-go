package app

import (
	"fmt"
	"strings"
	"unicode/utf8"

	ktui "github.com/BackendStack21/kTerminalUI"
)

// Signal & Blueprint 21no.de RGB palette (auto-downsamples on 256/16/NO_COLOR).
var (
	colCyan    = ktui.RGB(0x22d3ee)
	colIndigo  = ktui.RGB(0x818cf8)
	colGreen   = ktui.RGB(0x4ade80)
	colAmber   = ktui.RGB(0xfbbf24)
	colRed     = ktui.RGB(0xf87171)
	colText    = ktui.RGB(0xf8fafc)
	colMuted   = ktui.RGB(0x94a3b8)
	colBorder  = ktui.RGB(0x334155)
	colSurface = ktui.RGB(0x1e293b)
	colBgDark  = ktui.RGB(0x0b1120)

	stText       = ktui.Style{Fg: colText}
	stBold       = ktui.Style{Fg: colText, Attr: ktui.Bold}
	stMuted      = ktui.Style{Fg: colMuted}
	stCyan       = ktui.Style{Fg: colCyan}
	stCyanBold   = ktui.Style{Fg: colCyan, Attr: ktui.Bold}
	stIndigo     = ktui.Style{Fg: colIndigo}
	stIndigoBold = ktui.Style{Fg: colIndigo, Attr: ktui.Bold}
	stGreen      = ktui.Style{Fg: colGreen}
	stGreenBold  = ktui.Style{Fg: colGreen, Attr: ktui.Bold}
	stAmber      = ktui.Style{Fg: colAmber}
	stAmberBold  = ktui.Style{Fg: colAmber, Attr: ktui.Bold}
	stRed        = ktui.Style{Fg: colRed}
	stRedBold    = ktui.Style{Fg: colRed, Attr: ktui.Bold}
	stBorderIdle = ktui.Style{Fg: colBorder}
	stBorderAct  = ktui.Style{Fg: colCyan}
	stField      = ktui.Style{Fg: colText, Bg: colSurface}
	stFieldFocus = ktui.Style{Fg: colText, Bg: colSurface, Attr: ktui.Bold}
	stSel        = ktui.Style{Fg: colText, Bg: colSurface, Attr: ktui.Bold}
	stHeaderBar  = ktui.Style{Fg: colText, Bg: colBgDark}
	stTabActive  = ktui.Style{Fg: colBgDark, Bg: colCyan, Attr: ktui.Bold}
	stTabIdle    = ktui.Style{Fg: colMuted, Bg: colBgDark}
	stBtnActive  = ktui.Style{Fg: colBgDark, Bg: colGreen, Attr: ktui.Bold}
	stBtnIdle    = ktui.Style{Fg: colGreen, Bg: colSurface, Attr: ktui.Bold}
	stBtnBusy    = ktui.Style{Fg: colBgDark, Bg: colAmber, Attr: ktui.Bold}
)

// isUnsafeDisplayRune reports whether r is a control character, BiDi override,
// zero-width/invisible formatting rune, or Unicode tag that could spoof paths
// or corrupt terminal output.
func isUnsafeDisplayRune(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	switch {
	case r == 0x034f, // combining grapheme joiner
		r == 0x061c,                  // Arabic letter mark
		r >= 0x200b && r <= 0x200f,   // ZWSP, ZWNJ, ZWJ, LRM, RLM
		r >= 0x2028 && r <= 0x202e,   // line/para sep, BiDi LRE/RLE/PDF/LRO/RLO
		r >= 0x2060 && r <= 0x206f,   // word joiner, BiDi LRI/RLI/FSI/PDI, invisibles
		r == 0xfeff,                  // BOM / ZWNBSP
		r >= 0xe0000 && r <= 0xe007f: // Unicode tag characters
		return true
	}
	return false
}

// SanitizeDisplay strips control characters, BiDi overrides, invisible/tag
// runes, and invalid UTF-8 sequences from untrusted text (filenames, paths,
// errors, AAD/context labels) and bounds output to maxRunes.
func SanitizeDisplay(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxRunes*2))
	count := 0
	for i := 0; i < len(s) && count < maxRunes; {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
			i++
			count++
			continue
		}
		if isUnsafeDisplayRune(r) {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteRune(r)
		}
		i += size
		count++
	}
	return b.String()
}

// FormatBytes formats a non-negative byte size concisely for terminal tables.
func FormatBytes(n int64) string {
	if n < 0 {
		return "0 B"
	}
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
	default:
		return fmt.Sprintf("%.2f GiB", float64(n)/(1024*1024*1024))
	}
}

// FormatHexHeader renders the 16-byte Wire Format v5 header grouped by field:
// Magic[4] | Ver[1] | Type[1] | Suite[2] | Flags[2] | Reserved[6].
func FormatHexHeader(h [16]byte) string {
	return fmt.Sprintf("%02x%02x%02x%02x | %02x | %02x | %02x%02x | %02x%02x | %02x%02x%02x%02x%02x%02x",
		h[0], h[1], h[2], h[3],
		h[4], h[5],
		h[6], h[7],
		h[8], h[9],
		h[10], h[11], h[12], h[13], h[14], h[15])
}
