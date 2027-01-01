package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	ktui "github.com/BackendStack21/kTerminalUI"
)

func TestTUISafeDeleteModalAndSecretKeyConfirmation(t *testing.T) {
	dir := t.TempDir()
	plainPath := filepath.Join(dir, "a_note.txt")
	if err := os.WriteFile(plainPath, []byte("sensitive draft"), 0o600); err != nil {
		t.Fatal(err)
	}
	ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
	if err != nil {
		t.Fatal(err)
	}
	defer dk.Close()
	skBytes, err := dk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	skPath := filepath.Join(dir, "b_vault.sk")
	if err := os.WriteFile(skPath, skBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pkPath := filepath.Join(dir, "c_vault.pk")
	if err := os.WriteFile(pkPath, ek.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	a := New(Config{WorkDir: dir})
	defer a.Close()

	// Select a_note.txt (probe directly for deterministic ordering).
	pPlain := ProbeFile(plainPath, a.Policy())
	a.curProbe = pPlain

	// Press 'x' -> opens modalSafeDelete requiring "DELETE".
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: 'x'})
	if a.modal != modalSafeDelete {
		t.Fatalf("expected modalSafeDelete, got %v", a.modal)
	}
	if a.safeDelExpected != "DELETE" {
		t.Fatalf("expected confirmation token DELETE, got %q", a.safeDelExpected)
	}

	// Render at 80x24 and 120x36 without panic.
	for _, dims := range [][2]int{{80, 24}, {120, 36}} {
		scr := ktui.NewScreen(dims[0], dims[1])
		a.Draw(scr.View())
		if !strings.Contains(scr.String(), "Safe Delete") {
			t.Fatalf("modal missing title at %dx%d", dims[0], dims[1])
		}
	}

	// Wrong confirmation text does not delete file.
	for _, r := range "NOPE" {
		a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Key(r)})
	}
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter})
	if a.modal != modalSafeDelete {
		t.Fatal("wrong confirmation should keep modal open")
	}
	if _, err := os.Stat(plainPath); err != nil {
		t.Fatalf("file should still exist after wrong confirmation: %v", err)
	}

	// Paste-spoof guard: pasting "DELETE" followed immediately by Enter must not delete.
	a.safeDelConfirm.Set("")
	a.Handle(ktui.Event{Kind: ktui.EventPaste, Text: "DELETE"})
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter})
	if a.modal != modalSafeDelete {
		t.Fatal("pasteGuard should suppress Enter immediately after EventPaste")
	}
	if _, err := os.Stat(plainPath); err != nil {
		t.Fatalf("file should still exist after paste-spoof attempt: %v", err)
	}

	// Clear pasteGuard via tick, type "DELETE" + Enter -> deletes file.
	a.Handle(ktui.Event{Kind: ktui.EventTick})
	a.safeDelConfirm.Set("")
	for _, r := range "DELETE" {
		a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Key(r)})
	}
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter})
	if a.modal != modalNone {
		t.Fatalf("expected modal closed after confirmed delete, got %v", a.modal)
	}
	if _, err := os.Lstat(plainPath); !os.IsNotExist(err) {
		t.Fatalf("expected plainPath deleted: %v", err)
	}
	if !strings.Contains(a.StatusBanner(), "Safe-deleted a_note.txt") {
		t.Fatalf("unexpected status banner: %q", a.StatusBanner())
	}

	// Secret key requires typing its EXACT basename ("b_vault.sk"), NOT "DELETE".
	pSK := ProbeFile(skPath, a.Policy())
	a.curProbe = pSK
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyDelete})
	if a.modal != modalSafeDelete || a.safeDelExpected != "b_vault.sk" {
		t.Fatalf("secret key delete should require basename b_vault.sk, got modal=%v expected=%q", a.modal, a.safeDelExpected)
	}
	for _, r := range "DELETE" {
		a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Key(r)})
	}
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter})
	if a.modal != modalSafeDelete {
		t.Fatal("typing DELETE must not delete a secret key")
	}
	a.safeDelConfirm.Set("")
	for _, r := range "b_vault.sk" {
		a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Key(r)})
	}
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.KeyEnter})
	if _, err := os.Lstat(skPath); !os.IsNotExist(err) {
		t.Fatalf("expected skPath deleted after basename confirmation: %v", err)
	}

	// Hardlinked file in Vault is refused before opening modal.
	hl1 := filepath.Join(dir, "d_hl1.txt")
	hl2 := filepath.Join(dir, "e_hl2.txt")
	if err := os.WriteFile(hl1, []byte("linked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hl1, hl2); err == nil {
		a.curProbe = ProbeFile(hl1, a.Policy())
		a.Handle(ktui.Event{Kind: ktui.EventKey, Key: 'x'})
		if a.modal != modalNone {
			t.Fatal("hardlinked file must be refused before opening safe-delete modal")
		}
		if !strings.Contains(a.StatusBanner(), "hardlinks") {
			t.Fatalf("expected hardlink warning banner, got %q", a.StatusBanner())
		}
	}
}

func TestTUIEnvelopeSealWithSafeDelete(t *testing.T) {
	dir := t.TempDir()
	ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)
	if err != nil {
		t.Fatal(err)
	}
	defer dk.Close()
	pkPath := filepath.Join(dir, "bob.pk")
	if err := os.WriteFile(pkPath, ek.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	inPath := filepath.Join(dir, "secret.txt")
	outPath := filepath.Join(dir, "secret.kmos")
	want := []byte("envelope-seal-then-safe-delete-plaintext")
	if err := os.WriteFile(inPath, want, 0o600); err != nil {
		t.Fatal(err)
	}

	a := New(Config{WorkDir: dir})
	defer a.Close()
	a.switchTab(TabEnvelope)
	a.setEnvMode(EnvSeal)

	// Alt+D arms SafeDeleteActive; switching mode resets it.
	a.Handle(ktui.Event{Kind: ktui.EventKey, Key: ktui.Alt | 'd'})
	if !a.SafeDeleteActive() {
		t.Fatal("expected SafeDeleteActive after Alt+D in EnvSeal")
	}
	a.setEnvMode(EnvOpen)
	if a.SafeDeleteActive() {
		t.Fatal("expected SafeDeleteActive reset on mode switch")
	}

	// Execute OpSeal with SafeDelete: true via RunOp.
	res := RunOp(context.Background(), OpRequest{
		Kind:       OpSeal,
		KeyPath:    pkPath,
		InPath:     inPath,
		OutPath:    outPath,
		AAD:        "tui-safedel",
		SafeDelete: true,
		Passes:     1,
		Policy:     suite.Policy{},
	}, nil, nil)
	if res.Err != "" {
		t.Fatalf("OpSeal with SafeDelete failed: %s", res.Err)
	}
	if !strings.Contains(res.Summary, "safe-deleted") {
		t.Fatalf("expected safe-deleted in summary, got %q", res.Summary)
	}
	if _, err := os.Lstat(inPath); !os.IsNotExist(err) {
		t.Fatalf("expected plaintext safe-deleted: %v", err)
	}
	envBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := kem.Open(dk, envBytes, []byte("tui-safedel"))
	if err != nil || !bytes.Equal(plain, want) {
		t.Fatalf("kem.Open failed after Seal+SafeDelete: got=%q want=%q err=%v", plain, want, err)
	}
}
