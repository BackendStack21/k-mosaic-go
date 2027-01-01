//go:build unix

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSafeDeleteRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	if _, err := SafeDelete(fifo, SafeDeleteOptions{}); err == nil {
		t.Fatal("expected SafeDelete to refuse FIFO without blocking")
	}
	if _, err := os.Lstat(fifo); err != nil {
		t.Fatalf("FIFO should remain untouched: %v", err)
	}
}
