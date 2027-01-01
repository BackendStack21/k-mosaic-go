package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BackendStack21/k-mosaic-go/tui/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

const (
	// MaxTUISealBytes caps in-memory Envelope Seal/Open payloads inside the
	// interactive TUI so accidental selection of multi-GiB files cannot trigger
	// the OOM killer while /dev/tty is in raw mode. Larger files should use
	// k-mosaic-cli or streaming TE-SIG.
	MaxTUISealBytes int64 = 64 << 20 // 64 MiB

	// MaxFixedObjBytes caps Wire v5 PK, CT, and Sig fixed objects (<= 54,691 B).
	MaxFixedObjBytes int64 = 64 * 1024

	// MaxAADBytes bounds Envelope AAD strings entered in the TUI.
	MaxAADBytes = 4096

	// MaxPathBytes bounds file paths entered in the TUI.
	MaxPathBytes = 4096
)

// OpKind identifies an asynchronous cryptographic or filesystem action.
type OpKind uint8

const (
	OpKeygen OpKind = iota + 1
	OpSeal
	OpOpen
	OpEncaps
	OpDecaps
	OpSign
	OpVerify
	OpChmodSK
	OpSafeDelete
)

func (k OpKind) String() string {
	switch k {
	case OpKeygen:
		return "Keygen"
	case OpSeal:
		return "Seal"
	case OpOpen:
		return "Open"
	case OpEncaps:
		return "Encaps"
	case OpDecaps:
		return "Decaps"
	case OpSign:
		return "Sign"
	case OpVerify:
		return "Verify"
	case OpChmodSK:
		return "chmod 0600"
	case OpSafeDelete:
		return "Safe-Delete"
	default:
		return "Op"
	}
}

// OpRequest specifies an asynchronous worker request. It contains only paths,
// public parameters, and policy — never raw secret key material.
type OpRequest struct {
	ID             uint64
	Kind           OpKind
	IsKEM          bool
	SuiteID        suite.SuiteID
	KeyPath        string // pk or sk depending on Kind
	InPath         string // plaintext, envelope, ct, file to sign/verify, or safe-delete target
	OutPath        string // primary output path (pk for keygen, env/pt/ct/sig otherwise)
	OutPath2       string // secondary output path (sk for keygen, ss for encaps)
	AAD            string // Envelope AAD (<= MaxAADBytes)
	Context        string // TE-SIG FIPS context (<= suite.MaxContextLen bytes)
	Force          bool
	SafeDelete     bool // OpSeal: safe-delete InPath after durable verification of OutPath
	Passes         int  // OpSafeDelete / OpSeal+SafeDelete: overwrite passes (0 => 1)
	ZeroPass       bool
	AllowHardlinks bool
	Policy         suite.Policy
}

// OpResult is posted via Term.Post back to the UI event loop. It strictly holds
// only non-secret summaries, file paths, timings, and sanitized errors.
type OpResult struct {
	ID             uint64
	Kind           OpKind
	SuiteName      string
	Summary        string
	OutputPath     string
	OutputPath2    string
	BytesProcessed int64
	Elapsed        time.Duration
	Verified       bool
	Warnings       []string
	Err            string
	Cancelled      bool
}

// ctxReader wraps an io.Reader with context cancellation and atomic byte
// progress tracking for streaming SignStream/VerifyStreamErr operations.
type ctxReader struct {
	ctx  context.Context
	r    io.Reader
	done *atomic.Int64
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > 64*1024 {
		p = p[:64*1024]
	}
	n, err := cr.r.Read(p)
	if n > 0 && cr.done != nil {
		cr.done.Add(int64(n))
	}
	return n, err
}

func hasUnsafeUTF8OrRune(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if isUnsafeDisplayRune(r) {
			return true
		}
	}
	return false
}

// ValidateOpSyntax performs pure in-memory validation (zero filesystem
// syscalls) safe to call synchronously on the UI thread before spawning a
// worker goroutine.
func ValidateOpSyntax(req OpRequest) error {
	checkPath := func(label, p string) error {
		if p == "" {
			return fmt.Errorf("%s path is required", label)
		}
		if len(p) > MaxPathBytes {
			return fmt.Errorf("%s path exceeds %d bytes", label, MaxPathBytes)
		}
		if hasUnsafeUTF8OrRune(p) {
			return fmt.Errorf("%s path contains invalid UTF-8, control, or invisible Unicode characters", label)
		}
		return nil
	}
	checkMeta := func(label, s string, maxBytes int) error {
		if len(s) > maxBytes {
			return fmt.Errorf("%s length %d exceeds maximum %d bytes", label, len(s), maxBytes)
		}
		if hasUnsafeUTF8OrRune(s) {
			return fmt.Errorf("%s contains invalid UTF-8, control, or invisible Unicode characters", label)
		}
		return nil
	}

	switch req.Kind {
	case OpKeygen:
		if err := checkPath("public key", req.OutPath); err != nil {
			return err
		}
		if err := checkPath("secret key", req.OutPath2); err != nil {
			return err
		}
	case OpSeal:
		if err := checkPath("public key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("input", req.InPath); err != nil {
			return err
		}
		if err := checkPath("output envelope", req.OutPath); err != nil {
			return err
		}
		if err := checkMeta("AAD", req.AAD, MaxAADBytes); err != nil {
			return err
		}
		if req.Passes < 0 || req.Passes > fsutil.MaxSafeDeletePasses {
			return fmt.Errorf("safe-delete passes %d must be in 0..%d", req.Passes, fsutil.MaxSafeDeletePasses)
		}
	case OpOpen:
		if err := checkPath("secret key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("envelope", req.InPath); err != nil {
			return err
		}
		if err := checkPath("output plaintext", req.OutPath); err != nil {
			return err
		}
		if err := checkMeta("AAD", req.AAD, MaxAADBytes); err != nil {
			return err
		}
	case OpEncaps:
		if err := checkPath("public key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("ciphertext", req.OutPath); err != nil {
			return err
		}
		if err := checkPath("shared secret", req.OutPath2); err != nil {
			return err
		}
	case OpDecaps:
		if err := checkPath("secret key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("ciphertext", req.InPath); err != nil {
			return err
		}
		if err := checkPath("shared secret", req.OutPath); err != nil {
			return err
		}
	case OpSign:
		if err := checkPath("secret key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("input", req.InPath); err != nil {
			return err
		}
		if err := checkPath("signature", req.OutPath); err != nil {
			return err
		}
		if err := checkMeta("context", req.Context, suite.MaxContextLen); err != nil {
			return err
		}
	case OpVerify:
		if err := checkPath("verify key", req.KeyPath); err != nil {
			return err
		}
		if err := checkPath("input", req.InPath); err != nil {
			return err
		}
		if err := checkPath("signature", req.OutPath); err != nil {
			return err
		}
		if err := checkMeta("context", req.Context, suite.MaxContextLen); err != nil {
			return err
		}
	case OpChmodSK:
		if err := checkPath("secret key", req.KeyPath); err != nil {
			return err
		}
	case OpSafeDelete:
		if err := checkPath("target file", req.InPath); err != nil {
			return err
		}
		if req.Passes < 0 || req.Passes > fsutil.MaxSafeDeletePasses {
			return fmt.Errorf("safe-delete passes %d must be in 0..%d", req.Passes, fsutil.MaxSafeDeletePasses)
		}
	default:
		return errors.New("unknown operation kind")
	}
	return nil
}

// ValidateOpRequest validates both pure syntax invariants and filesystem
// path-collision / overwrite preconditions (executed inside RunOp on the worker
// goroutine so Handle() stays syscall-free).
func ValidateOpRequest(req OpRequest) error {
	if err := ValidateOpSyntax(req); err != nil {
		return err
	}
	switch req.Kind {
	case OpKeygen:
		if fsutil.SamePath(req.OutPath, req.OutPath2) {
			return errors.New("public key and secret key paths must differ")
		}
		if !req.Force {
			if err := fsutil.EnsureNotExists(req.OutPath); err != nil {
				return err
			}
			if err := fsutil.EnsureNotExists(req.OutPath2); err != nil {
				return err
			}
		}
	case OpSeal, OpOpen:
		if fsutil.SamePath(req.OutPath, req.KeyPath) || fsutil.SamePath(req.OutPath, req.InPath) {
			return errors.New("output path must not collide with key or input path")
		}
		if req.Kind == OpSeal && req.SafeDelete {
			if fsutil.SamePath(req.InPath, req.KeyPath) {
				return errors.New("input path must not collide with public key when safe-delete is enabled")
			}
			if _, _, err := fsutil.PreflightSafeDelete(req.InPath, req.AllowHardlinks); err != nil {
				return err
			}
		}
		if !req.Force {
			if err := fsutil.EnsureNotExists(req.OutPath); err != nil {
				return err
			}
		}
	case OpEncaps:
		if fsutil.SamePath(req.OutPath, req.KeyPath) || fsutil.SamePath(req.OutPath2, req.KeyPath) || fsutil.SamePath(req.OutPath, req.OutPath2) {
			return errors.New("public key, ciphertext, and shared secret paths must all differ")
		}
		if !req.Force {
			if err := fsutil.EnsureNotExists(req.OutPath); err != nil {
				return err
			}
			if err := fsutil.EnsureNotExists(req.OutPath2); err != nil {
				return err
			}
		}
	case OpDecaps:
		if fsutil.SamePath(req.OutPath, req.KeyPath) || fsutil.SamePath(req.OutPath, req.InPath) {
			return errors.New("shared secret output path must not collide with secret key or ciphertext")
		}
		if !req.Force {
			if err := fsutil.EnsureNotExists(req.OutPath); err != nil {
				return err
			}
		}
	case OpSign:
		if fsutil.SamePath(req.OutPath, req.KeyPath) || fsutil.SamePath(req.OutPath, req.InPath) {
			return errors.New("signature output path must not collide with secret key or input")
		}
		if !req.Force {
			if err := fsutil.EnsureNotExists(req.OutPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// readPreallocWithCtx reads a regular file of known size into a single
// pre-allocated buffer (avoiding io.ReadAll's 2x growth copies and unwiped
// intermediate plaintext slices on the heap) while supporting ctx cancellation
// and progress updates.
func readPreallocWithCtx(ctx context.Context, f *os.File, path string, size, maxBytes int64, done *atomic.Int64) ([]byte, error) {
	if size < 0 || size > maxBytes {
		return nil, fmt.Errorf("file %q (%s) exceeds cap (%s)", path, FormatBytes(size), FormatBytes(maxBytes))
	}
	buf := make([]byte, size)
	cr := &ctxReader{ctx: ctx, r: f, done: done}
	if size > 0 {
		n, err := io.ReadFull(cr, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			fsutil.WipeBytes(buf)
			return nil, err
		}
		buf = buf[:n]
	}
	var extra [1]byte
	if n, err := cr.Read(extra[:]); n > 0 {
		fsutil.WipeBytes(buf)
		fsutil.WipeBytes(extra[:])
		return nil, fmt.Errorf("file %q grew during read; retry once writes settle", path)
	} else if err != nil && !errors.Is(err, io.EOF) {
		fsutil.WipeBytes(buf)
		return nil, err
	}
	return buf, nil
}

// RunOp executes req synchronously (intended to be called inside a dedicated
// single-flight worker goroutine), recovering any panic so the controlling
// terminal is never bricked in raw mode, and wiping all ephemeral secret
// material via LIFO defers before returning.
func RunOp(ctx context.Context, req OpRequest, progressDone, progressTotal *atomic.Int64) (res OpResult) {
	start := time.Now()
	res.ID = req.ID
	res.Kind = req.Kind

	// Registered FIRST so LIFO secret-wiping defers registered below still run
	// before this recover converts any panic into a sanitized OpResult.
	defer func() {
		res.Elapsed = time.Since(start)
		if r := recover(); r != nil {
			res.Err = "internal worker panic recovered"
			res.Summary = ""
		}
	}()

	if err := ValidateOpRequest(req); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	if err := ctx.Err(); err != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}

	switch req.Kind {
	case OpKeygen:
		return runKeygen(ctx, req, res)
	case OpSeal:
		return runSeal(ctx, req, res, progressDone, progressTotal)
	case OpOpen:
		return runOpen(ctx, req, res, progressDone, progressTotal)
	case OpEncaps:
		return runEncaps(ctx, req, res)
	case OpDecaps:
		return runDecaps(ctx, req, res)
	case OpSign:
		return runSign(ctx, req, res, progressDone, progressTotal)
	case OpVerify:
		return runVerify(ctx, req, res, progressDone, progressTotal)
	case OpChmodSK:
		return runChmodSK(ctx, req, res)
	case OpSafeDelete:
		return runSafeDelete(ctx, req, res, progressDone, progressTotal)
	default:
		res.Err = "unsupported operation"
		return res
	}
}

func runKeygen(ctx context.Context, req OpRequest, res OpResult) OpResult {
	var pkBytes, skBytes []byte
	var suiteName string
	if req.IsKEM {
		ek, dk, err := kem.GenerateKeyWithPolicy(req.SuiteID, req.Policy)
		if err != nil {
			res.Err = SanitizeDisplay(err.Error(), 200)
			return res
		}
		defer dk.Close()
		suiteName = ek.Info().Name
		pkBytes = ek.Bytes()
		skBytes, err = dk.Bytes()
		if err != nil {
			res.Err = SanitizeDisplay(err.Error(), 200)
			return res
		}
		defer fsutil.WipeBytes(skBytes)
	} else {
		vk, sk, err := sign.GenerateKeyWithPolicy(req.SuiteID, req.Policy)
		if err != nil {
			res.Err = SanitizeDisplay(err.Error(), 200)
			return res
		}
		defer sk.Close()
		suiteName = vk.Info().Name
		pkBytes = vk.Bytes()
		skBytes, err = sk.Bytes()
		if err != nil {
			res.Err = SanitizeDisplay(err.Error(), 200)
			return res
		}
		defer fsutil.WipeBytes(skBytes)
	}

	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	// Write PK first so a bad PK path never overwrites or destroys an existing SK (A-5).
	if err := fsutil.WriteFileAtomic(req.OutPath, pkBytes, false, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath2, skBytes, true, req.Force); err != nil {
		if !req.Force {
			_ = os.Remove(req.OutPath)
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = suiteName
	res.OutputPath = req.OutPath
	res.OutputPath2 = req.OutPath2
	res.BytesProcessed = int64(len(pkBytes) + len(skBytes))
	res.Summary = fmt.Sprintf("Generated %s: PK %s + SK %s (0600)", suiteName, FormatBytes(int64(len(pkBytes))), FormatBytes(int64(len(skBytes))))
	return res
}

func runSeal(ctx context.Context, req OpRequest, res OpResult, done, total *atomic.Int64) OpResult {
	pkBytes, err := fsutil.ReadFileBounded(req.KeyPath, MaxFixedObjBytes, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	ek, err := kem.ParseEncapsKeyWithPolicy(pkBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	f, st, err := fsutil.OpenRegularNoBlock(req.InPath, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer f.Close()
	if st.Size() > MaxTUISealBytes {
		res.Err = fmt.Sprintf("input (%s) exceeds TUI 64 MiB in-memory cap; use k-mosaic-cli seal", FormatBytes(st.Size()))
		return res
	}
	if total != nil {
		total.Store(st.Size())
	}
	pt, err := readPreallocWithCtx(ctx, f, req.InPath, st.Size(), MaxTUISealBytes, done)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Cancelled = true
			res.Err = "operation cancelled"
			return res
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(pt)
	env, err := kem.SealWithPolicy(ek, pt, []byte(req.AAD), req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath, env, false, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = ek.Info().Name
	res.OutputPath = req.OutPath
	res.BytesProcessed = int64(len(pt))

	if req.SafeDelete {
		if err := fsutil.VerifyFileMatchesBytes(req.OutPath, env); err != nil {
			res.Err = SanitizeDisplay(fmt.Sprintf("sealed output verification failed (plaintext preserved): %v", err), 200)
			return res
		}
		hdr, outSt, err := fsutil.ReadWireHeaderPrefix(req.OutPath)
		if err != nil || len(hdr) > len(env) || !bytes.Equal(hdr, env[:len(hdr)]) {
			res.Err = "sealed output header verification failed (plaintext preserved)"
			return res
		}
		obj, err := wire.InspectHeaderAndSize(hdr, outSt.Size(), combiner.MaxPlaintextSize)
		if err != nil || obj.ObjType != wire.TypeEnvelope || obj.SuiteID != ek.SuiteID() {
			res.Err = "sealed output Wire v5 validation failed (plaintext preserved)"
			return res
		}
		delRes, err := fsutil.SafeDelete(req.InPath, fsutil.SafeDeleteOptions{
			Passes:         req.Passes,
			ZeroPass:       req.ZeroPass,
			AllowHardlinks: req.AllowHardlinks,
			Context:        ctx,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				res.Cancelled = true
				res.Err = "sealed envelope saved, but safe-delete was cancelled"
				return res
			}
			res.Err = SanitizeDisplay(fmt.Sprintf("sealed envelope verified, but safe-delete failed: %v", err), 200)
			return res
		}
		res.Summary = fmt.Sprintf("Sealed %s -> %s (%s); safe-deleted %s (%d pass)",
			FormatBytes(int64(len(pt))), FormatBytes(int64(len(env))), ek.Info().Name,
			SanitizeDisplay(filepath.Base(req.InPath), 40), delRes.Passes)
		return res
	}

	res.Summary = fmt.Sprintf("Sealed %s -> %s (%s)", FormatBytes(int64(len(pt))), FormatBytes(int64(len(env))), ek.Info().Name)
	return res
}

func runSafeDelete(ctx context.Context, req OpRequest, res OpResult, done, total *atomic.Int64) OpResult {
	delRes, err := fsutil.SafeDelete(req.InPath, fsutil.SafeDeleteOptions{
		Passes:         req.Passes,
		ZeroPass:       req.ZeroPass,
		AllowHardlinks: req.AllowHardlinks,
		Context:        ctx,
		OnProgress: func(d, tot int64) {
			if total != nil {
				total.Store(tot)
			}
			if done != nil {
				done.Store(d)
			}
		},
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Cancelled = true
			res.Err = "operation cancelled"
			return res
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.BytesProcessed = delRes.Bytes
	passWord := "pass"
	if delRes.Passes != 1 {
		passWord = "passes"
	}
	res.Summary = fmt.Sprintf("Safe-deleted %s (%s, %d %s)",
		SanitizeDisplay(filepath.Base(req.InPath), 48), FormatBytes(delRes.Bytes), delRes.Passes, passWord)
	return res
}

func runOpen(ctx context.Context, req OpRequest, res OpResult, done, total *atomic.Int64) OpResult {
	skBytes, broad, perm, err := fsutil.ReadSecretKeyFile(req.KeyPath, suite.SecretKeySize, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(skBytes)
	if broad {
		res.Warnings = append(res.Warnings, fmt.Sprintf("secret key mode %04o is overly broad (recommend 0600)", perm))
	}
	dk, err := kem.LoadDecapsKeyWithPolicy(skBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer dk.Close()

	maxEnv := int64(dk.Info().MinEnvelopeSize()) + MaxTUISealBytes
	f, st, err := fsutil.OpenRegularNoBlock(req.InPath, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer f.Close()
	if st.Size() > maxEnv {
		res.Err = fmt.Sprintf("envelope (%s) exceeds TUI 64 MiB cap; use k-mosaic-cli open", FormatBytes(st.Size()))
		return res
	}
	if total != nil {
		total.Store(st.Size())
	}
	env, err := readPreallocWithCtx(ctx, f, req.InPath, st.Size(), maxEnv, done)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Cancelled = true
			res.Err = "operation cancelled"
			return res
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	pt, err := kem.OpenWithPolicy(dk, env, []byte(req.AAD), req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(pt)
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath, pt, true, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = dk.Info().Name
	res.OutputPath = req.OutPath
	res.BytesProcessed = int64(len(pt))
	res.Summary = fmt.Sprintf("Opened %s envelope -> %s plaintext (mode 0600)", dk.Info().Name, FormatBytes(int64(len(pt))))
	return res
}

func runEncaps(ctx context.Context, req OpRequest, res OpResult) OpResult {
	pkBytes, err := fsutil.ReadFileBounded(req.KeyPath, MaxFixedObjBytes, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	ek, err := kem.ParseEncapsKeyWithPolicy(pkBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	ctBytes, ss, err := kem.EncapsulateWithPolicy(ek, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(ss)
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath, ctBytes, false, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath2, ss, true, req.Force); err != nil {
		if !req.Force {
			_ = os.Remove(req.OutPath)
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = ek.Info().Name
	res.OutputPath = req.OutPath
	res.OutputPath2 = req.OutPath2
	res.BytesProcessed = int64(len(ctBytes))
	res.Summary = fmt.Sprintf("Encapsulated %s: CT %s + SS %d B (0600)", ek.Info().Name, FormatBytes(int64(len(ctBytes))), len(ss))
	return res
}

func runDecaps(ctx context.Context, req OpRequest, res OpResult) OpResult {
	skBytes, broad, perm, err := fsutil.ReadSecretKeyFile(req.KeyPath, suite.SecretKeySize, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(skBytes)
	if broad {
		res.Warnings = append(res.Warnings, fmt.Sprintf("secret key mode %04o is overly broad (recommend 0600)", perm))
	}
	dk, err := kem.LoadDecapsKeyWithPolicy(skBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer dk.Close()

	ctBytes, err := fsutil.ReadFileBounded(req.InPath, MaxFixedObjBytes, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	ss, err := kem.DecapsulateWithPolicy(dk, ctBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(ss)
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath, ss, true, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = dk.Info().Name
	res.OutputPath = req.OutPath
	res.BytesProcessed = int64(len(ss))
	res.Summary = fmt.Sprintf("Decapsulated %s -> %d B shared secret (0600)", dk.Info().Name, len(ss))
	return res
}

func runSign(ctx context.Context, req OpRequest, res OpResult, done, total *atomic.Int64) OpResult {
	skBytes, broad, perm, err := fsutil.ReadSecretKeyFile(req.KeyPath, suite.SecretKeySize, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer fsutil.WipeBytes(skBytes)
	if broad {
		res.Warnings = append(res.Warnings, fmt.Sprintf("secret key mode %04o is overly broad (recommend 0600)", perm))
	}
	sk, err := sign.LoadSignKeyWithPolicy(skBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer sk.Close()

	f, st, err := fsutil.OpenRegularNoBlock(req.InPath, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer f.Close()
	if total != nil {
		total.Store(st.Size())
	}
	sig, err := sign.SignStreamWithPolicy(sk, &ctxReader{ctx: ctx, r: f, done: done}, []byte(req.Context), req.Policy)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Cancelled = true
			res.Err = "operation cancelled"
			return res
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := fsutil.WriteFileAtomic(req.OutPath, sig, false, req.Force); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = sk.Info().Name
	res.OutputPath = req.OutPath
	res.BytesProcessed = st.Size()
	res.Summary = fmt.Sprintf("Signed %s with %s -> %s (Verify-After-Sign OK)", FormatBytes(st.Size()), sk.Info().Name, FormatBytes(int64(len(sig))))
	return res
}

func runVerify(ctx context.Context, req OpRequest, res OpResult, done, total *atomic.Int64) OpResult {
	pkBytes, err := fsutil.ReadFileBounded(req.KeyPath, MaxFixedObjBytes, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	vk, err := sign.ParseVerifyKeyWithPolicy(pkBytes, req.Policy)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	sigBytes, err := fsutil.ReadFileBounded(req.OutPath, MaxFixedObjBytes, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	f, st, err := fsutil.OpenRegularNoBlock(req.InPath, false)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer f.Close()
	if total != nil {
		total.Store(st.Size())
	}
	ok, err := sign.VerifyStreamErrWithPolicy(vk, &ctxReader{ctx: ctx, r: f, done: done}, []byte(req.Context), sigBytes, req.Policy)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			res.Cancelled = true
			res.Err = "operation cancelled"
			return res
		}
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.SuiteName = vk.Info().Name
	res.BytesProcessed = st.Size()
	res.Verified = ok
	fpSum := sha256.Sum256(vk.Bytes())
	fpHex := hex.EncodeToString(fpSum[:8])
	keyLabel := SanitizeDisplay(filepath.Base(req.KeyPath), 48)
	if !ok {
		res.Err = fmt.Sprintf("SIGNATURE INVALID (%s · key=%s [sha256:%s])", vk.Info().Name, keyLabel, fpHex)
		return res
	}
	res.Summary = fmt.Sprintf("VALID %s over %s · key=%s [sha256:%s]", vk.Info().Name, FormatBytes(st.Size()), keyLabel, fpHex)
	return res
}

func runChmodSK(ctx context.Context, req OpRequest, res OpResult) OpResult {
	f, st, err := fsutil.OpenRegularNoBlock(req.KeyPath, true)
	if err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	defer f.Close()
	// Verify the 16-byte Wire v5 header on the SAME open fd before chmodding
	// (eliminates TOCTOU and ensures only genuine Wire v5 secret keys are modified).
	var hdr [wire.HeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		res.Err = "refusing chmod 0600: file is not a valid Wire v5 secret key"
		return res
	}
	obj, err := wire.InspectHeaderAndSize(hdr[:], st.Size(), 0)
	if err != nil || (obj.ObjType != wire.TypeKEMSecretKey && obj.ObjType != wire.TypeSignSecretKey) {
		res.Err = "refusing chmod 0600: file is not a valid Wire v5 secret key"
		return res
	}
	if ctx.Err() != nil {
		res.Cancelled = true
		res.Err = "operation cancelled"
		return res
	}
	if err := f.Chmod(0o600); err != nil {
		res.Err = SanitizeDisplay(err.Error(), 200)
		return res
	}
	res.OutputPath = req.KeyPath
	res.Summary = fmt.Sprintf("Hardened permissions %04o -> 0600 on %s", st.Mode().Perm(), SanitizeDisplay(req.KeyPath, 80))
	return res
}
