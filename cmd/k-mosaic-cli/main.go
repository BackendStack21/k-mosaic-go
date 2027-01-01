// Command k-mosaic-cli provides a post-quantum cryptography CLI for kMOSAIC v3
// supporting all 6 strictly orthogonal KEM and Signature suites.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/fsutil"
	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// cliVersion is overridden at release build time via -ldflags "-X main.cliVersion=...".
var cliVersion = "3.1.0"

const (
	maxFixedObjSize    = 64 * 1024         // All fixed Wire v5 PK/CT/Sig objects are <= 54,691 B
	defaultMaxOpenSize = 256 * 1024 * 1024 // Default 256 MiB cap for in-memory seal/open (override via -max-size)
	maxAADFileSize     = 1024 * 1024       // 1 MiB cap for -aad-file
)

type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usageErrorf(format string, args ...any) error {
	return usageError{err: fmt.Errorf(format, args...)}
}

// partialDeleteError signals that seal succeeded and verified the ciphertext on
// disk, but safe-deleting the source plaintext failed (exit code 3).
type partialDeleteError struct{ err error }

func (e partialDeleteError) Error() string { return e.err.Error() }
func (e partialDeleteError) Unwrap() error { return e.err }

func main() {
	// Ensure Ctrl+C / SIGTERM scrubs and removes any in-flight .kmosaic-tmp-* files (A-4).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		fsutil.CleanupPendingTempFiles()
		os.Exit(130)
	}()
	defer fsutil.CleanupPendingTempFiles()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	var err error
	switch cmd {
	case "suites":
		err = cmdSuites(rest, stdout, stderr)
	case "keygen":
		err = cmdKeygen(rest, stdout, stderr)
	case "encaps":
		err = cmdEncaps(rest, stdout, stderr)
	case "decaps":
		err = cmdDecaps(rest, stdout, stderr)
	case "seal":
		err = cmdSeal(rest, stdout, stderr)
	case "open":
		err = cmdOpen(rest, stdout, stderr)
	case "sign":
		err = cmdSign(rest, stdout, stderr)
	case "verify":
		err = cmdVerify(rest, stdout, stderr)
	case "inspect":
		err = cmdInspect(rest, stdout, stderr)
	case "safe-delete":
		err = cmdSafeDelete(rest, stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "k-mosaic-cli v%s (Wire Format v%d)\n", cliVersion, wire.Version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", fsutil.SanitizeTerminal(cmd))
		printUsage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// Never exit 0 on `verify ... -h` so scripts checking exit code 0
			// cannot mistake help output for a valid signature (A-8).
			if cmd == "verify" {
				return 2
			}
			return 0
		}
		fmt.Fprintf(stderr, "error: %s\n", fsutil.SanitizeTerminal(err.Error()))
		var ue usageError
		if errors.As(err, &ue) {
			return 2
		}
		var pde partialDeleteError
		if errors.As(err, &pde) {
			return 3
		}
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `k-mosaic-cli v%s — Post-Quantum Composite Cryptography (D-SKEM, KMOS3-Envelope, TE-SIG)

Usage:
  k-mosaic-cli <command> [flags]

Commands:
  suites       List all registered v3 KEM and Signature cipher suites
  keygen       Generate a KEM or Signature keypair (208 B Wire v5 secret key)
  encaps       Encapsulate a 32-byte shared key under a KEM public key (D-SKEM)
  decaps       Decapsulate a 32-byte shared key using a KEM secret key (D-SKEM)
  seal         Encrypt and authenticate a file into a KMOS3-Envelope (optional -delete)
  open         Decrypt and authenticate a KMOS3-Envelope
  sign         Sign a file in a single streaming pass (TE-SIG)
  verify       Verify a TE-SIG signature over a file in a single streaming pass
  inspect      Inspect and validate a Wire Format v5 file header without reading secret payloads
  safe-delete  Encrypt file(s) in place with an ephemeral key, wipe key, obfuscate name, and unlink
  version      Print version information

Run "k-mosaic-cli <command> -h" for command-specific flags.
`, cliVersion)
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err: err}
	}
	return nil
}

func buildPolicy(minCat int, finalizedOnly bool) (suite.Policy, error) {
	if minCat != 3 && minCat != 5 {
		return suite.Policy{}, usageErrorf("invalid -min-cat %d (must be 3 or 5)", minCat)
	}
	return suite.Policy{MinCategory: minCat, FinalizedOnly: finalizedOnly}, nil
}

func cmdSuites(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("suites", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageErrorf("suites accepts no positional arguments")
	}

	fmt.Fprintln(stdout, "KEM Suites (D-SKEM + KMOS3-Envelope):")
	fmt.Fprintf(stdout, "  %-8s %-22s %-4s %-16s %-34s %7s %7s %5s\n",
		"ID", "NAME", "CAT", "STATUS", "LEGS", "PK", "CT", "SK")
	for _, s := range suite.AllKEMSuites() {
		fmt.Fprintf(stdout, "  0x%04x   %-22s L%-3d %-16s %-34s %6dB %6dB %4dB\n",
			uint16(s.ID), s.Name, s.Category, s.Status, s.Leg1Name+" + "+s.Leg2Name,
			s.PKSize(), s.CTSize(), s.SKSize())
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "Signature Suites (TE-SIG, 100% Finalized NIST FIPS 204 + 205):")
	fmt.Fprintf(stdout, "  %-8s %-22s %-4s %-16s %-34s %7s %7s %5s\n",
		"ID", "NAME", "CAT", "STATUS", "LEGS", "PK", "SIG", "SK")
	for _, s := range suite.AllSIGSuites() {
		fmt.Fprintf(stdout, "  0x%04x   %-22s L%-3d %-16s %-34s %6dB %6dB %4dB\n",
			uint16(s.ID), s.Name, s.Category, s.Status, s.Leg1Name+" -> "+s.Leg2Name,
			s.PKSize(), s.SigSize(), s.SKSize())
	}
	return nil
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("type", "kem", "key type: kem or sig")
	suiteName := fs.String("suite", "", "suite name (default: KMOS3-KEM-L5-STD or KMOS3-SIG-L5-FIPS)")
	pkPath := fs.String("pk", "", "output public key path (required)")
	skPath := fs.String("sk", "", "output secret key path (required, mode 0600)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output files")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usageErrorf("keygen accepts no positional arguments")
	}
	if *pkPath == "" || *skPath == "" {
		return usageErrorf("keygen requires -pk and -sk paths")
	}
	if samePath(*pkPath, *skPath) {
		return usageErrorf("-pk and -sk must not refer to the same file")
	}
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force {
		if err := ensureNotExists(*pkPath); err != nil {
			return err
		}
		if err := ensureNotExists(*skPath); err != nil {
			return err
		}
	}

	switch strings.ToLower(*kind) {
	case "kem":
		id := kem.DefaultSuite
		if *suiteName != "" {
			id, err = suite.ParseKEMName(*suiteName)
			if err != nil {
				return err
			}
		}
		ek, dk, err := kem.GenerateKeyWithPolicy(id, policy)
		if err != nil {
			return err
		}
		defer dk.Close()

		skBytes, err := dk.Bytes()
		if err != nil {
			return err
		}
		defer ct.WipeBytes(skBytes)
		// Write PK before SK so a failing -pk path never overwrites or deletes an existing SK (A-5).
		if err := writeFileAtomic(*pkPath, ek.Bytes(), false, *force); err != nil {
			return err
		}
		if err := writeFileAtomic(*skPath, skBytes, true, *force); err != nil {
			if !*force {
				_ = os.Remove(*pkPath)
			}
			return err
		}
		info := ek.Info()
		fmt.Fprintf(stdout, "Generated %s (0x%04x) keypair: pk=%s (%d B), sk=%s (%d B)\n",
			info.Name, uint16(info.ID), fsutil.SanitizeTerminal(*pkPath), info.PKSize(), fsutil.SanitizeTerminal(*skPath), info.SKSize())
		return nil

	case "sig":
		id := sign.DefaultSuite
		if *suiteName != "" {
			id, err = suite.ParseSIGName(*suiteName)
			if err != nil {
				return err
			}
		}
		vk, sk, err := sign.GenerateKeyWithPolicy(id, policy)
		if err != nil {
			return err
		}
		defer sk.Close()

		skBytes, err := sk.Bytes()
		if err != nil {
			return err
		}
		defer ct.WipeBytes(skBytes)
		// Write PK before SK so a failing -pk path never overwrites or deletes an existing SK (A-5).
		if err := writeFileAtomic(*pkPath, vk.Bytes(), false, *force); err != nil {
			return err
		}
		if err := writeFileAtomic(*skPath, skBytes, true, *force); err != nil {
			if !*force {
				_ = os.Remove(*pkPath)
			}
			return err
		}
		info := vk.Info()
		fmt.Fprintf(stdout, "Generated %s (0x%04x) keypair: pk=%s (%d B), sk=%s (%d B)\n",
			info.Name, uint16(info.ID), fsutil.SanitizeTerminal(*pkPath), info.PKSize(), fsutil.SanitizeTerminal(*skPath), info.SKSize())
		return nil

	default:
		return usageErrorf("invalid -type %q (want kem or sig)", *kind)
	}
}

func cmdEncaps(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("encaps", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkPath := fs.String("pk", "", "input KEM public key path (required)")
	ctPath := fs.String("ct", "", "output ciphertext path (required)")
	ssPath := fs.String("ss", "", "optional output shared secret path (mode 0600; prints hex if omitted)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output files")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkPath == "" || *ctPath == "" {
		return usageErrorf("encaps requires -pk and -ct paths")
	}
	if samePath(*pkPath, *ctPath) {
		return usageErrorf("-pk and -ct must not refer to the same file")
	}
	if *ssPath != "" && (samePath(*ctPath, *ssPath) || samePath(*pkPath, *ssPath)) {
		return usageErrorf("-ss must not refer to the same file as -pk or -ct")
	}
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force {
		if err := ensureNotExists(*ctPath); err != nil {
			return err
		}
		if *ssPath != "" {
			if err := ensureNotExists(*ssPath); err != nil {
				return err
			}
		}
	}
	pkBytes, err := readFileBounded(*pkPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	ek, err := kem.ParseEncapsKeyWithPolicy(pkBytes, policy)
	if err != nil {
		return err
	}
	ctBytes, ss, err := kem.EncapsulateWithPolicy(ek, policy)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(ss)
	if err := writeFileAtomic(*ctPath, ctBytes, false, *force); err != nil {
		return err
	}
	if *ssPath != "" {
		if err := writeFileAtomic(*ssPath, ss, true, *force); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Encapsulated %s: ct=%s (%d B), ss=%s (%d B)\n",
			ek.Info().Name, fsutil.SanitizeTerminal(*ctPath), len(ctBytes), fsutil.SanitizeTerminal(*ssPath), len(ss))
	} else {
		if err := writeHexSecret(stdout, ss); err != nil {
			return err
		}
	}
	return nil
}

func cmdDecaps(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("decaps", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skPath := fs.String("sk", "", "input KEM secret key path (required)")
	ctPath := fs.String("ct", "", "input ciphertext path (required)")
	ssPath := fs.String("ss", "", "optional output shared secret path (mode 0600; prints hex if omitted)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *skPath == "" || *ctPath == "" {
		return usageErrorf("decaps requires -sk and -ct paths")
	}
	if *ssPath != "" && (samePath(*skPath, *ssPath) || samePath(*ctPath, *ssPath)) {
		return usageErrorf("-ss must not refer to the same file as -sk or -ct")
	}
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force && *ssPath != "" {
		if err := ensureNotExists(*ssPath); err != nil {
			return err
		}
	}
	skBytes, err := readSecretKeyFile(*skPath, stderr)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(skBytes)
	dk, err := kem.LoadDecapsKeyWithPolicy(skBytes, policy)
	if err != nil {
		return err
	}
	defer dk.Close()

	ctBytes, err := readFileBounded(*ctPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	ss, err := kem.DecapsulateWithPolicy(dk, ctBytes, policy)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(ss)
	if *ssPath != "" {
		if err := writeFileAtomic(*ssPath, ss, true, *force); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Decapsulated %s: ss=%s (%d B)\n", dk.Info().Name, fsutil.SanitizeTerminal(*ssPath), len(ss))
	} else {
		if err := writeHexSecret(stdout, ss); err != nil {
			return err
		}
	}
	return nil
}

func resolveBytesInput(inlineVal, filePath, flagName string, maxLen int64) ([]byte, error) {
	if inlineVal != "" && filePath != "" {
		return nil, usageErrorf("-%s and -%s-file are mutually exclusive", flagName, flagName)
	}
	if filePath != "" {
		return readFileBounded(filePath, maxLen)
	}
	return []byte(inlineVal), nil
}

func cmdSeal(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkPath := fs.String("pk", "", "input KEM public key path (required)")
	inPath := fs.String("in", "", "input plaintext file path (required)")
	outPath := fs.String("out", "", "output envelope path (required)")
	aadStr := fs.String("aad", "", "optional associated authenticated data string")
	aadFile := fs.String("aad-file", "", "optional path to file containing associated authenticated data")
	maxSize := fs.Int64("max-size", defaultMaxOpenSize, "maximum plaintext size in bytes")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	delInput := fs.Bool("delete", false, "safe-delete -in plaintext after sealing and verifying -out on disk")
	passes := fs.Int("passes", 1, "encrypt-overwrite passes when -delete is set (1..32)")
	zeroPass := fs.Bool("zero", false, "append final zero-fill pass when -delete is set")
	allowHardlinks := fs.Bool("allow-hardlinks", false, "allow -delete on hardlinked input files (nlink > 1)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkPath == "" || *inPath == "" || *outPath == "" {
		return usageErrorf("seal requires -pk, -in, and -out paths")
	}
	if *maxSize <= 0 || uint64(*maxSize) > combiner.MaxPlaintextSize {
		return usageErrorf("invalid -max-size %d (must be in [1, %d])", *maxSize, combiner.MaxPlaintextSize)
	}
	if *passes < 1 || *passes > fsutil.MaxSafeDeletePasses {
		return usageErrorf("invalid -passes %d (must be in [1, %d])", *passes, fsutil.MaxSafeDeletePasses)
	}
	if samePath(*pkPath, *outPath) || samePath(*inPath, *outPath) {
		return usageErrorf("-out must not refer to the same file as -pk or -in")
	}
	if *delInput {
		if samePath(*inPath, *pkPath) || (*aadFile != "" && samePath(*inPath, *aadFile)) {
			return usageErrorf("-in must not refer to the same file as -pk or -aad-file when -delete is set")
		}
		if _, _, err := fsutil.PreflightSafeDelete(*inPath, *allowHardlinks); err != nil {
			return err
		}
	}
	aad, err := resolveBytesInput(*aadStr, *aadFile, "aad", maxAADFileSize)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(aad)
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force {
		if err := ensureNotExists(*outPath); err != nil {
			return err
		}
	}
	pkBytes, err := readFileBounded(*pkPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	ek, err := kem.ParseEncapsKeyWithPolicy(pkBytes, policy)
	if err != nil {
		return err
	}
	pt, err := readFileBounded(*inPath, *maxSize)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(pt)
	env, err := kem.SealWithPolicy(ek, pt, aad, policy)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(*outPath, env, false, *force); err != nil {
		return err
	}
	if !*delInput {
		fmt.Fprintf(stdout, "Sealed %d B under %s -> %s (%d B)\n", len(pt), ek.Info().Name, fsutil.SanitizeTerminal(*outPath), len(env))
		return nil
	}

	// Durable on-disk verification gate before touching source plaintext:
	// verify exact size + SHA-512 match AND Wire v5 envelope header/suite.
	if err := fsutil.VerifyFileMatchesBytes(*outPath, env); err != nil {
		return fmt.Errorf("sealed %q failed on-disk verification (source %q preserved): %w", *outPath, *inPath, err)
	}
	hdr, st, err := fsutil.ReadWireHeaderPrefix(*outPath)
	if err != nil {
		return fmt.Errorf("sealed %q header re-read failed (source %q preserved): %w", *outPath, *inPath, err)
	}
	if len(hdr) > len(env) || !bytes.Equal(hdr, env[:len(hdr)]) {
		return fmt.Errorf("sealed %q header mismatch on disk (source %q preserved)", *outPath, *inPath)
	}
	obj, err := wire.InspectHeaderAndSize(hdr, st.Size(), combiner.MaxPlaintextSize)
	if err != nil || obj.ObjType != wire.TypeEnvelope || obj.SuiteID != ek.SuiteID() {
		return fmt.Errorf("sealed %q Wire v5 validation failed (source %q preserved)", *outPath, *inPath)
	}

	delRes, err := fsutil.SafeDelete(*inPath, fsutil.SafeDeleteOptions{
		Passes:         *passes,
		ZeroPass:       *zeroPass,
		AllowHardlinks: *allowHardlinks,
	})
	if err != nil {
		return partialDeleteError{err: fmt.Errorf("sealed and verified %q, but failed to safe-delete %q: %w", *outPath, *inPath, err)}
	}
	if *allowHardlinks && delRes.Nlink > 1 {
		fmt.Fprintf(stderr, "warning: %s had %d hardlinks; remaining links still reference the overwritten inode\n",
			fsutil.SanitizeTerminal(*inPath), delRes.Nlink)
	}
	fmt.Fprintf(stdout, "Sealed %d B under %s -> %s (%d B); safe-deleted %s (%s)\n",
		len(pt), ek.Info().Name, fsutil.SanitizeTerminal(*outPath), len(env),
		fsutil.SanitizeTerminal(*inPath), formatSafeDeleteSummary(delRes))
	return nil
}

func cmdOpen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skPath := fs.String("sk", "", "input KEM secret key path (required)")
	inPath := fs.String("in", "", "input envelope path (required)")
	outPath := fs.String("out", "", "output plaintext path (required, mode 0600)")
	aadStr := fs.String("aad", "", "optional associated authenticated data string")
	aadFile := fs.String("aad-file", "", "optional path to file containing associated authenticated data")
	maxSize := fs.Int64("max-size", defaultMaxOpenSize, "maximum plaintext size in bytes")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *skPath == "" || *inPath == "" || *outPath == "" {
		return usageErrorf("open requires -sk, -in, and -out paths")
	}
	if *maxSize <= 0 || uint64(*maxSize) > combiner.MaxPlaintextSize {
		return usageErrorf("invalid -max-size %d (must be in [1, %d])", *maxSize, combiner.MaxPlaintextSize)
	}
	if samePath(*skPath, *outPath) || samePath(*inPath, *outPath) {
		return usageErrorf("-out must not refer to the same file as -sk or -in")
	}
	aad, err := resolveBytesInput(*aadStr, *aadFile, "aad", maxAADFileSize)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(aad)
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force {
		if err := ensureNotExists(*outPath); err != nil {
			return err
		}
	}

	// Pre-validate the 32-byte Wire v5 Envelope header & size BEFORE loading
	// the payload into memory so oversized or non-envelope inputs fail cleanly (A-3).
	hdr, st, err := fsutil.ReadWireHeaderPrefix(*inPath)
	if err != nil {
		return err
	}
	envObj, err := wire.InspectHeaderAndSize(hdr, st.Size(), uint64(*maxSize))
	if err != nil {
		return fmt.Errorf("invalid envelope header: %w", err)
	}
	if envObj.ObjType != wire.TypeEnvelope {
		return fmt.Errorf("expected Wire v5 Envelope (type=%d), got %s (type=%d)", wire.TypeEnvelope, envObj.TypeName, envObj.ObjType)
	}
	if err := policy.CheckKEM(envObj.SuiteID); err != nil {
		return err
	}

	skBytes, err := readSecretKeyFile(*skPath, stderr)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(skBytes)
	dk, err := kem.LoadDecapsKeyWithPolicy(skBytes, policy)
	if err != nil {
		return err
	}
	defer dk.Close()
	if envObj.SuiteID != dk.SuiteID() {
		return fmt.Errorf("envelope suite 0x%04x does not match secret key suite 0x%04x", uint16(envObj.SuiteID), uint16(dk.SuiteID()))
	}

	maxEnvSize := int64(dk.Info().MinEnvelopeSize()) + *maxSize
	env, err := readFileBounded(*inPath, maxEnvSize)
	if err != nil {
		return err
	}
	pt, err := kem.OpenWithPolicy(dk, env, aad, policy)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(pt)
	if err := writeFileAtomic(*outPath, pt, true, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Opened %s envelope -> %s (%d B)\n", dk.Info().Name, fsutil.SanitizeTerminal(*outPath), len(pt))
	return nil
}

func cmdSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skPath := fs.String("sk", "", "input signature secret key path (required)")
	inPath := fs.String("in", "", "input file to sign (required)")
	outPath := fs.String("out", "", "output signature path (required)")
	ctxStr := fs.String("ctx", "", "optional FIPS domain-separation context (<= 255 bytes)")
	ctxFile := fs.String("ctx-file", "", "optional path to file containing FIPS domain-separation context (<= 255 bytes)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *skPath == "" || *inPath == "" || *outPath == "" {
		return usageErrorf("sign requires -sk, -in, and -out paths")
	}
	if samePath(*skPath, *outPath) || samePath(*inPath, *outPath) {
		return usageErrorf("-out must not refer to the same file as -sk or -in")
	}
	ctxBytes, err := resolveBytesInput(*ctxStr, *ctxFile, "ctx", suite.MaxContextLen)
	if err != nil {
		return err
	}
	if len(ctxBytes) > suite.MaxContextLen {
		return usageErrorf("context length %d exceeds maximum %d bytes", len(ctxBytes), suite.MaxContextLen)
	}
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	if !*force {
		if err := ensureNotExists(*outPath); err != nil {
			return err
		}
	}
	skBytes, err := readSecretKeyFile(*skPath, stderr)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(skBytes)
	sk, err := sign.LoadSignKeyWithPolicy(skBytes, policy)
	if err != nil {
		return err
	}
	defer sk.Close()

	f, _, err := fsutil.OpenRegularNoBlock(*inPath, false)
	if err != nil {
		return err
	}
	sig, err := sign.SignStreamWithPolicy(sk, f, ctxBytes, policy)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := writeFileAtomic(*outPath, sig, false, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Signed %s with %s -> %s (%d B)\n",
		fsutil.SanitizeTerminal(*inPath), sk.Info().Name, fsutil.SanitizeTerminal(*outPath), len(sig))
	return nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkPath := fs.String("pk", "", "input signature public key path (required)")
	inPath := fs.String("in", "", "input file to verify (required)")
	sigPath := fs.String("sig", "", "input signature path (required)")
	ctxStr := fs.String("ctx", "", "optional FIPS domain-separation context (<= 255 bytes)")
	ctxFile := fs.String("ctx-file", "", "optional path to file containing FIPS domain-separation context (<= 255 bytes)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkPath == "" || *inPath == "" || *sigPath == "" {
		return usageErrorf("verify requires -pk, -in, and -sig paths")
	}
	ctxBytes, err := resolveBytesInput(*ctxStr, *ctxFile, "ctx", suite.MaxContextLen)
	if err != nil {
		return err
	}
	if len(ctxBytes) > suite.MaxContextLen {
		return usageErrorf("context length %d exceeds maximum %d bytes", len(ctxBytes), suite.MaxContextLen)
	}
	policy, err := buildPolicy(*minCat, *finalizedOnly)
	if err != nil {
		return err
	}
	pkBytes, err := readFileBounded(*pkPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	vk, err := sign.ParseVerifyKeyWithPolicy(pkBytes, policy)
	if err != nil {
		return err
	}
	sigBytes, err := readFileBounded(*sigPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	f, _, err := fsutil.OpenRegularNoBlock(*inPath, false)
	if err != nil {
		return fmt.Errorf("verify stream error: %w", err)
	}
	defer f.Close()

	ok, err := sign.VerifyStreamErrWithPolicy(vk, f, ctxBytes, sigBytes, policy)
	if err != nil {
		return fmt.Errorf("verify stream error: %w", err)
	}
	fpSum := sha256.Sum256(vk.Bytes())
	fpHex := hex.EncodeToString(fpSum[:8])
	keyLabel := fsutil.SanitizeTerminal(filepath.Base(*pkPath))
	if !ok {
		return fmt.Errorf("signature verification FAILED (key=%s [sha256:%s])", keyLabel, fpHex)
	}
	fmt.Fprintf(stdout, "VALID signature (%s, 0x%04x) · key=%s [sha256:%s]\n",
		vk.Info().Name, uint16(vk.SuiteID()), keyLabel, fpHex)
	return nil
}

// cmdInspect validates a Wire Format v5 file header, object-type/suite-family
// pairing, and exact file length without loading secret payloads or envelope
// bodies into memory.
func cmdInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("inspect requires exactly one file path")
	}
	hdr, st, err := fsutil.ReadWireHeaderPrefix(fs.Arg(0))
	if err != nil {
		return err
	}
	obj, err := wire.InspectHeaderAndSize(hdr, st.Size(), combiner.MaxPlaintextSize)
	if err != nil {
		return err
	}
	if obj.IsKEM {
		kInfo, _ := suite.LookupKEM(obj.SuiteID)
		fmt.Fprintf(stdout, "Object:   %s (type=%d)\nSuite:    %s (0x%04x)\nCategory: NIST L%d (%s)\nLegs:     %s + %s\nSize:     %d B\n",
			obj.TypeName, obj.ObjType, kInfo.Name, uint16(kInfo.ID), kInfo.Category, kInfo.Status, kInfo.Leg1Name, kInfo.Leg2Name, obj.FileSize)
		return nil
	}
	sInfo, _ := suite.LookupSIG(obj.SuiteID)
	fmt.Fprintf(stdout, "Object:   %s (type=%d)\nSuite:    %s (0x%04x)\nCategory: NIST L%d (%s)\nLegs:     %s -> %s\nSize:     %d B\n",
		obj.TypeName, obj.ObjType, sInfo.Name, uint16(sInfo.ID), sInfo.Category, sInfo.Status, sInfo.Leg1Name, sInfo.Leg2Name, obj.FileSize)
	return nil
}

func formatSafeDeleteSummary(res fsutil.SafeDeleteResult) string {
	passWord := "pass"
	if res.Passes != 1 {
		passWord = "passes"
	}
	if res.ZeroPass {
		return fmt.Sprintf("%d B, %d %s+zero", res.Bytes, res.Passes, passWord)
	}
	return fmt.Sprintf("%d B, %d %s", res.Bytes, res.Passes, passWord)
}

// cmdSafeDelete performs best-effort cryptographic erasure (encrypt-in-place
// with an ephemeral destroyed AES-256-CTR key derived via HMAC-SHA-512 XOR
// SHAKE256, fsync, optional zero pass, truncate, filename obfuscation, unlink).
func cmdSafeDelete(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("safe-delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	yes := fs.Bool("yes", false, "confirm irreversible cryptographic erasure (required)")
	passes := fs.Int("passes", 1, "number of ephemeral AES-256-CTR overwrite passes (1..32)")
	zeroPass := fs.Bool("zero", false, "append a final zero-fill overwrite pass before truncating")
	allowHardlinks := fs.Bool("allow-hardlinks", false, "allow safe-deleting files with hardlink count > 1")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return usageErrorf("safe-delete requires at least one file path")
	}
	if *passes < 1 || *passes > fsutil.MaxSafeDeletePasses {
		return usageErrorf("invalid -passes %d (must be in [1, %d])", *passes, fsutil.MaxSafeDeletePasses)
	}
	if !*yes {
		return usageErrorf("safe-delete is irreversible; pass -yes to confirm")
	}
	opts := fsutil.SafeDeleteOptions{
		Passes:         *passes,
		ZeroPass:       *zeroPass,
		AllowHardlinks: *allowHardlinks,
	}
	for _, target := range fs.Args() {
		res, err := fsutil.SafeDelete(target, opts)
		if err != nil {
			return err
		}
		if *allowHardlinks && res.Nlink > 1 {
			fmt.Fprintf(stderr, "warning: %s had %d hardlinks; remaining links still reference the overwritten inode\n",
				fsutil.SanitizeTerminal(target), res.Nlink)
		}
		fmt.Fprintf(stdout, "Safe-deleted %s (%s)\n", fsutil.SanitizeTerminal(target), formatSafeDeleteSummary(res))
	}
	return nil
}

func writeHexSecret(w io.Writer, ss []byte) error {
	var buf [129]byte // up to 64 B -> 128 hex chars + '\n'
	defer ct.WipeBytes(buf[:])
	n := hex.Encode(buf[:], ss)
	buf[n] = '\n'
	_, err := w.Write(buf[:n+1])
	return err
}

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	return fsutil.ReadFileBounded(path, maxBytes, false)
}

func readSecretKeyFile(path string, stderr io.Writer) ([]byte, error) {
	data, broadPerm, perm, err := fsutil.ReadSecretKeyFile(path, suite.SecretKeySize, true)
	if broadPerm {
		fmt.Fprintf(stderr, "warning: secret key %q has overly broad permissions %04o (recommend 0600)\n",
			fsutil.SanitizeTerminal(path), perm)
	}
	return data, err
}

func samePath(a, b string) bool {
	return fsutil.SamePath(a, b)
}

func ensureNotExists(path string) error {
	return fsutil.EnsureNotExists(path)
}

func writeFileAtomic(path string, data []byte, secret, force bool) error {
	return fsutil.WriteFileAtomic(path, data, secret, force)
}
