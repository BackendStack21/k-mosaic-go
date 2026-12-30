// Command k-mosaic-cli provides a post-quantum cryptography CLI for kMOSAIC v3
// supporting all 6 strictly orthogonal KEM and Signature suites.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/BackendStack21/k-mosaic-go/v3/combiner"
	"github.com/BackendStack21/k-mosaic-go/v3/internal/ct"
	"github.com/BackendStack21/k-mosaic-go/v3/kem"
	"github.com/BackendStack21/k-mosaic-go/v3/sign"
	"github.com/BackendStack21/k-mosaic-go/v3/suite"
	"github.com/BackendStack21/k-mosaic-go/v3/wire"
)

// cliVersion is overridden at release build time via -ldflags "-X main.cliVersion=...".
var cliVersion = "3.0.0"

const (
	maxFixedObjSize = 64 * 1024 // All fixed Wire v5 PK/CT/Sig objects are <= 54,691 B
)

type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usageErrorf(format string, args ...any) error {
	return usageError{err: fmt.Errorf(format, args...)}
}

func main() {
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
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "k-mosaic-cli v%s (Wire Format v%d)\n", cliVersion, wire.Version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		var ue usageError
		if errors.As(err, &ue) {
			return 2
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
  suites    List all registered v3 KEM and Signature cipher suites
  keygen    Generate a KEM or Signature keypair (208 B Wire v5 secret key)
  encaps    Encapsulate a 32-byte shared key under a KEM public key (D-SKEM)
  decaps    Decapsulate a 32-byte shared key using a KEM secret key (D-SKEM)
  seal      Encrypt and authenticate a file into a KMOS3-Envelope (AES-256-GCM + CTX)
  open      Decrypt and authenticate a KMOS3-Envelope
  sign      Sign a file in a single streaming pass (TE-SIG)
  verify    Verify a TE-SIG signature over a file in a single streaming pass
  inspect   Inspect and validate a Wire Format v5 file header without reading secret payloads
  version   Print version information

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
		if err := writeFileAtomic(*skPath, skBytes, true, *force); err != nil {
			return err
		}
		if err := writeFileAtomic(*pkPath, ek.Bytes(), false, *force); err != nil {
			_ = os.Remove(*skPath)
			return err
		}
		info := ek.Info()
		fmt.Fprintf(stdout, "Generated %s (0x%04x) keypair: pk=%s (%d B), sk=%s (%d B)\n",
			info.Name, uint16(info.ID), *pkPath, info.PKSize(), *skPath, info.SKSize())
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
		if err := writeFileAtomic(*skPath, skBytes, true, *force); err != nil {
			return err
		}
		if err := writeFileAtomic(*pkPath, vk.Bytes(), false, *force); err != nil {
			_ = os.Remove(*skPath)
			return err
		}
		info := vk.Info()
		fmt.Fprintf(stdout, "Generated %s (0x%04x) keypair: pk=%s (%d B), sk=%s (%d B)\n",
			info.Name, uint16(info.ID), *pkPath, info.PKSize(), *skPath, info.SKSize())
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
	ctBytes, ss, err := kem.Encapsulate(ek)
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
			ek.Info().Name, *ctPath, len(ctBytes), *ssPath, len(ss))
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
	ss, err := kem.Decapsulate(dk, ctBytes)
	if err != nil {
		return err
	}
	defer ct.WipeBytes(ss)
	if *ssPath != "" {
		if err := writeFileAtomic(*ssPath, ss, true, *force); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Decapsulated %s: ss=%s (%d B)\n", dk.Info().Name, *ssPath, len(ss))
	} else {
		if err := writeHexSecret(stdout, ss); err != nil {
			return err
		}
	}
	return nil
}

func cmdSeal(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkPath := fs.String("pk", "", "input KEM public key path (required)")
	inPath := fs.String("in", "", "input plaintext file path (required)")
	outPath := fs.String("out", "", "output envelope path (required)")
	aadStr := fs.String("aad", "", "optional associated authenticated data string")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkPath == "" || *inPath == "" || *outPath == "" {
		return usageErrorf("seal requires -pk, -in, and -out paths")
	}
	if samePath(*pkPath, *outPath) {
		return usageErrorf("-pk and -out must not refer to the same file")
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
	pkBytes, err := readFileBounded(*pkPath, maxFixedObjSize)
	if err != nil {
		return err
	}
	ek, err := kem.ParseEncapsKeyWithPolicy(pkBytes, policy)
	if err != nil {
		return err
	}
	pt, err := readFileBounded(*inPath, int64(combiner.MaxPlaintextSize))
	if err != nil {
		return err
	}
	defer ct.WipeBytes(pt)
	env, err := kem.Seal(ek, pt, []byte(*aadStr))
	if err != nil {
		return err
	}
	if err := writeFileAtomic(*outPath, env, false, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Sealed %d B under %s -> %s (%d B)\n", len(pt), ek.Info().Name, *outPath, len(env))
	return nil
}

func cmdOpen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skPath := fs.String("sk", "", "input KEM secret key path (required)")
	inPath := fs.String("in", "", "input envelope path (required)")
	outPath := fs.String("out", "", "output plaintext path (required, mode 0600)")
	aadStr := fs.String("aad", "", "optional associated authenticated data string")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	force := fs.Bool("force", false, "overwrite existing output file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *skPath == "" || *inPath == "" || *outPath == "" {
		return usageErrorf("open requires -sk, -in, and -out paths")
	}
	if samePath(*skPath, *outPath) {
		return usageErrorf("-sk and -out must not refer to the same file")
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
	dk, err := kem.LoadDecapsKeyWithPolicy(skBytes, policy)
	if err != nil {
		return err
	}
	defer dk.Close()

	maxEnvSize := int64(dk.Info().MinEnvelopeSize()) + int64(combiner.MaxPlaintextSize)
	env, err := readFileBounded(*inPath, maxEnvSize)
	if err != nil {
		return err
	}
	pt, err := kem.Open(dk, env, []byte(*aadStr))
	if err != nil {
		return err
	}
	defer ct.WipeBytes(pt)
	if err := writeFileAtomic(*outPath, pt, true, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Opened %s envelope -> %s (%d B)\n", dk.Info().Name, *outPath, len(pt))
	return nil
}

func cmdSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skPath := fs.String("sk", "", "input signature secret key path (required)")
	inPath := fs.String("in", "", "input file to sign (required)")
	outPath := fs.String("out", "", "output signature path (required)")
	ctxStr := fs.String("ctx", "", "optional FIPS domain-separation context (<= 255 bytes)")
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
	if len(*ctxStr) > suite.MaxContextLen {
		return usageErrorf("context length %d exceeds maximum %d bytes", len(*ctxStr), suite.MaxContextLen)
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

	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	sig, err := sign.SignStream(sk, f, []byte(*ctxStr))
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
	fmt.Fprintf(stdout, "Signed %s with %s -> %s (%d B)\n", *inPath, sk.Info().Name, *outPath, len(sig))
	return nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkPath := fs.String("pk", "", "input signature public key path (required)")
	inPath := fs.String("in", "", "input file to verify (required)")
	sigPath := fs.String("sig", "", "input signature path (required)")
	ctxStr := fs.String("ctx", "", "optional FIPS domain-separation context (<= 255 bytes)")
	minCat := fs.Int("min-cat", 3, "minimum NIST category policy (3 or 5)")
	finalizedOnly := fs.Bool("finalized-only", false, "require finalized standards only")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkPath == "" || *inPath == "" || *sigPath == "" {
		return usageErrorf("verify requires -pk, -in, and -sig paths")
	}
	if len(*ctxStr) > suite.MaxContextLen {
		return usageErrorf("context length %d exceeds maximum %d bytes", len(*ctxStr), suite.MaxContextLen)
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
	f, err := os.Open(*inPath)
	if err != nil {
		return err
	}
	defer f.Close()

	ok, err := sign.VerifyStreamErr(vk, f, []byte(*ctxStr), sigBytes)
	if err != nil {
		return fmt.Errorf("verify stream error: %w", err)
	}
	if !ok {
		return errors.New("signature verification FAILED")
	}
	fmt.Fprintf(stdout, "VALID signature (%s, 0x%04x)\n", vk.Info().Name, uint16(vk.SuiteID()))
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
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%q is not a regular file", fs.Arg(0))
	}
	fileSize := st.Size()
	if fileSize < wire.HeaderSize {
		return fmt.Errorf("file too short (%d B < %d B Wire v5 header)", fileSize, wire.HeaderSize)
	}

	var hdr [wire.HeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("read Wire v5 header: %w", err)
	}
	objType := hdr[5]
	typeName := objectTypeName(objType)
	if typeName == "" {
		return fmt.Errorf("unknown Wire Format v5 object type %d", objType)
	}
	_, id, _, err := wire.ParseHeader(hdr[:], objType)
	if err != nil {
		return err
	}

	switch objType {
	case wire.TypeKEMPublicKey, wire.TypeKEMSecretKey, wire.TypeKEMCiphertext, wire.TypeEnvelope:
		kInfo, err := suite.LookupKEM(id)
		if err != nil {
			return fmt.Errorf("object type %s requires KEM suite: %w", typeName, err)
		}
		switch objType {
		case wire.TypeKEMPublicKey:
			if fileSize != int64(kInfo.PKSize()) {
				return fmt.Errorf("invalid %s length %d B (want %d B)", typeName, fileSize, kInfo.PKSize())
			}
		case wire.TypeKEMSecretKey:
			if fileSize != int64(kInfo.SKSize()) {
				return fmt.Errorf("invalid %s length %d B (want %d B)", typeName, fileSize, kInfo.SKSize())
			}
		case wire.TypeKEMCiphertext:
			if fileSize != int64(kInfo.CTSize()) {
				return fmt.Errorf("invalid %s length %d B (want %d B)", typeName, fileSize, kInfo.CTSize())
			}
		case wire.TypeEnvelope:
			if fileSize < int64(kInfo.MinEnvelopeSize()) {
				return fmt.Errorf("truncated %s length %d B (minimum %d B)", typeName, fileSize, kInfo.MinEnvelopeSize())
			}
			if uint64(fileSize-int64(kInfo.MinEnvelopeSize())) > combiner.MaxPlaintextSize {
				return fmt.Errorf("%s payload exceeds MaxPlaintextSize (%d B)", typeName, combiner.MaxPlaintextSize)
			}
			var ctHdr [wire.HeaderSize]byte
			if _, err := io.ReadFull(f, ctHdr[:]); err != nil {
				return fmt.Errorf("read embedded envelope CT header: %w", err)
			}
			_, ctID, _, err := wire.ParseHeader(ctHdr[:], wire.TypeKEMCiphertext)
			if err != nil {
				return fmt.Errorf("invalid embedded envelope CT header: %w", err)
			}
			if ctID != id {
				return fmt.Errorf("embedded envelope CT suite 0x%04x does not match envelope suite 0x%04x", uint16(ctID), uint16(id))
			}
		}
		fmt.Fprintf(stdout, "Object:   %s (type=%d)\nSuite:    %s (0x%04x)\nCategory: NIST L%d (%s)\nLegs:     %s + %s\nSize:     %d B\n",
			typeName, objType, kInfo.Name, uint16(kInfo.ID), kInfo.Category, kInfo.Status, kInfo.Leg1Name, kInfo.Leg2Name, fileSize)
		return nil

	case wire.TypeSignPublicKey, wire.TypeSignSecretKey, wire.TypeSignature:
		sInfo, err := suite.LookupSIG(id)
		if err != nil {
			return fmt.Errorf("object type %s requires signature suite: %w", typeName, err)
		}
		var want int64
		switch objType {
		case wire.TypeSignPublicKey:
			want = int64(sInfo.PKSize())
		case wire.TypeSignSecretKey:
			want = int64(sInfo.SKSize())
		case wire.TypeSignature:
			want = int64(sInfo.SigSize())
		}
		if fileSize != want {
			return fmt.Errorf("invalid %s length %d B (want %d B)", typeName, fileSize, want)
		}
		fmt.Fprintf(stdout, "Object:   %s (type=%d)\nSuite:    %s (0x%04x)\nCategory: NIST L%d (%s)\nLegs:     %s -> %s\nSize:     %d B\n",
			typeName, objType, sInfo.Name, uint16(sInfo.ID), sInfo.Category, sInfo.Status, sInfo.Leg1Name, sInfo.Leg2Name, fileSize)
		return nil
	default:
		return fmt.Errorf("unknown Wire Format v5 object type %d", objType)
	}
}

func objectTypeName(t byte) string {
	switch t {
	case wire.TypeKEMPublicKey:
		return "KEM Public Key"
	case wire.TypeKEMSecretKey:
		return "KEM Secret Key"
	case wire.TypeKEMCiphertext:
		return "KEM Ciphertext"
	case wire.TypeEnvelope:
		return "KMOS3-Envelope"
	case wire.TypeSignPublicKey:
		return "Signature Verify Key"
	case wire.TypeSignSecretKey:
		return "Signature Sign Key"
	case wire.TypeSignature:
		return "TE-SIG Signature"
	default:
		return ""
	}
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
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%q is a directory", path)
	}
	if st.Mode().IsRegular() && st.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		ct.WipeBytes(data)
		return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, maxBytes)
	}
	return data, nil
}

func readSecretKeyFile(path string, stderr io.Writer) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%q is a directory", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(stderr, "warning: secret key %q has overly broad permissions %04o (recommend 0600)\n", path, st.Mode().Perm())
	}
	if st.Mode().IsRegular() && st.Size() > suite.SecretKeySize {
		return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, suite.SecretKeySize)
	}
	data, err := io.ReadAll(io.LimitReader(f, suite.SecretKeySize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > suite.SecretKeySize {
		ct.WipeBytes(data)
		return nil, fmt.Errorf("file %q exceeds maximum expected size (%d B)", path, suite.SecretKeySize)
	}
	return data, nil
}

func samePath(a, b string) bool {
	if stA, errA := os.Stat(a); errA == nil {
		if stB, errB := os.Stat(b); errB == nil && os.SameFile(stA, stB) {
			return true
		}
	}
	ca := canonicalizePath(a)
	cb := canonicalizePath(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func canonicalizePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	dir := filepath.Dir(abs)
	base := filepath.Base(abs)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(resolvedDir, base)
	}
	return abs
}

func ensureNotExists(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("refusing to overwrite existing file %q (pass -force to overwrite)", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot stat %q: %w", path, err)
	}
	return nil
}

// writeFileAtomic writes data atomically in path's directory.
//   - secret == true creates the file with strict 0600 permissions.
//   - secret == false creates the file with 0666 masked by the process umask.
//   - force == false links atomically via os.Link (failing on existing files or
//     dangling symlinks without a TOCTOU overwrite window).
//   - force == true atomically replaces path via os.Rename.
func writeFileAtomic(path string, data []byte, secret, force bool) error {
	dir := filepath.Dir(path)
	var suffix [12]byte
	if _, err := io.ReadFull(rand.Reader, suffix[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, ".kmosaic-tmp-"+hex.EncodeToString(suffix[:]))
	perm := os.FileMode(0o666)
	if secret {
		perm = 0o600
	}
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if force {
		if err := os.Rename(tmpPath, path); err != nil {
			return err
		}
		cleanup = false
		return nil
	}
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (pass -force to overwrite)", path)
		}
		return err
	}
	_ = os.Remove(tmpPath)
	cleanup = false
	return nil
}
