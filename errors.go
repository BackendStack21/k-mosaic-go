package kmosaic

import "errors"

// Sentinel errors returned across kMOSAIC v3 packages.
// Callers should check errors with errors.Is.
var (
	// ErrInvalidKey is returned when a serialized key cannot be parsed or fails validation.
	ErrInvalidKey = errors.New("kmosaic: invalid key")
	// ErrInvalidCiphertext is returned when a serialized ciphertext cannot be parsed or fails canonicality checks.
	ErrInvalidCiphertext = errors.New("kmosaic: invalid ciphertext")
	// ErrInvalidSignature is returned when a serialized signature cannot be parsed.
	ErrInvalidSignature = errors.New("kmosaic: invalid signature")
	// ErrKeyMismatch is returned when a secret key does not match its embedded or paired public key hash.
	ErrKeyMismatch = errors.New("kmosaic: public key hash mismatch")
	// ErrAuthentication is returned when envelope AEAD or CTX commitment verification fails.
	ErrAuthentication = errors.New("kmosaic: authentication failed")
	// ErrInvalidSuite is returned when a suite ID is unknown or does not match the object type.
	ErrInvalidSuite = errors.New("kmosaic: invalid suite")
	// ErrUnsupportedSuite is returned when a recognized suite ID is not implemented or registered.
	ErrUnsupportedSuite = errors.New("kmosaic: unsupported suite")
	// ErrDeprecatedSuite is returned when a suite is rejected by the caller's cryptographic agility policy.
	ErrDeprecatedSuite = errors.New("kmosaic: suite rejected by policy")
	// ErrInvalidContext is returned when a signature context string exceeds the 255-byte limit.
	ErrInvalidContext = errors.New("kmosaic: context exceeds 255 bytes")
	// ErrMessageTooLarge is returned when a plaintext exceeds the AES-256-GCM limit.
	ErrMessageTooLarge = errors.New("kmosaic: message too large")
	// ErrFaultDetected is returned when mandatory verify-after-sign detects a signing fault.
	ErrFaultDetected = errors.New("kmosaic: signing fault detected by self-verification")
	// ErrClosed is returned when a closed/zeroized key handle is used.
	ErrClosed = errors.New("kmosaic: key handle closed")
)
