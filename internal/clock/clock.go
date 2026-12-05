package clock

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// Clock supplies UTC timestamps and can be replaced in tests for determinism.
type Clock interface {
	Now() time.Time
}

// SystemClock returns real UTC timestamps.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time {
	return time.Now().UTC()
}

// FixedClock always returns a fixed UTC time for deterministic tests.
type FixedClock struct {
	Current time.Time
}

// Now returns the configured fixed UTC timestamp.
func (f FixedClock) Now() time.Time {
	return f.Current.UTC()
}

// IDGenerator produces opaque, non-predictable identifiers.
type IDGenerator interface {
	NewID(prefix string) (string, error)
}

// CryptoIDGenerator creates cryptographically random 128-bit hex identifiers.
type CryptoIDGenerator struct{}

// NewID generates a random ID with an optional short prefix (e.g. "proj_").
func (CryptoIDGenerator) NewID(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	encoded := hex.EncodeToString(raw[:])
	if prefix == "" {
		return encoded, nil
	}
	return prefix + "_" + encoded, nil
}
