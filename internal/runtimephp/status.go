package runtimephp

// CompatibilityStatus defines the canonical evidence-backed status vocabulary
// used across WhalePHP runtime checks, preflight diagnostics, and compatibility records.
// Verified is only emitted when backed by real reproducible test execution on the target ABI.
type CompatibilityStatus string

const (
	StatusVerified     CompatibilityStatus = "Verified"
	StatusVendorStated CompatibilityStatus = "Vendor-stated"
	StatusPlanned      CompatibilityStatus = "Planned"
	StatusBlocked      CompatibilityStatus = "Blocked"
	StatusUnsupported  CompatibilityStatus = "Unsupported"
	StatusUnknown      CompatibilityStatus = "Unknown"
)
