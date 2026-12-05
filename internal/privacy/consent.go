package privacy

import "errors"

var (
	// ErrSourceUploadProhibited is returned when a configuration attempts to enable source upload.
	ErrSourceUploadProhibited = errors.New("privacy: automatic or silent source code upload is strictly prohibited")
	// ErrAIEgressProhibited is returned when a configuration attempts to disable AI egress blocking.
	ErrAIEgressProhibited = errors.New("privacy: disabling AI egress blocking is prohibited under local-first zero-AI-egress policy")
	// ErrTelemetryInLocalFirstMode is returned when telemetry is requested while local-first mode is active.
	ErrTelemetryInLocalFirstMode = errors.New("privacy: telemetry cannot be enabled while local_first_only is active")
)

// ConsentState governs WALLPHP's local-first, zero-AI-egress, and optional sync preferences.
type ConsentState struct {
	LocalFirstOnly      bool   `json:"local_first_only"`
	BlockAIEgress       bool   `json:"block_ai_egress"`
	OptionalLicenseSync bool   `json:"optional_license_sync"`
	TelemetryEnabled    bool   `json:"telemetry_enabled"`
	AllowSourceUpload   bool   `json:"allow_source_upload"`
	UpdatedAt           string `json:"updated_at,omitempty"`
}

// DefaultConsentState returns the privacy-preserving defaults:
// LocalFirstOnly=true, BlockAIEgress=true, OptionalLicenseSync=false, TelemetryEnabled=false.
func DefaultConsentState() ConsentState {
	return ConsentState{
		LocalFirstOnly:      true,
		BlockAIEgress:       true,
		OptionalLicenseSync: false,
		TelemetryEnabled:    false,
		AllowSourceUpload:   false,
	}
}

// Validate enforces WALLPHP's non-negotiable privacy invariants, preventing silent
// source code upload and contradictory local-first configurations.
func (c ConsentState) Validate() error {
	if c.AllowSourceUpload {
		return ErrSourceUploadProhibited
	}
	if !c.BlockAIEgress {
		return ErrAIEgressProhibited
	}
	if c.LocalFirstOnly && c.TelemetryEnabled {
		return ErrTelemetryInLocalFirstMode
	}
	return nil
}

// CanUploadSource always returns false; WALLPHP never uploads application source code.
func (c ConsentState) CanUploadSource() bool {
	return false
}

// CanSyncLicenseMetadata returns true only when the user explicitly opted into
// OptionalLicenseSync and the consent state passes validation.
func (c ConsentState) CanSyncLicenseMetadata() bool {
	if err := c.Validate(); err != nil {
		return false
	}
	return c.OptionalLicenseSync
}
