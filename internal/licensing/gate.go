package licensing

import (
	"crypto/subtle"
	"fmt"
	"strings"
	"time"
)

// Product tier identifiers for workstation & CLI licensing enforcement.
const (
	TierEvaluation = "evaluation"
	TierPro        = "pro"
	TierEnterprise = "enterprise"
)

// Feature gate identifiers enforced across Desktop RPC, CLI, and automated encryption.
const (
	// Always allowed in Limited Evaluation Mode:
	FeatureInspect  = "inspect"
	FeatureAudit    = "audit"
	FeatureDemoEval = "demo_eval"

	// Paid capabilities requiring a verified Pro or Enterprise hardware-bound .walllic:
	FeatureNativeProtect    = "native_protect"
	FeatureAutoEncrypt      = "auto_encrypt"
	FeatureCodegenMultiLang = "codegen_multilang"
	FeatureWPHP04Hardening  = "wphp04_hardening"
	FeatureAppLicenseMint   = "app_license_mint"
	FeatureCRLMint          = "crl_mint"
)

// VerifyOptions configures hardened workstation verification on top of Verifier.Verify().
type VerifyOptions struct {
	Now                  time.Time
	ExpectedDeviceIDHash string
	RequiredFeatures     []string
	MinWatermarkUTC      time.Time
	CRL                  *SignedRevocationList
	LastOnlineSyncAt     time.Time
	OfflineGraceHours    int
}

// VerifyWithOptions enforces cryptographic signature, KeyRing trust, signed CRL revocation,
// hardware DeviceIDHash binding, monotonic clock-rollback watermark, offline grace period,
// and feature entitlements fail-closed.
func (v *Verifier) VerifyWithOptions(signed SignedEntitlement, opts VerifyOptions) error {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if !opts.MinWatermarkUTC.IsZero() && now.Add(v.clockSkewGrace).Before(opts.MinWatermarkUTC.UTC()) {
		return fmt.Errorf("%w: current UTC %s is earlier than high-water %s",
			ErrClockRollback, now.Format(time.RFC3339), opts.MinWatermarkUTC.UTC().Format(time.RFC3339))
	}

	if err := v.Verify(signed, now); err != nil {
		return err
	}

	if opts.CRL != nil {
		if err := VerifyCRL(v.ring, *opts.CRL, now); err != nil {
			return err
		}
		if opts.CRL.IsKeyRevoked(signed.Payload.KeyID) {
			return fmt.Errorf("%w: %q revoked via signed CRL", ErrRevokedSigningKey, signed.Payload.KeyID)
		}
		if opts.CRL.IsLicenseRevoked(signed.Payload.LicenseID) {
			return fmt.Errorf("%w: %q revoked via signed CRL", ErrLicenseRevoked, signed.Payload.LicenseID)
		}
	}

	if expDev := strings.TrimSpace(opts.ExpectedDeviceIDHash); expDev != "" && strings.TrimSpace(signed.Payload.DeviceIDHash) != "" {
		got := strings.TrimSpace(signed.Payload.DeviceIDHash)
		if len(got) != len(expDev) || subtle.ConstantTimeCompare([]byte(got), []byte(expDev)) != 1 {
			return ErrDeviceMismatch
		}
	}

	graceHours := opts.OfflineGraceHours
	if graceHours <= 0 {
		graceHours = DefaultOfflineGraceHours
	}
	if !opts.LastOnlineSyncAt.IsZero() {
		deadline := opts.LastOnlineSyncAt.UTC().Add(time.Duration(graceHours) * time.Hour)
		if now.After(deadline) {
			return fmt.Errorf("%w: last sync %s exceeded %dh grace window",
				ErrOfflineGraceExceeded, opts.LastOnlineSyncAt.UTC().Format(time.RFC3339), graceHours)
		}
	}

	for _, feat := range opts.RequiredFeatures {
		if !EntitlementHasFeature(signed.Payload, feat) {
			return fmt.Errorf("%w: feature %q not included in plan %q", ErrFeatureNotEntitled, feat, signed.Payload.PlanCode)
		}
	}
	return nil
}

// EffectiveTier maps a license plan code to TierEvaluation, TierPro, or TierEnterprise.
func EffectiveTier(verified bool, planCode string) string {
	if !verified {
		return TierEvaluation
	}
	p := strings.ToLower(strings.TrimSpace(planCode))
	switch {
	case strings.Contains(p, "enterprise") || strings.Contains(p, "studio") || strings.Contains(p, "agency"):
		return TierEnterprise
	case strings.Contains(p, "pro") || strings.Contains(p, "team") || strings.Contains(p, "commercial") || strings.Contains(p, "business"):
		return TierPro
	case strings.Contains(p, "eval") || strings.Contains(p, "free") || p == "":
		return TierEvaluation
	default:
		return TierPro
	}
}

// EntitlementHasFeature determines whether an active verified Entitlement grants feature.
func EntitlementHasFeature(ent Entitlement, feature string) bool {
	feat := strings.ToLower(strings.TrimSpace(feature))
	switch feat {
	case FeatureInspect, FeatureAudit, FeatureDemoEval:
		return true
	}
	for _, s := range ent.Skills {
		sk := strings.ToLower(strings.TrimSpace(s))
		if sk == "*" || sk == feat || sk == "all" {
			return true
		}
	}
	tier := EffectiveTier(ent.Status == StatusActive, ent.PlanCode)
	switch tier {
	case TierEnterprise:
		return true
	case TierPro:
		switch feat {
		case FeatureNativeProtect, FeatureAutoEncrypt, FeatureCodegenMultiLang, FeatureWPHP04Hardening, FeatureAppLicenseMint, FeatureCRLMint:
			return true
		}
	}
	return false
}

// GateDecision describes the fail-closed evaluation of a workstation/CLI feature check.
type GateDecision struct {
	Allowed         bool   `json:"allowed"`
	Tier            string `json:"tier"`
	Feature         string `json:"feature"`
	EvaluationMode  bool   `json:"evaluationMode"`
	LicenseID       string `json:"licenseId,omitempty"`
	PlanCode        string `json:"planCode,omitempty"`
	Reason          string `json:"reason"`
	UpgradeGuidance string `json:"upgradeGuidance,omitempty"`
}

// EvaluateFeatureGate enforces WhalePHP's Limited Evaluation Mode policy:
//   - Read-only inspection, AI/REG security audits, and 7-day watermarked demo runs stay free.
//   - Production encryption, multi-file auto-encrypt export, multi-language codegen, WPHP04
//     hardening, and customer .whalelic/CRL minting require a verified Pro or Enterprise license.
func EvaluateFeatureGate(verified bool, ent *Entitlement, feature string) GateDecision {
	feat := strings.ToLower(strings.TrimSpace(feature))
	if feat == FeatureInspect || feat == FeatureAudit || feat == FeatureDemoEval {
		tier := TierEvaluation
		licID := ""
		plan := "evaluation"
		if verified && ent != nil {
			tier = EffectiveTier(true, ent.PlanCode)
			licID = ent.LicenseID
			plan = ent.PlanCode
		}
		return GateDecision{
			Allowed:        true,
			Tier:           tier,
			Feature:        feat,
			EvaluationMode: !verified,
			LicenseID:      licID,
			PlanCode:       plan,
			Reason:         "allowed under WhalePHP Limited Evaluation / Licensed tier",
		}
	}

	if !verified || ent == nil {
		return GateDecision{
			Allowed:         false,
			Tier:            TierEvaluation,
			Feature:         feat,
			EvaluationMode:  true,
			PlanCode:        "evaluation",
			Reason:          fmt.Sprintf("%v: feature %q requires an active WhalePHP Pro or Enterprise license", ErrLicenseRequiredForProduction, feat),
			UpgradeGuidance: "Activate your WhalePHP license online via Billing & Licensing (`wallphp-cli license activate`) or import a signed .walllic file (`wallphp-cli license import`).",
		}
	}

	tier := EffectiveTier(true, ent.PlanCode)
	if !EntitlementHasFeature(*ent, feat) {
		return GateDecision{
			Allowed:         false,
			Tier:            tier,
			Feature:         feat,
			EvaluationMode:  false,
			LicenseID:       ent.LicenseID,
			PlanCode:        ent.PlanCode,
			Reason:          fmt.Sprintf("%v: plan %q does not entitle %q", ErrFeatureNotEntitled, ent.PlanCode, feat),
			UpgradeGuidance: "Upgrade to WhalePHP Pro or Enterprise to unlock this capability.",
		}
	}

	return GateDecision{
		Allowed:        true,
		Tier:           tier,
		Feature:        feat,
		EvaluationMode: false,
		LicenseID:      ent.LicenseID,
		PlanCode:       ent.PlanCode,
		Reason:         fmt.Sprintf("entitled by verified %s license %s", ent.PlanCode, ent.LicenseID),
	}
}
