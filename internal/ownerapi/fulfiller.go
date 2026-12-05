package ownerapi

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

// LicenseBridge implements billing.LicenseFulfiller backed by licensing.Service,
// keeping internal/billing and internal/licensing decoupled.
type LicenseBridge struct {
	licenses *licensing.Service
}

// NewLicenseBridge creates a bridge translating verified billing events into
// authoritative licensing mutations.
func NewLicenseBridge(licenses *licensing.Service) *LicenseBridge {
	return &LicenseBridge{licenses: licenses}
}

// GrantEntitlement provisions a new license for a verified paid order or active
// subscription, guarding against resurrecting an already-revoked license.
func (b *LicenseBridge) GrantEntitlement(ctx context.Context, ev billing.NormalizedEvent) error {
	if b == nil || b.licenses == nil {
		return nil
	}
	refs := ev.ExternalRefs()
	if existing, err := b.licenses.FindByExternalRefs(ctx, refs); err == nil {
		// Out-of-order guard: never resurrect a revoked license via a stale grant event.
		if existing.Status == licensing.StatusRevoked {
			return nil
		}
		return nil
	} else if !errors.Is(err, licensing.ErrLicenseNotFound) {
		return err
	}

	productCode := strings.TrimSpace(ev.ProductCode)
	if productCode == "" {
		productCode = "wallphp-desktop"
	}
	planCode := strings.TrimSpace(ev.PlanCode)
	if planCode == "" {
		planCode = "pro-annual"
	}
	customerID := firstNonEmpty(ev.CustomerEmail, ev.CustomerID, ev.UserID, ev.EventID)

	_, err := b.licenses.IssueLicense(ctx, licensing.IssueLicenseRequest{
		ProductCode:        productCode,
		PlanCode:           planCode,
		CustomerIdentifier: customerID,
		ExternalRefs:       refs,
		Skills:             defaultSkillsForPlan(planCode),
		MaxActivations:     defaultActivationsForPlan(planCode),
		ValidFor:           365 * 24 * time.Hour,
		ActorType:          "webhook",
		ActorID:            ev.Provider + ":" + ev.EventID,
	})
	return err
}

// RevokeEntitlement immediately revokes any license linked to ev.
func (b *LicenseBridge) RevokeEntitlement(ctx context.Context, ev billing.NormalizedEvent, reason string) error {
	if b == nil || b.licenses == nil {
		return nil
	}
	lic, err := b.licenses.FindByExternalRefs(ctx, ev.ExternalRefs())
	if errors.Is(err, licensing.ErrLicenseNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return b.licenses.RevokeLicense(ctx, lic.ID, "webhook", ev.Provider+":"+ev.EventID, reason)
}

// SuspendEntitlement suspends any license linked to ev (e.g. past_due/paused).
func (b *LicenseBridge) SuspendEntitlement(ctx context.Context, ev billing.NormalizedEvent, reason string) error {
	if b == nil || b.licenses == nil {
		return nil
	}
	lic, err := b.licenses.FindByExternalRefs(ctx, ev.ExternalRefs())
	if errors.Is(err, licensing.ErrLicenseNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return b.licenses.SuspendLicense(ctx, lic.ID, "webhook", ev.Provider+":"+ev.EventID, reason)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return "anonymous"
}

func defaultSkillsForPlan(planCode string) []string {
	lower := strings.ToLower(planCode)
	if strings.Contains(lower, "team") || strings.Contains(lower, "enterprise") {
		return []string{"laravel-architecture", "ai-policy-hardening", "payment-mor-integration", "php-runtime-validation"}
	}
	return []string{"ai-policy-hardening", "php-runtime-validation"}
}

func defaultActivationsForPlan(planCode string) int {
	lower := strings.ToLower(planCode)
	if strings.Contains(lower, "team") || strings.Contains(lower, "enterprise") {
		return 5
	}
	return 2
}
