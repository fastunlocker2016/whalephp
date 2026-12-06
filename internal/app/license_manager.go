package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/storage/sqlite"
	"github.com/fastunlocker2016/whalephp/internal/version"
)

const (
	maxOwnerAPIResponseBytes = 256 * 1024
	ownerAPIRequestTimeout   = 10 * time.Second
)

type persistedPubKey struct {
	KeyID           string `json:"key_id"`
	PublicKeyBase64 string `json:"public_key_base64"`
	Status          string `json:"status"`
}

func (a *DesktopApp) loadPersistedLicenseState(ctx context.Context) {
	if a.db == nil {
		return
	}
	st, err := a.db.LicenseState().Get(ctx)
	if err != nil {
		// First boot: initialize monotonic clock watermark cleanly
		nowUnix := a.clk.Now().UTC().Unix()
		a.mu.Lock()
		a.watermarkUnix = nowUnix
		devHash := a.deviceIDHash
		a.mu.Unlock()
		_ = a.db.LicenseState().Save(ctx, sqlite.LicenseState{
			DeviceIDHash:           devHash,
			MonotonicWatermarkUnix: nowUnix,
			WatermarkMAC:           licensing.ComputeWatermarkMAC(devHash, nowUnix),
			UpdatedAt:              a.clk.Now().UTC(),
		})
		return
	}

	a.mu.Lock()
	devHash := a.deviceIDHash
	a.ownerAPIURL = strings.TrimSpace(st.OwnerAPIURL)
	a.lastOnlineSyncAt = st.LastOnlineSyncAt
	a.watermarkUnix = st.MonotonicWatermarkUnix
	a.mu.Unlock()

	// Verify HMAC on monotonic clock watermark to detect local SQLite tampering
	if st.MonotonicWatermarkUnix > 0 && !licensing.VerifyWatermarkMAC(devHash, st.MonotonicWatermarkUnix, st.WatermarkMAC) {
		a.mu.Lock()
		a.verifiedLicense = nil
		a.watermarkTampered = true
		a.licenseDiag = "local SQLite license watermark MAC tampered; falling back to Limited Evaluation Mode"
		a.mu.Unlock()
		return
	}

	// Restore cached trusted public keys (public metadata only)
	if strings.TrimSpace(st.PublicKeysJSON) != "" {
		var pks []persistedPubKey
		if err := json.Unmarshal([]byte(st.PublicKeysJSON), &pks); err == nil {
			for _, pk := range pks {
				rawPub, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(pk.PublicKeyBase64))
				if decErr == nil && len(rawPub) == ed25519.PublicKeySize {
					if _, exists := a.keyRing.Lookup(pk.KeyID); !exists {
						_ = a.keyRing.AddPublicKey(pk.KeyID, ed25519.PublicKey(rawPub), pk.Status)
					}
				}
			}
		}
	}

	// Restore cached signed CRL (must verify against KeyRing)
	var crlPtr *licensing.SignedRevocationList
	if strings.TrimSpace(st.SignedCRLJSON) != "" {
		var crl licensing.SignedRevocationList
		if err := json.Unmarshal([]byte(st.SignedCRLJSON), &crl); err == nil {
			if licensing.VerifyCRL(a.keyRing, crl, a.clk.Now().UTC()) == nil {
				crlPtr = &crl
				a.mu.Lock()
				a.cachedCRL = crlPtr
				a.mu.Unlock()
			}
		}
	}

	now := a.clk.Now().UTC()
	// Advance monotonic watermark if current clock is strictly newer
	if now.Unix() > st.MonotonicWatermarkUnix {
		st.MonotonicWatermarkUnix = now.Unix()
		st.WatermarkMAC = licensing.ComputeWatermarkMAC(devHash, st.MonotonicWatermarkUnix)
		st.UpdatedAt = now
		_ = a.db.LicenseState().Save(ctx, st)
		a.mu.Lock()
		a.watermarkUnix = st.MonotonicWatermarkUnix
		a.mu.Unlock()
	}

	if strings.TrimSpace(st.EntitlementJSON) == "" {
		return
	}

	signed, err := parseSignedEntitlementJSON([]byte(st.EntitlementJSON))
	if err != nil {
		return
	}
	verifier, err := licensing.NewVerifier(a.keyRing)
	if err != nil {
		return
	}
	var lastSync time.Time
	if st.LastOnlineSyncAt != nil {
		lastSync = *st.LastOnlineSyncAt
	}
	var minWM time.Time
	if st.MonotonicWatermarkUnix > 0 {
		minWM = time.Unix(st.MonotonicWatermarkUnix, 0).UTC()
	}
	if vErr := verifier.VerifyWithOptions(signed, licensing.VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devHash,
		MinWatermarkUTC:      minWM,
		CRL:                  crlPtr,
		LastOnlineSyncAt:     lastSync,
		OfflineGraceHours:    licensing.DefaultOfflineGraceHours,
	}); vErr != nil {
		a.mu.Lock()
		a.verifiedLicense = nil
		a.licenseDiag = fmt.Sprintf("persisted license rejected fail-closed: %v", vErr)
		a.mu.Unlock()
		return
	}

	norm := signed.Payload.Normalize()
	a.mu.Lock()
	a.verifiedLicense = &norm
	a.licenseDiag = ""
	a.mu.Unlock()
}

func (a *DesktopApp) persistLicenseState(ctx context.Context, entJSON string, crl *licensing.SignedRevocationList, ownerURL string, syncAt *time.Time) {
	if a.db == nil {
		return
	}
	now := a.clk.Now().UTC()
	a.mu.Lock()
	devHash := a.deviceIDHash
	wm := a.watermarkUnix
	if now.Unix() > wm {
		wm = now.Unix()
		a.watermarkUnix = wm
	}
	if ownerURL != "" {
		a.ownerAPIURL = ownerURL
	}
	effOwnerURL := a.ownerAPIURL
	if syncAt != nil {
		ts := syncAt.UTC()
		a.lastOnlineSyncAt = &ts
	}
	effSyncAt := a.lastOnlineSyncAt
	if crl != nil {
		cp := *crl
		a.cachedCRL = &cp
	}
	effCRL := a.cachedCRL
	a.mu.Unlock()

	crlJSON := ""
	if effCRL != nil {
		if b, err := json.Marshal(effCRL); err == nil {
			crlJSON = string(b)
		}
	}
	pks := a.keyRing.PublicKeys()
	persistedKeys := make([]persistedPubKey, 0, len(pks))
	for _, k := range pks {
		persistedKeys = append(persistedKeys, persistedPubKey{
			KeyID:           k.KeyID,
			PublicKeyBase64: k.PublicKeyBase64,
			Status:          k.Status,
		})
	}
	pkJSONBytes, _ := json.Marshal(persistedKeys)

	_ = a.db.LicenseState().Save(ctx, sqlite.LicenseState{
		DeviceIDHash:           devHash,
		EntitlementJSON:        entJSON,
		SignedCRLJSON:          crlJSON,
		PublicKeysJSON:         string(pkJSONBytes),
		OwnerAPIURL:            effOwnerURL,
		LastOnlineSyncAt:       effSyncAt,
		MonotonicWatermarkUnix: wm,
		WatermarkMAC:           licensing.ComputeWatermarkMAC(devHash, wm),
		UpdatedAt:              now,
	})
}

// DeviceIDHash returns this workstation's privacy-preserving salted SHA-256 device hash.
func (a *DesktopApp) DeviceIDHash() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.deviceIDHash
}

// CheckFeatureGate evaluates whether the current workstation license entitles feature
// under WhalePHP's Limited Evaluation Mode policy.
func (a *DesktopApp) CheckFeatureGate(feature string) licensing.GateDecision {
	a.mu.RLock()
	lic := a.verifiedLicense
	tampered := a.watermarkTampered
	a.mu.RUnlock()

	if tampered {
		return licensing.EvaluateFeatureGate(false, nil, feature)
	}
	return licensing.EvaluateFeatureGate(lic != nil, lic, feature)
}

// RequireFeature returns nil if feature is allowed, or a structured fail-closed licensing error.
func (a *DesktopApp) RequireFeature(feature string) error {
	dec := a.CheckFeatureGate(feature)
	if !dec.Allowed {
		return errors.New(dec.Reason)
	}
	return nil
}

func validateOwnerAPIURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("ownerApiUrl must be a valid https:// URL (or http://localhost for local dev)")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "https" {
		return strings.TrimRight(u.String(), "/"), nil
	}
	if scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
		return strings.TrimRight(u.String(), "/"), nil
	}
	return "", errors.New("ownerApiUrl must use https:// (plain http:// is allowed only for localhost/127.0.0.1)")
}

func (a *DesktopApp) fetchOwnerPublicKeys(ctx context.Context, client *http.Client, baseURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/keys/public", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch owner public keys: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOwnerAPIResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("owner API /v1/keys/public returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Keys []persistedPubKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("decode owner public keys: %w", err)
	}
	for _, k := range parsed.Keys {
		rawPub, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(k.PublicKeyBase64))
		if decErr != nil || len(rawPub) != ed25519.PublicKeySize {
			continue
		}
		_ = a.keyRing.AddPublicKey(k.KeyID, ed25519.PublicKey(rawPub), k.Status)
	}
	return nil
}

// ActivateLicenseOnline activates a workstation license key against the WALLPHP Owner API,
// verifies the returned Ed25519 entitlement + signed CRL locally, and persists only the
// signed `.walllic` (NEVER storing the plaintext license key!).
func (a *DesktopApp) ActivateLicenseOnline(req OnlineActivateRequest) (LicenseVerificationResult, error) {
	ctx, cancel := context.WithTimeout(a.baseContext(), ownerAPIRequestTimeout)
	defer cancel()

	baseURL, err := validateOwnerAPIURL(req.OwnerAPIURL)
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	rawKey := strings.TrimSpace(req.LicenseKey)
	if rawKey == "" {
		return LicenseVerificationResult{}, errors.New("licenseKey is required")
	}

	client := &http.Client{Timeout: ownerAPIRequestTimeout}
	if err := a.fetchOwnerPublicKeys(ctx, client, baseURL); err != nil {
		return LicenseVerificationResult{}, err
	}

	label := strings.TrimSpace(req.DeviceLabel)
	if label == "" {
		host, _ := os.Hostname()
		label = host
	}
	if label == "" {
		label = "workstation"
	}

	a.mu.RLock()
	devHash := a.deviceIDHash
	a.mu.RUnlock()

	bodyBytes, _ := json.Marshal(map[string]string{
		"license_key":    rawKey,
		"device_id_hash": devHash,
		"device_label":   label,
		"os_family":      runtime.GOOS,
		"app_version":    version.Current().Version,
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/licenses/activate", bytes.NewReader(bodyBytes))
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return LicenseVerificationResult{}, fmt.Errorf("contact owner API activate: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxOwnerAPIResponseBytes))
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return LicenseVerificationResult{
			Valid:   false,
			Verdict: "ACTIVATION REJECTED",
			Status:  string(runtimephp.StatusBlocked),
			Detail:  fmt.Sprintf("Owner API rejected activation (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody))),
		}, nil
	}

	var actRes licensing.ActivationResult
	if err := json.Unmarshal(respBody, &actRes); err != nil {
		return LicenseVerificationResult{}, fmt.Errorf("decode activation response: %w", err)
	}

	// Best-effort sync CRL before accepting activation
	var crlPtr *licensing.SignedRevocationList
	if crl, crlErr := a.fetchAndVerifyCRL(ctx, client, baseURL); crlErr == nil {
		crlPtr = &crl
	}

	now := a.clk.Now().UTC()
	verifier, err := licensing.NewVerifier(a.keyRing)
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	if vErr := verifier.VerifyWithOptions(actRes.SignedEntitlement, licensing.VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devHash,
		CRL:                  crlPtr,
		LastOnlineSyncAt:     now,
		OfflineGraceHours:    licensing.DefaultOfflineGraceHours,
	}); vErr != nil {
		return LicenseVerificationResult{
			Valid:   false,
			Verdict: "SIGNATURE VERIFICATION FAILED",
			Status:  string(runtimephp.StatusBlocked),
			Detail:  fmt.Sprintf("Owner API returned entitlement that failed local Ed25519 verification: %v", vErr),
		}, nil
	}

	norm := actRes.SignedEntitlement.Payload.Normalize()
	entJSONBytes, _ := json.Marshal(actRes.SignedEntitlement)
	a.mu.Lock()
	a.verifiedLicense = &norm
	a.watermarkTampered = false
	a.licenseDiag = ""
	a.mu.Unlock()
	a.persistLicenseState(ctx, string(entJSONBytes), crlPtr, baseURL, &now)

	return LicenseVerificationResult{
		Valid:          true,
		Verdict:        "ONLINE ACTIVATION VERIFIED (ED25519)",
		Tier:           licensing.EffectiveTier(true, norm.PlanCode),
		LicenseID:      norm.LicenseID,
		KeyID:          norm.KeyID,
		PlanCode:       norm.PlanCode,
		Status:         norm.Status,
		ExpiresAt:      formatOptionalTime(norm.ExpiresAt),
		UnlockedSkills: append([]string{}, norm.Skills...),
		Detail:         norm.OfflineGraceNote,
	}, nil
}

// RefreshLicenseOnline refreshes the active entitlement and signed CRL against Owner API.
func (a *DesktopApp) RefreshLicenseOnline(req OnlineRefreshRequest) (LicenseVerificationResult, error) {
	ctx, cancel := context.WithTimeout(a.baseContext(), ownerAPIRequestTimeout)
	defer cancel()

	a.mu.RLock()
	savedURL := a.ownerAPIURL
	lic := a.verifiedLicense
	devHash := a.deviceIDHash
	a.mu.RUnlock()

	rawURL := strings.TrimSpace(req.OwnerAPIURL)
	if rawURL == "" {
		rawURL = savedURL
	}
	baseURL, err := validateOwnerAPIURL(rawURL)
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	licID := ""
	if lic != nil {
		licID = lic.LicenseID
	}
	if licID == "" && strings.TrimSpace(req.LicenseKey) == "" {
		return LicenseVerificationResult{}, errors.New("no active license to refresh; activate or provide licenseKey")
	}

	client := &http.Client{Timeout: ownerAPIRequestTimeout}
	_ = a.fetchOwnerPublicKeys(ctx, client, baseURL)

	payload, _ := json.Marshal(map[string]string{
		"license_key":    strings.TrimSpace(req.LicenseKey),
		"license_id":     licID,
		"device_id_hash": devHash,
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/licenses/refresh", bytes.NewReader(payload))
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return LicenseVerificationResult{}, fmt.Errorf("contact owner API refresh: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxOwnerAPIResponseBytes))
	if resp.StatusCode == http.StatusForbidden {
		// License revoked or suspended on Owner API -> fail closed immediately!
		a.mu.Lock()
		a.verifiedLicense = nil
		a.licenseDiag = "license revoked or suspended by Owner API"
		a.mu.Unlock()
		if a.db != nil {
			_ = a.db.LicenseState().ClearEntitlement(ctx)
		}
		return LicenseVerificationResult{
			Valid:   false,
			Verdict: "LICENSE REVOKED OR SUSPENDED",
			Status:  string(runtimephp.StatusBlocked),
			Detail:  strings.TrimSpace(string(respBody)),
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return LicenseVerificationResult{}, fmt.Errorf("owner API refresh returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var refRes licensing.VerifyActivationResult
	if err := json.Unmarshal(respBody, &refRes); err != nil {
		return LicenseVerificationResult{}, fmt.Errorf("decode refresh response: %w", err)
	}

	now := a.clk.Now().UTC()
	verifier, err := licensing.NewVerifier(a.keyRing)
	if err != nil {
		return LicenseVerificationResult{}, err
	}
	if vErr := verifier.VerifyWithOptions(refRes.SignedEntitlement, licensing.VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devHash,
		CRL:                  refRes.SignedCRL,
		LastOnlineSyncAt:     now,
		OfflineGraceHours:    licensing.DefaultOfflineGraceHours,
	}); vErr != nil {
		return LicenseVerificationResult{
			Valid:   false,
			Verdict: "REFRESH SIGNATURE FAILED",
			Status:  string(runtimephp.StatusBlocked),
			Detail:  vErr.Error(),
		}, nil
	}

	norm := refRes.SignedEntitlement.Payload.Normalize()
	entJSONBytes, _ := json.Marshal(refRes.SignedEntitlement)
	a.mu.Lock()
	a.verifiedLicense = &norm
	a.watermarkTampered = false
	a.licenseDiag = ""
	a.mu.Unlock()
	a.persistLicenseState(ctx, string(entJSONBytes), refRes.SignedCRL, baseURL, &now)

	return LicenseVerificationResult{
		Valid:          true,
		Verdict:        "LICENSE LEASE REFRESHED (ED25519)",
		Tier:           licensing.EffectiveTier(true, norm.PlanCode),
		LicenseID:      norm.LicenseID,
		KeyID:          norm.KeyID,
		PlanCode:       norm.PlanCode,
		Status:         norm.Status,
		ExpiresAt:      formatOptionalTime(norm.ExpiresAt),
		UnlockedSkills: append([]string{}, norm.Skills...),
		Detail:         norm.OfflineGraceNote,
	}, nil
}

// DeactivateLicenseOnline releases this device's activation seat on the Owner API (when configured)
// and clears the persisted local `.walllic` while preserving the monotonic clock watermark.
func (a *DesktopApp) DeactivateLicenseOnline(req OnlineDeactivateRequest) (BillingStatusResponse, error) {
	ctx, cancel := context.WithTimeout(a.baseContext(), ownerAPIRequestTimeout)
	defer cancel()

	a.mu.RLock()
	savedURL := a.ownerAPIURL
	lic := a.verifiedLicense
	devHash := a.deviceIDHash
	a.mu.RUnlock()

	rawURL := strings.TrimSpace(req.OwnerAPIURL)
	if rawURL == "" {
		rawURL = savedURL
	}
	if rawURL != "" && (lic != nil || strings.TrimSpace(req.LicenseKey) != "") {
		if baseURL, err := validateOwnerAPIURL(rawURL); err == nil {
			licID := ""
			if lic != nil {
				licID = lic.LicenseID
			}
			payload, _ := json.Marshal(map[string]string{
				"license_key":    strings.TrimSpace(req.LicenseKey),
				"license_id":     licID,
				"device_id_hash": devHash,
			})
			client := &http.Client{Timeout: ownerAPIRequestTimeout}
			if httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/licenses/deactivate", bytes.NewReader(payload)); err == nil {
				httpReq.Header.Set("Content-Type", "application/json")
				if resp, err := client.Do(httpReq); err == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}

	a.mu.Lock()
	a.verifiedLicense = nil
	a.licenseDiag = "workstation deactivated; returned to Limited Evaluation Mode"
	a.mu.Unlock()
	if a.db != nil {
		_ = a.db.LicenseState().ClearEntitlement(ctx)
	}
	return a.GetBillingStatus()
}

func (a *DesktopApp) fetchAndVerifyCRL(ctx context.Context, client *http.Client, baseURL string) (licensing.SignedRevocationList, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/revocations", nil)
	if err != nil {
		return licensing.SignedRevocationList{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return licensing.SignedRevocationList{}, fmt.Errorf("fetch owner CRL: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOwnerAPIResponseBytes))
	if err != nil {
		return licensing.SignedRevocationList{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return licensing.SignedRevocationList{}, fmt.Errorf("owner API /v1/revocations returned HTTP %d", resp.StatusCode)
	}
	var crl licensing.SignedRevocationList
	if err := json.Unmarshal(body, &crl); err != nil {
		return licensing.SignedRevocationList{}, fmt.Errorf("decode signed CRL: %w", err)
	}
	if err := licensing.VerifyCRL(a.keyRing, crl, a.clk.Now().UTC()); err != nil {
		return licensing.SignedRevocationList{}, err
	}
	return crl, nil
}

// SyncRevocationList fetches and cryptographically verifies GET /v1/revocations from the Owner API,
// caches it in SQLite, and immediately revokes the active workstation entitlement if listed.
func (a *DesktopApp) SyncRevocationList(ownerAPIURL string) (CRLSyncResult, error) {
	ctx, cancel := context.WithTimeout(a.baseContext(), ownerAPIRequestTimeout)
	defer cancel()

	a.mu.RLock()
	savedURL := a.ownerAPIURL
	lic := a.verifiedLicense
	a.mu.RUnlock()

	rawURL := strings.TrimSpace(ownerAPIURL)
	if rawURL == "" {
		rawURL = savedURL
	}
	baseURL, err := validateOwnerAPIURL(rawURL)
	if err != nil {
		return CRLSyncResult{}, err
	}

	client := &http.Client{Timeout: ownerAPIRequestTimeout}
	_ = a.fetchOwnerPublicKeys(ctx, client, baseURL)

	crl, err := a.fetchAndVerifyCRL(ctx, client, baseURL)
	if err != nil {
		return CRLSyncResult{
			Verified: false,
			Detail:   fmt.Sprintf("CRL verification failed closed: %v", err),
		}, err
	}

	activeValid := lic != nil
	revokedNow := false
	if lic != nil && (crl.IsKeyRevoked(lic.KeyID) || crl.IsLicenseRevoked(lic.LicenseID)) {
		activeValid = false
		revokedNow = true
		a.mu.Lock()
		a.verifiedLicense = nil
		a.licenseDiag = fmt.Sprintf("license %s revoked by signed CRL", lic.LicenseID)
		a.mu.Unlock()
		if a.db != nil {
			_ = a.db.LicenseState().ClearEntitlement(ctx)
		}
	}

	now := a.clk.Now().UTC()
	var entJSON string
	if a.db != nil && !revokedNow {
		if st, stErr := a.db.LicenseState().Get(ctx); stErr == nil {
			entJSON = st.EntitlementJSON
		}
	}
	a.persistLicenseState(ctx, entJSON, &crl, baseURL, &now)

	detail := fmt.Sprintf("Ed25519 signed CRL verified (%d revoked keys, %d revoked licenses).", len(crl.Payload.RevokedKeyIDs), len(crl.Payload.RevokedLicenseIDs))
	if revokedNow {
		detail = fmt.Sprintf("Active workstation license revoked via signed CRL; reverted to Limited Evaluation Mode.")
	}
	return CRLSyncResult{
		Verified:            true,
		KeyID:               crl.Payload.KeyID,
		RevokedKeysCount:    len(crl.Payload.RevokedKeyIDs),
		RevokedLicenseCount: len(crl.Payload.RevokedLicenseIDs),
		ValidUntil:          time.Unix(crl.Payload.ValidUntilUnix, 0).UTC().Format(time.RFC3339),
		ActiveLicenseValid:  activeValid,
		Detail:              detail,
	}, nil
}

// IssueRuntimeAppLicense mints an Ed25519-signed `.whalelic` customer PHP server license
// compatible byte-for-byte with native C/Rust whalephp.so. Requires FeatureAppLicenseMint.
func (a *DesktopApp) IssueRuntimeAppLicense(req RuntimeAppLicenseRequest) (RuntimeAppLicenseResult, error) {
	if err := a.RequireFeature(licensing.FeatureAppLicenseMint); err != nil {
		return RuntimeAppLicenseResult{}, err
	}
	productID := strings.TrimSpace(req.ProductID)
	planCode := strings.TrimSpace(req.PlanCode)
	if productID == "" {
		return RuntimeAppLicenseResult{}, errors.New("productId is required")
	}
	if planCode == "" {
		planCode = "pro"
	}
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" {
		keyID = "whalephp-app-k1"
	}

	var signer *licensing.Signer
	var pub ed25519.PublicKey
	var err error
	generatedNew := false
	seedHex := strings.TrimSpace(req.SigningSeedHex)
	if seedHex != "" {
		seedBytes, decErr := hex.DecodeString(seedHex)
		if decErr != nil || len(seedBytes) != ed25519.SeedSize {
			return RuntimeAppLicenseResult{}, errors.New("signingSeedHex must be a 64-character hex Ed25519 seed")
		}
		priv := ed25519.NewKeyFromSeed(seedBytes)
		signer, err = licensing.NewSigner(keyID, priv)
		if err != nil {
			return RuntimeAppLicenseResult{}, err
		}
		pub = signer.PublicKey()
	} else {
		signer, pub, err = licensing.GenerateEphemeralSigner(keyID)
		if err != nil {
			return RuntimeAppLicenseResult{}, err
		}
		generatedNew = true
	}

	now := a.clk.Now().UTC()
	validDays := req.ValidDays
	if validDays <= 0 {
		validDays = 365
	}
	expiresAt := now.Add(time.Duration(validDays) * 24 * time.Hour)
	licID := strings.TrimSpace(req.LicenseID)
	if licID == "" {
		id, idErr := a.ids.NewID("wlic")
		if idErr != nil {
			return RuntimeAppLicenseResult{}, idErr
		}
		licID = strings.ToUpper(id)
	}

	signed, err := licensing.SignRuntimeLicense(a.baseContext(), signer, licensing.RuntimeLicensePayload{
		AllowedDomains:           req.AllowedDomains,
		AllowedServerIPs:         req.AllowedServerIPs,
		CustomerHash:             licensing.HashCustomer(req.CustomerIdentifier, licensing.DefaultDeviceSalt),
		ExpiresAtUnix:            expiresAt.Unix(),
		Features:                 req.Features,
		IssuedAtUnix:             now.Unix(),
		KeyID:                    keyID,
		LicenseID:                licID,
		MachineFingerprintSHA256: req.MachineFingerprintSHA256,
		MaxPHPID:                 req.MaxPHPID,
		MinPHPID:                 req.MinPHPID,
		NotBeforeUnix:            now.Unix(),
		PlanCode:                 planCode,
		ProductID:                productID,
	})
	if err != nil {
		return RuntimeAppLicenseResult{}, err
	}

	signedBytes, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return RuntimeAppLicenseResult{}, err
	}
	outPath := strings.TrimSpace(req.OutputPath)
	if outPath != "" {
		if err := validateNoTraversalOrNUL(outPath); err != nil {
			return RuntimeAppLicenseResult{}, err
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
			return RuntimeAppLicenseResult{}, err
		}
		if err := os.WriteFile(outPath, append(signedBytes, '\n'), 0o600); err != nil {
			return RuntimeAppLicenseResult{}, err
		}
	}

	return RuntimeAppLicenseResult{
		LicenseID:       signed.Payload.LicenseID,
		ProductID:       signed.Payload.ProductID,
		PlanCode:        signed.Payload.PlanCode,
		KeyID:           signed.Payload.KeyID,
		PublicKeyHex:    hex.EncodeToString(pub),
		ExpiresAt:       expiresAt.Format(time.RFC3339),
		OutputPath:      outPath,
		SignedJSON:      string(signedBytes),
		GeneratedNewKey: generatedNew,
	}, nil
}

// SignRevocationListLocal mints an Ed25519-signed `revocations.sig.json` CRL for PHP servers.
// Requires FeatureCRLMint.
func (a *DesktopApp) SignRevocationListLocal(req SignCRLRequest) (SignCRLResult, error) {
	if err := a.RequireFeature(licensing.FeatureCRLMint); err != nil {
		return SignCRLResult{}, err
	}
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" {
		keyID = "whalephp-app-k1"
	}
	seedHex := strings.TrimSpace(req.SigningSeedHex)
	if seedHex == "" {
		return SignCRLResult{}, errors.New("signingSeedHex (64-char hex Ed25519 seed) is required to sign a CRL")
	}
	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) != ed25519.SeedSize {
		return SignCRLResult{}, errors.New("signingSeedHex must be a 64-character hex Ed25519 seed")
	}
	signer, err := licensing.NewSigner(keyID, ed25519.NewKeyFromSeed(seedBytes))
	if err != nil {
		return SignCRLResult{}, err
	}

	now := a.clk.Now().UTC()
	validDays := req.ValidDays
	if validDays <= 0 {
		validDays = 30
	}
	validUntil := now.Add(time.Duration(validDays) * 24 * time.Hour)
	crl, err := licensing.SignCRL(a.baseContext(), signer, licensing.RevocationListPayload{
		CRLVersion:        1,
		IssuedAtUnix:      now.Unix(),
		KeyID:             keyID,
		RevokedKeyIDs:     req.RevokedKeyIDs,
		RevokedLicenseIDs: req.RevokedLicenseIDs,
		ValidUntilUnix:    validUntil.Unix(),
	})
	if err != nil {
		return SignCRLResult{}, err
	}
	signedBytes, err := json.MarshalIndent(crl, "", "  ")
	if err != nil {
		return SignCRLResult{}, err
	}
	outPath := strings.TrimSpace(req.OutputPath)
	if outPath != "" {
		if err := validateNoTraversalOrNUL(outPath); err != nil {
			return SignCRLResult{}, err
		}
		if err := os.MkdirAll(filepath.Dir(outPath), 0o750); err != nil {
			return SignCRLResult{}, err
		}
		if err := os.WriteFile(outPath, append(signedBytes, '\n'), 0o600); err != nil {
			return SignCRLResult{}, err
		}
	}

	return SignCRLResult{
		KeyID:        keyID,
		PublicKeyHex: hex.EncodeToString(signer.PublicKey()),
		ValidUntil:   validUntil.Format(time.RFC3339),
		OutputPath:   outPath,
		SignedJSON:   string(signedBytes),
	}, nil
}
