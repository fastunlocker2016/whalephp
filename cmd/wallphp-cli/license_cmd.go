package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

func cmdLicense(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printLicenseUsage(stdout)
		return exitOK
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "status":
		return cmdLicenseStatus(rest, stdout, stderr)
	case "activate":
		return cmdLicenseActivate(rest, stdout, stderr)
	case "import", "verify":
		return cmdLicenseImportOrVerify(sub, rest, stdout, stderr)
	case "refresh":
		return cmdLicenseRefresh(rest, stdout, stderr)
	case "deactivate":
		return cmdLicenseDeactivate(rest, stdout, stderr)
	case "sync-crl":
		return cmdLicenseSyncCRL(rest, stdout, stderr)
	case "issue-app-license":
		return cmdLicenseIssueApp(rest, stdout, stderr)
	case "sign-crl":
		return cmdLicenseSignCRL(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown license subcommand %q\n\n", sub)
		printLicenseUsage(stderr)
		return exitError
	}
}

func printLicenseUsage(w io.Writer) {
	fmt.Fprintln(w, "WhalePHP v2.0.0 Licensing & Authority CLI")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  wallphp-cli license status [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license activate --api-url <https://...> --key <WPHP-...> [--label <name>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license import --file <entitlement.walllic> [--pubkey-b64 <b64> --key-id <id>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license verify --file <entitlement.walllic> [--pubkey-b64 <b64> --key-id <id>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license refresh [--api-url <https://...>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license deactivate [--api-url <https://...>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license sync-crl [--api-url <https://...>] [--data-dir <dir>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license issue-app-license --product <id> --plan <plan> [--domains <csv>] [--features <csv>] [--out <app.whalelic>] [--json]")
	fmt.Fprintln(w, "  wallphp-cli license sign-crl --key-id <id> [--revoked-keys <csv>] [--revoked-licenses <csv>] [--out <revocations.sig.json>] [--json]")
}

func openLicenseDesktopApp(dataDir string, extraKeyID, extraPubKeyB64 string) (*app.DesktopApp, error) {
	repoRoot, _ := os.Getwd()
	cfg := config.DefaultDesktopConfig(strings.TrimSpace(dataDir))
	var opts []app.Option
	if strings.TrimSpace(extraPubKeyB64) != "" && strings.TrimSpace(extraKeyID) != "" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(extraPubKeyB64))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid --pubkey-b64 (must be base64-encoded 32-byte Ed25519 public key)")
		}
		ring := licensing.NewKeyRing()
		if err := ring.AddPublicKey(strings.TrimSpace(extraKeyID), ed25519.PublicKey(raw), licensing.KeyStatusActive); err != nil {
			return nil, err
		}
		opts = append(opts, app.WithKeyRing(ring))
	}
	return app.NewDesktopAppWithOptions(cfg, repoRoot, opts...)
}

func cmdLicenseStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	bs, err := desktop.GetBillingStatus()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(bs)
		return exitOK
	}
	fmt.Fprintln(stdout, "WhalePHP Workstation License Status")
	fmt.Fprintf(stdout, "  Status            : %s (tier=%s, evaluationMode=%v)\n", bs.LicenseStatus, bs.Tier, bs.EvaluationMode)
	fmt.Fprintf(stdout, "  Plan              : %s\n", bs.PlanTier)
	if bs.LicenseID != "" {
		fmt.Fprintf(stdout, "  License ID        : %s (key=%s)\n", bs.LicenseID, bs.KeyID)
	}
	fmt.Fprintf(stdout, "  Device Hash       : %s\n", bs.DeviceHashPrefix)
	if bs.MachineFingerprintPrefix != "" {
		fmt.Fprintf(stdout, "  Server Machine FP : %s\n", bs.MachineFingerprintPrefix)
	}
	fmt.Fprintf(stdout, "  Signed CRL Synced : %v (revoked entries=%d)\n", bs.CRLSynced, bs.CRLRevokedCount)
	fmt.Fprintf(stdout, "  Clock Watermark   : %d\n", bs.ClockWatermarkUnix)
	return exitOK
}

func cmdLicenseActivate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license activate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api-url", "", "Owner API base URL (https://... or http://127.0.0.1:...)")
	key := fs.String("key", "", "License key (or set WHALEPHP_LICENSE_KEY env)")
	label := fs.String("label", "", "Human-readable workstation label")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	effKey := strings.TrimSpace(*key)
	if effKey == "" {
		effKey = strings.TrimSpace(os.Getenv("WHALEPHP_LICENSE_KEY"))
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.ActivateLicenseOnline(app.OnlineActivateRequest{
		OwnerAPIURL: strings.TrimSpace(*apiURL),
		LicenseKey:  effKey,
		DeviceLabel: strings.TrimSpace(*label),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: activate failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Verdict: %s | Valid: %v | Tier: %s | Plan: %s\n", res.Verdict, res.Valid, res.Tier, res.PlanCode)
	}
	if !res.Valid {
		return exitError
	}
	return exitOK
}

func cmdLicenseImportOrVerify(sub string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Path to signed .walllic entitlement JSON file")
	keyID := fs.String("key-id", "", "Optional Ed25519 public key ID to trust")
	pubB64 := fs.String("pubkey-b64", "", "Optional base64 32-byte Ed25519 public key")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(stderr, "error: --file is required")
		return exitError
	}
	raw, err := os.ReadFile(strings.TrimSpace(*filePath))
	if err != nil {
		fmt.Fprintf(stderr, "error: read %s: %v\n", *filePath, err)
		return exitError
	}
	desktop, err := openLicenseDesktopApp(*dataDir, *keyID, *pubB64)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.VerifyLicensePayload(string(raw))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Verdict: %s | Valid: %v | Tier: %s | KeyID: %s | Plan: %s\n", res.Verdict, res.Valid, res.Tier, res.KeyID, res.PlanCode)
	}
	if !res.Valid {
		return exitError
	}
	return exitOK
}

func cmdLicenseRefresh(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license refresh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api-url", "", "Optional Owner API base URL override")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.RefreshLicenseOnline(app.OnlineRefreshRequest{OwnerAPIURL: strings.TrimSpace(*apiURL)})
	if err != nil {
		fmt.Fprintf(stderr, "error: refresh failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Verdict: %s | Valid: %v | Tier: %s\n", res.Verdict, res.Valid, res.Tier)
	}
	if !res.Valid {
		return exitError
	}
	return exitOK
}

func cmdLicenseDeactivate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license deactivate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api-url", "", "Optional Owner API base URL override")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	bs, err := desktop.DeactivateLicenseOnline(app.OnlineDeactivateRequest{OwnerAPIURL: strings.TrimSpace(*apiURL)})
	if err != nil {
		fmt.Fprintf(stderr, "error: deactivate failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(bs)
	} else {
		fmt.Fprintf(stdout, "Workstation deactivated. Current status: %s (%s)\n", bs.LicenseStatus, bs.Tier)
	}
	return exitOK
}

func cmdLicenseSyncCRL(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license sync-crl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	apiURL := fs.String("api-url", "", "Owner API base URL")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.SyncRevocationList(strings.TrimSpace(*apiURL))
	if err != nil {
		fmt.Fprintf(stderr, "error: sync-crl failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "CRL Verified: %v | Key: %s | Revoked Keys: %d | Revoked Licenses: %d | Active License Valid: %v\n",
			res.Verified, res.KeyID, res.RevokedKeysCount, res.RevokedLicenseCount, res.ActiveLicenseValid)
	}
	return exitOK
}

func splitCSVFlag(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func cmdLicenseIssueApp(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license issue-app-license", flag.ContinueOnError)
	fs.SetOutput(stderr)
	licenseID := fs.String("license-id", "", "Optional explicit runtime license ID")
	productID := fs.String("product", "", "Product ID bound into protected PHP artifacts (required)")
	plan := fs.String("plan", "pro", "Customer runtime plan code")
	customer := fs.String("customer", "", "Customer identifier (stored only as salted hash)")
	domains := fs.String("domains", "", "Comma-separated allowed hostnames (e.g. app.example.com,*.example.com)")
	ips := fs.String("ips", "", "Comma-separated allowed server IPs")
	features := fs.String("features", "", "Comma-separated entitled PHP feature flags")
	machineFP := fs.String("machine-fp", "", "Optional 64-char SHA-256 server machine fingerprint")
	validDays := fs.Int("valid-days", 365, "Validity period in days")
	keyID := fs.String("key-id", "whalephp-app-k1", "Ed25519 signing key ID")
	seedHex := fs.String("signing-seed-hex", "", "Optional 64-char hex Ed25519 signing seed (or WHALEPHP_ENCODER_SIGNING_SEED env)")
	outPath := fs.String("out", "", "Optional output path for .whalelic file")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	effSeed := strings.TrimSpace(*seedHex)
	if effSeed == "" {
		effSeed = strings.TrimSpace(os.Getenv("WHALEPHP_ENCODER_SIGNING_SEED"))
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.IssueRuntimeAppLicense(app.RuntimeAppLicenseRequest{
		LicenseID:                strings.TrimSpace(*licenseID),
		ProductID:                strings.TrimSpace(*productID),
		PlanCode:                 strings.TrimSpace(*plan),
		CustomerIdentifier:       strings.TrimSpace(*customer),
		AllowedDomains:           splitCSVFlag(*domains),
		AllowedServerIPs:         splitCSVFlag(*ips),
		Features:                 splitCSVFlag(*features),
		MachineFingerprintSHA256: strings.TrimSpace(*machineFP),
		ValidDays:                *validDays,
		KeyID:                    strings.TrimSpace(*keyID),
		SigningSeedHex:           effSeed,
		OutputPath:               strings.TrimSpace(*outPath),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: issue-app-license failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Minted .whalelic %s (product=%s, plan=%s, key=%s, pub=%s)\n",
			res.LicenseID, res.ProductID, res.PlanCode, res.KeyID, res.PublicKeyHex)
		if res.OutputPath != "" {
			fmt.Fprintf(stdout, "Written to: %s\n", res.OutputPath)
		}
	}
	return exitOK
}

func cmdLicenseSignCRL(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("license sign-crl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyID := fs.String("key-id", "whalephp-app-k1", "Ed25519 signing key ID")
	seedHex := fs.String("signing-seed-hex", "", "64-char hex Ed25519 signing seed (or WHALEPHP_ENCODER_SIGNING_SEED env)")
	revKeys := fs.String("revoked-keys", "", "Comma-separated revoked signing key IDs")
	revLics := fs.String("revoked-licenses", "", "Comma-separated revoked .whalelic license IDs")
	validDays := fs.Int("valid-days", 30, "CRL validity period in days")
	outPath := fs.String("out", "", "Optional output path for revocations.sig.json")
	dataDir := fs.String("data-dir", "", "WALLPHP workspace data directory")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	effSeed := strings.TrimSpace(*seedHex)
	if effSeed == "" {
		effSeed = strings.TrimSpace(os.Getenv("WHALEPHP_ENCODER_SIGNING_SEED"))
	}
	desktop, err := openLicenseDesktopApp(*dataDir, "", "")
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	defer desktop.Shutdown(context.Background())

	res, err := desktop.SignRevocationListLocal(app.SignCRLRequest{
		KeyID:             strings.TrimSpace(*keyID),
		SigningSeedHex:    effSeed,
		RevokedKeyIDs:     splitCSVFlag(*revKeys),
		RevokedLicenseIDs: splitCSVFlag(*revLics),
		ValidDays:         *validDays,
		OutputPath:        strings.TrimSpace(*outPath),
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: sign-crl failed: %v\n", err)
		return exitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Fprintf(stdout, "Signed CRL (key=%s, validUntil=%s)\n", res.KeyID, res.ValidUntil)
		if res.OutputPath != "" {
			fmt.Fprintf(stdout, "Written to: %s\n", res.OutputPath)
		}
	}
	return exitOK
}
