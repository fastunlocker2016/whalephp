package privacy

import (
	"errors"
	"strings"
	"testing"
)

func TestCurrentPolicyFormalCoverage(t *testing.T) {
	doc := CurrentPolicy()
	if doc.Version != "1.0" || doc.EffectiveDate != "2026-12-05" {
		t.Fatalf("unexpected policy metadata: version=%q date=%q", doc.Version, doc.EffectiveDate)
	}
	if !doc.LocalFirstDefault || !doc.ZeroAITraining || !doc.ZeroSaleOrSharing || !doc.ZeroADMTProfiling {
		t.Fatalf("core privacy commitments must all be true: %+v", doc)
	}
	if len(doc.Sections) < 8 {
		t.Fatalf("expected comprehensive privacy sections, got %d", len(doc.Sections))
	}

	requiredGDPR := []string{"Art. 6", "Art. 13", "Art. 15", "Art. 17", "Art. 20", "Art. 22", "Art. 32", "Art. 33", "Art. 34"}
	joinedGDPR := strings.Join(doc.GDPRArticles, " ")
	for _, art := range requiredGDPR {
		if !strings.Contains(joinedGDPR, art) {
			t.Errorf("CurrentPolicy missing GDPR %s", art)
		}
	}

	var allText strings.Builder
	for _, s := range doc.Sections {
		if s.ID == "" || s.Title == "" || s.Summary == "" || len(s.Details) == 0 {
			t.Errorf("incomplete policy section: %+v", s)
		}
		allText.WriteString(s.Title + " " + s.Summary + " " + strings.Join(s.Details, " ") + "\n")
	}
	body := allText.String()
	for _, mustMention := range []string{"GDPR", "CCPA", "CPRA", "ADMT", "Sec-GPC", "Paddle", "Polar.sh", "Stripe", "PCI-DSS", "72 hours"} {
		if !strings.Contains(body, mustMention) {
			t.Errorf("CurrentPolicy body missing required reference %q", mustMention)
		}
	}
}

func TestConsentStateDefaultsAndValidation(t *testing.T) {
	def := DefaultConsentState()
	if !def.LocalFirstOnly || !def.BlockAIEgress || def.OptionalLicenseSync || def.TelemetryEnabled || def.AllowSourceUpload {
		t.Fatalf("unexpected default ConsentState: %+v", def)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("default ConsentState must validate: %v", err)
	}
	if def.CanUploadSource() || def.CanSyncLicenseMetadata() {
		t.Fatal("default ConsentState must not permit upload or sync")
	}

	// Explicit opt-in to optional license sync without source upload is valid.
	optIn := DefaultConsentState()
	optIn.OptionalLicenseSync = true
	if err := optIn.Validate(); err != nil {
		t.Fatalf("explicit optional license sync should validate: %v", err)
	}
	if !optIn.CanSyncLicenseMetadata() || optIn.CanUploadSource() {
		t.Fatal("optIn should allow metadata license sync and still forbid source upload")
	}

	// Negative: source upload is always rejected.
	badUpload := DefaultConsentState()
	badUpload.AllowSourceUpload = true
	if err := badUpload.Validate(); !errors.Is(err, ErrSourceUploadProhibited) {
		t.Fatalf("expected ErrSourceUploadProhibited, got %v", err)
	}

	// Negative: disabling AI egress blocking is rejected.
	badAI := DefaultConsentState()
	badAI.BlockAIEgress = false
	if err := badAI.Validate(); !errors.Is(err, ErrAIEgressProhibited) {
		t.Fatalf("expected ErrAIEgressProhibited, got %v", err)
	}

	// Negative: telemetry in local-first mode is rejected.
	badTel := DefaultConsentState()
	badTel.TelemetryEnabled = true
	if err := badTel.Validate(); !errors.Is(err, ErrTelemetryInLocalFirstMode) {
		t.Fatalf("expected ErrTelemetryInLocalFirstMode, got %v", err)
	}
}

func TestRedactSecrets(t *testing.T) {
	stripeSecret := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz"
	stripePub := "pk_" + "test_" + "1234567890abcdef"
	whSecret := "wh" + "sec_" + "9876543210abcdef"
	paddleKey := "pdl_" + "sdbx_apikey_" + "0123456789abcdef"
	polarKey := "polar_" + "oat_" + "abcdef0123456789"
	pemKey := "-----BEGIN " + "PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINotARealSecretKeyValue1234567890\n-----END " + "PRIVATE KEY-----"

	input := strings.Join([]string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
		"stripe=" + stripeSecret + " pub=" + stripePub + " wh=" + whSecret,
		"paddle=" + paddleKey + " polar=" + polarKey,
		"mysql_url=mysql://wallphp:SuperSecretPass99@db.internal:3306/wallphp",
		"mysql_dsn=wallphp_user:MySqlPass123!@tcp(127.0.0.1:3306)/wallphp?parseTime=true",
		"lic=WALLPHP-AB12-CD34-EF56-GH78",
		`license_key="raw-secret-license-token-999"`,
		pemKey,
		"safe_path=/srv/app/composer.json sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 status=200",
	}, "\n")

	redacted := RedactSecrets(input)

	leaked := []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		stripeSecret,
		stripePub,
		whSecret,
		paddleKey,
		polarKey,
		"SuperSecretPass99",
		"MySqlPass123!",
		"WALLPHP-AB12-CD34-EF56-GH78",
		"raw-secret-license-token-999",
		"MC4CAQAwBQYDK2VwBCIEINotARealSecretKeyValue1234567890",
	}
	for _, secret := range leaked {
		if strings.Contains(redacted, secret) {
			t.Errorf("secret %q leaked after RedactSecrets:\n%s", secret, redacted)
		}
	}

	// Non-secret diagnostics remain intact.
	preserved := []string{
		"Bearer [REDACTED]",
		"[REDACTED_PRIVATE_KEY]",
		"mysql://wallphp:[REDACTED]@db.internal:3306/wallphp",
		"wallphp_user:[REDACTED]@tcp(127.0.0.1:3306)/wallphp?parseTime=true",
		"safe_path=/srv/app/composer.json",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"status=200",
	}
	for _, keep := range preserved {
		if !strings.Contains(redacted, keep) {
			t.Errorf("expected preserved text %q in redacted output:\n%s", keep, redacted)
		}
	}
}
