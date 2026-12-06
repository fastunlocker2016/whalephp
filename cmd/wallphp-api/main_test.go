package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mapEnv(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestBuildRuntimeFailClosedWithoutKey(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	if _, err := buildRuntimeFromEnv(mapEnv(map[string]string{}), logger); err == nil {
		t.Fatalf("expected fail-closed error when WALLPHP_ED25519_PRIVATE_KEY_B64 is absent and ephemeral mode is disabled")
	}
}

func TestBuildRuntimeDevEphemeralKeys(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	rt, err := buildRuntimeFromEnv(mapEnv(map[string]string{
		"WALLPHP_DEV_EPHEMERAL_KEYS":    "true",
		"WALLPHP_ADMIN_TOKEN":           "super_secret_admin_tok_do_not_log",
		"WALLPHP_PADDLE_WEBHOOK_SECRET": "pdl_secret_do_not_log",
	}), logger)
	if err != nil {
		t.Fatalf("expected ephemeral dev startup to succeed: %v", err)
	}
	if !rt.ephemeralMode {
		t.Fatalf("expected ephemeralMode=true")
	}

	rec := httptest.NewRecorder()
	rt.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}

	// Logs must NEVER leak secrets!
	logs := logBuf.String()
	for _, secret := range []string{"super_secret_admin_tok_do_not_log", "pdl_secret_do_not_log"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("startup logs leaked secret %q", secret)
		}
	}
}

func TestBuildRuntimeExplicitPrivateKeyAndNoSecretLogging(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	// Missing pepper/salt in non-ephemeral mode must fail closed.
	if _, err := buildRuntimeFromEnv(mapEnv(map[string]string{
		"WALLPHP_ED25519_PRIVATE_KEY_B64": privB64,
	}), logger); err == nil {
		t.Fatalf("expected fail-closed error when WALLPHP_KEY_PEPPER is missing in non-dev mode")
	}

	// Missing WALLPHP_MYSQL_DSN in non-dev mode must fail closed.
	if _, err := buildRuntimeFromEnv(mapEnv(map[string]string{
		"WALLPHP_ED25519_PRIVATE_KEY_B64": privB64,
		"WALLPHP_KEY_PEPPER":              "prod_pepper_secret",
		"WALLPHP_DEVICE_SALT":             "prod_device_salt",
	}), logger); err == nil {
		t.Fatalf("expected fail-closed error when WALLPHP_MYSQL_DSN is missing without WALLPHP_DEV_MEMORY_STORE=true")
	}

	// Full production-style env with explicit dev memory store opt-in succeeds.
	rt, err := buildRuntimeFromEnv(mapEnv(map[string]string{
		"WALLPHP_ED25519_PRIVATE_KEY_B64": privB64,
		"WALLPHP_KEY_ID":                  "prod_key_2026",
		"WALLPHP_KEY_PEPPER":              "prod_pepper_secret",
		"WALLPHP_DEVICE_SALT":             "prod_device_salt",
		"WALLPHP_DEV_MEMORY_STORE":        "true",
		"WALLPHP_ADMIN_TOKEN":             "prod_admin_token",
		"WALLPHP_PADDLE_WEBHOOK_SECRET":   "prod_paddle_secret",
		"WALLPHP_POLAR_WEBHOOK_SECRET":    "prod_polar_secret",
		"WALLPHP_STRIPE_WEBHOOK_SECRET":   "prod_stripe_secret",
	}), logger)
	if err != nil {
		t.Fatalf("expected production-configured runtime to succeed: %v", err)
	}
	if len(rt.enabledBilling) != 3 {
		t.Fatalf("expected 3 enabled billing providers, got %v", rt.enabledBilling)
	}
	if strings.Contains(logBuf.String(), privB64) || strings.Contains(logBuf.String(), "prod_pepper_secret") {
		t.Fatalf("logs leaked private key or pepper")
	}
}
