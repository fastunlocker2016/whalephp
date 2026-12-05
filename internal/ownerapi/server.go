package ownerapi

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/version"
)

// ServerConfig configures the hardened Go Owner API HTTP handler.
type ServerConfig struct {
	APIConfig         config.OwnerAPIConfig
	AdminToken        string
	RateLimitBurst    int
	TrustProxyHeaders bool
	Licensing         *licensing.Service
	Webhooks          *billing.WebhookProcessor
	Clock             clock.Clock
	Logger            *slog.Logger
}

// Server exposes the hardened Owner API HTTP handler.
type Server struct {
	handler      http.Handler
	adminToken   []byte
	maxBodyBytes int64
	rateLimiter  *RateLimiter
	licenses     *licensing.Service
	webhooks     *billing.WebhookProcessor
	logger       *slog.Logger
}

// NewServer constructs a hardened Owner API server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Licensing == nil {
		return nil, errors.New("ownerapi: licensing service is required")
	}
	if cfg.Webhooks == nil {
		return nil, errors.New("ownerapi: webhook processor is required")
	}

	defaults := config.DefaultOwnerAPIConfig()
	maxBody := cfg.APIConfig.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaults.MaxBodyBytes
	}
	ratePerMin := cfg.APIConfig.RateLimitPerMinute
	if ratePerMin <= 0 {
		ratePerMin = defaults.RateLimitPerMinute
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	s := &Server{
		adminToken:   []byte(strings.TrimSpace(cfg.AdminToken)),
		maxBodyBytes: maxBody,
		rateLimiter:  NewRateLimiter(ratePerMin, cfg.RateLimitBurst, clk, cfg.TrustProxyHeaders),
		licenses:     cfg.Licensing,
		webhooks:     cfg.Webhooks,
		logger:       logger,
	}

	mux := http.NewServeMux()

	// Static AI policy & opt-out endpoints.
	mux.HandleFunc("GET /robots.txt", s.handleRobotsTxt)
	mux.HandleFunc("GET /.well-known/ai.txt", s.handleWellKnownAITxt)
	mux.HandleFunc("GET /.well-known/ai.json", s.handleWellKnownAIJSON)
	mux.HandleFunc("GET /.well-known/tdmrep.json", s.handleWellKnownTDMRep)

	// Health & public Ed25519 key discovery.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /v1/keys/public", s.handlePublicKeys)

	// Explicit provider-scoped webhook routes (never trust unverified body provider).
	mux.HandleFunc("POST /v1/webhooks/paddle", s.handleWebhook(billing.ProviderPaddle))
	mux.HandleFunc("POST /v1/webhooks/polar", s.handleWebhook(billing.ProviderPolar))
	mux.HandleFunc("POST /v1/webhooks/stripe", s.handleWebhook(billing.ProviderStripe))
	mux.HandleFunc("POST /v1/webhooks/lemon_squeezy", s.handleWebhook(billing.ProviderLemonSqueezy))

	// Client licensing endpoints.
	mux.HandleFunc("POST /v1/licenses/activate", s.handleActivateLicense)
	mux.HandleFunc("POST /v1/licenses/verify", s.handleVerifyLicense)

	// Admin licensing endpoints (constant-time Bearer token authenticated).
	mux.HandleFunc("POST /v1/admin/licenses", s.requireAdminAuth(s.handleAdminIssueLicense))
	mux.HandleFunc("POST /v1/admin/licenses/revoke", s.requireAdminAuth(s.handleAdminRevokeLicense))

	// Middleware order (outermost to innermost):
	// 1. Security & AI opt-out headers (guaranteed on EVERY response including 429/413/401/404)
	// 2. Per-IP token-bucket rate limiter
	// 3. Request router
	s.handler = securityAndAIHeadersMiddleware(s.rateLimitMiddleware(mux))
	return s, nil
}

// Handler returns the root http.Handler for use with http.Server or httptest.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.rateLimiter.ClientIP(r)
		allowed, retryAfter := s.rateLimiter.Allow(ip)
		if !allowed {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded; retry later")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdminAuth enforces fail-closed constant-time Bearer token validation.
// Never logs the supplied or expected token.
func (s *Server) requireAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(s.adminToken) == 0 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "admin authentication not configured")
			return
		}
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wallphp-owner-admin"`)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
			return
		}
		provided := []byte(strings.TrimSpace(strings.TrimPrefix(authHeader, prefix)))
		if len(provided) == 0 || subtle.ConstantTimeCompare(provided, s.adminToken) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="wallphp-owner-admin"`)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "invalid admin credentials")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleRobotsTxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, robotsTxtBody)
}

func (s *Server) handleWellKnownAITxt(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, wellKnownAITxtBody)
}

func (s *Server) handleWellKnownAIJSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, wellKnownAIJSONBody)
}

func (s *Server) handleWellKnownTDMRep(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, wellKnownTDMRepJSONBody)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	info := version.Current()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "wallphp-owner-api",
		"version": info.Version,
		"commit":  info.Commit,
	})
}

func (s *Server) handlePublicKeys(w http.ResponseWriter, _ *http.Request) {
	keys := s.licenses.PublicKeys()
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

func (s *Server) handleWebhook(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := s.readBoundedBody(w, r)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "bad_request", "failed to read webhook body")
			return
		}

		res, err := s.webhooks.ProcessWebhook(r.Context(), provider, r.Header, rawBody)
		if err != nil {
			s.logger.Warn("webhook rejected",
				slog.String("provider", provider),
				slog.String("reason", classifyWebhookError(err)),
			)
			switch {
			case errors.Is(err, billing.ErrDeprecatedProvider):
				writeJSONError(w, http.StatusGone, "deprecated_provider", err.Error())
			case errors.Is(err, billing.ErrUnknownProvider):
				writeJSONError(w, http.StatusNotFound, "provider_not_enabled", "payment provider is not enabled")
			case errors.Is(err, billing.ErrMissingSignature),
				errors.Is(err, billing.ErrInvalidSignature),
				errors.Is(err, billing.ErrReplayAttack):
				writeJSONError(w, http.StatusUnauthorized, "invalid_signature", "webhook signature or timestamp verification failed")
			case errors.Is(err, billing.ErrMalformedPayload),
				errors.Is(err, billing.ErrUnsupportedEvent):
				writeJSONError(w, http.StatusBadRequest, "malformed_payload", "malformed or unsupported webhook event")
			default:
				writeJSONError(w, http.StatusInternalServerError, "processing_error", "failed to process webhook")
			}
			return
		}

		s.logger.Info("webhook processed",
			slog.String("provider", res.Event.Provider),
			slog.String("event_id", res.Event.EventID),
			slog.String("event_type", res.Event.Type),
			slog.Bool("duplicate", res.Duplicate),
			slog.String("action", res.Action),
		)

		writeJSON(w, http.StatusOK, map[string]any{
			"received":   true,
			"provider":   res.Event.Provider,
			"event_id":   res.Event.EventID,
			"event_type": res.Event.Type,
			"duplicate":  res.Duplicate,
			"action":     res.Action,
		})
	}
}

type activateLicenseHTTPRequest struct {
	LicenseKey   string `json:"license_key"`
	LicenseID    string `json:"license_id"`
	DeviceID     string `json:"device_id"`
	DeviceIDHash string `json:"device_id_hash"`
	DeviceLabel  string `json:"device_label"`
	OSFamily     string `json:"os_family"`
	AppVersion   string `json:"app_version"`
}

func (s *Server) handleActivateLicense(w http.ResponseWriter, r *http.Request) {
	var req activateLicenseHTTPRequest
	if !s.decodeBoundedJSON(w, r, &req) {
		return
	}
	res, err := s.licenses.ActivateDevice(r.Context(), licensing.ActivateDeviceRequest{
		RawLicenseKey: req.LicenseKey,
		LicenseID:     req.LicenseID,
		RawDeviceID:   req.DeviceID,
		DeviceIDHash:  req.DeviceIDHash,
		DeviceLabel:   req.DeviceLabel,
		OSFamily:      req.OSFamily,
		AppVersion:    req.AppVersion,
	})
	if err != nil {
		writeLicensingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type verifyLicenseHTTPRequest struct {
	LicenseKey   string `json:"license_key"`
	LicenseID    string `json:"license_id"`
	DeviceID     string `json:"device_id"`
	DeviceIDHash string `json:"device_id_hash"`
}

func (s *Server) handleVerifyLicense(w http.ResponseWriter, r *http.Request) {
	var req verifyLicenseHTTPRequest
	if !s.decodeBoundedJSON(w, r, &req) {
		return
	}
	res, err := s.licenses.VerifyActivation(r.Context(), licensing.VerifyActivationRequest{
		RawLicenseKey: req.LicenseKey,
		LicenseID:     req.LicenseID,
		RawDeviceID:   req.DeviceID,
		DeviceIDHash:  req.DeviceIDHash,
	})
	if err != nil {
		writeLicensingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type adminIssueLicenseHTTPRequest struct {
	ProductCode    string   `json:"product_code"`
	PlanCode       string   `json:"plan_code"`
	CustomerEmail  string   `json:"customer_email"`
	CustomerID     string   `json:"customer_id"`
	ExternalRefs   []string `json:"external_refs"`
	Skills         []string `json:"skills"`
	MaxActivations int      `json:"max_activations"`
	ValidDays      int      `json:"valid_days"`
}

func (s *Server) handleAdminIssueLicense(w http.ResponseWriter, r *http.Request) {
	var req adminIssueLicenseHTTPRequest
	if !s.decodeBoundedJSON(w, r, &req) {
		return
	}
	validFor := time.Duration(req.ValidDays) * 24 * time.Hour
	if validFor <= 0 {
		validFor = 365 * 24 * time.Hour
	}
	customer := firstNonEmpty(req.CustomerEmail, req.CustomerID)
	issued, err := s.licenses.IssueLicense(r.Context(), licensing.IssueLicenseRequest{
		ProductCode:        req.ProductCode,
		PlanCode:           req.PlanCode,
		CustomerIdentifier: customer,
		ExternalRefs:       req.ExternalRefs,
		Skills:             req.Skills,
		MaxActivations:     req.MaxActivations,
		ValidFor:           validFor,
		ActorType:          "user",
		ActorID:            "admin",
	})
	if err != nil {
		writeLicensingError(w, err)
		return
	}
	s.logger.Info("admin issued license",
		slog.String("license_id", issued.License.ID),
		slog.String("product_code", issued.License.ProductCode),
		slog.String("plan_code", issued.License.PlanCode),
	)
	writeJSON(w, http.StatusCreated, issued)
}

type adminRevokeLicenseHTTPRequest struct {
	LicenseID string `json:"license_id"`
	Reason    string `json:"reason"`
}

func (s *Server) handleAdminRevokeLicense(w http.ResponseWriter, r *http.Request) {
	var req adminRevokeLicenseHTTPRequest
	if !s.decodeBoundedJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.LicenseID) == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_input", "license_id is required")
		return
	}
	if err := s.licenses.RevokeLicense(r.Context(), req.LicenseID, "user", "admin", req.Reason); err != nil {
		writeLicensingError(w, err)
		return
	}
	s.logger.Info("admin revoked license", slog.String("license_id", strings.TrimSpace(req.LicenseID)))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     licensing.StatusRevoked,
		"license_id": strings.TrimSpace(req.LicenseID),
	})
}

func (s *Server) readBoundedBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

func (s *Server) decodeBoundedJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	raw, err := s.readBoundedBody(w, r)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size")
			return false
		}
		writeJSONError(w, http.StatusBadRequest, "bad_request", "failed to read request body")
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON matching schema")
		return false
	}
	return true
}

func writeLicensingError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, licensing.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, "invalid_input", err.Error())
	case errors.Is(err, licensing.ErrLicenseNotFound), errors.Is(err, licensing.ErrActivationNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, licensing.ErrActivationLimitReached):
		writeJSONError(w, http.StatusConflict, "activation_limit_reached", err.Error())
	case errors.Is(err, licensing.ErrLicenseRevoked),
		errors.Is(err, licensing.ErrLicenseSuspended),
		errors.Is(err, licensing.ErrLicenseExpired),
		errors.Is(err, licensing.ErrLicenseNotActive),
		errors.Is(err, licensing.ErrActivationNotActive):
		writeJSONError(w, http.StatusForbidden, "license_inactive", err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "licensing operation failed")
	}
}

func classifyWebhookError(err error) string {
	switch {
	case errors.Is(err, billing.ErrDeprecatedProvider):
		return "deprecated_provider"
	case errors.Is(err, billing.ErrUnknownProvider):
		return "unknown_provider"
	case errors.Is(err, billing.ErrMissingSignature):
		return "missing_signature"
	case errors.Is(err, billing.ErrInvalidSignature):
		return "invalid_signature"
	case errors.Is(err, billing.ErrReplayAttack):
		return "replay_attack"
	case errors.Is(err, billing.ErrMalformedPayload):
		return "malformed_payload"
	case errors.Is(err, billing.ErrUnsupportedEvent):
		return "unsupported_event"
	default:
		return fmt.Sprintf("error:%T", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
