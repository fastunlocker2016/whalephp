package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/ownerapi"
	mysqlstore "github.com/fastunlocker2016/whalephp/internal/storage/mysql"
	"github.com/fastunlocker2016/whalephp/internal/version"
)

const defaultSigningKeyID = "wallphp_lic_ed25519_2026q4"

type runtimeSettings struct {
	apiCfg         config.OwnerAPIConfig
	server         *ownerapi.Server
	mysqlDB        *mysqlstore.DB
	storageBackend string
	keyID          string
	ephemeralMode  bool
	enabledBilling []string
}

func (r *runtimeSettings) Close() {
	if r != nil && r.mysqlDB != nil {
		_ = r.mysqlDB.Close()
	}
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	rt, err := buildRuntimeFromEnv(os.Getenv, logger)
	if err != nil {
		logger.Error("owner API startup rejected (fail-closed)", slog.String("error", err.Error()))
		os.Exit(1)
	}
	defer rt.Close()

	httpServer := &http.Server{
		Addr:              rt.apiCfg.ListenAddr,
		Handler:           rt.server.Handler(),
		ReadTimeout:       rt.apiCfg.ReadTimeout,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      rt.apiCfg.WriteTimeout,
		IdleTimeout:       rt.apiCfg.IdleTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	buildInfo := version.Current()
	errCh := make(chan error, 1)
	go func() {
		logger.Info("WALLPHP Owner API listening",
			slog.String("version", buildInfo.Version),
			slog.String("commit", buildInfo.Commit),
			slog.String("addr", rt.apiCfg.ListenAddr),
			slog.String("storage_backend", rt.storageBackend),
			slog.String("signing_key_id", rt.keyID),
			slog.Bool("dev_ephemeral_keys", rt.ephemeralMode),
			slog.Any("enabled_billing_providers", rt.enabledBilling),
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
		logger.Info("WALLPHP Owner API stopped cleanly")
	case err := <-errCh:
		if err != nil {
			logger.Error("HTTP server failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}
}

func buildRuntimeFromEnv(getenv func(string) string, logger *slog.Logger) (*runtimeSettings, error) {
	apiCfg := config.DefaultOwnerAPIConfig()
	if addr := strings.TrimSpace(getenv("WALLPHP_LISTEN_ADDR")); addr != "" {
		apiCfg.ListenAddr = addr
	}
	if maxBodyStr := strings.TrimSpace(getenv("WALLPHP_MAX_BODY_BYTES")); maxBodyStr != "" {
		v, err := strconv.ParseInt(maxBodyStr, 10, 64)
		if err != nil || v <= 0 {
			return nil, errors.New("WALLPHP_MAX_BODY_BYTES must be a positive integer")
		}
		apiCfg.MaxBodyBytes = v
	}
	if rlStr := strings.TrimSpace(getenv("WALLPHP_RATE_LIMIT_PER_MIN")); rlStr != "" {
		v, err := strconv.Atoi(rlStr)
		if err != nil || v <= 0 {
			return nil, errors.New("WALLPHP_RATE_LIMIT_PER_MIN must be a positive integer")
		}
		apiCfg.RateLimitPerMinute = v
	}
	if tolStr := strings.TrimSpace(getenv("WALLPHP_WEBHOOK_TOLERANCE")); tolStr != "" {
		d, err := time.ParseDuration(tolStr)
		if err != nil || d <= 0 {
			return nil, errors.New("WALLPHP_WEBHOOK_TOLERANCE must be a positive duration")
		}
		apiCfg.WebhookTolerance = d
	}

	keyID := strings.TrimSpace(getenv("WALLPHP_KEY_ID"))
	if keyID == "" {
		keyID = defaultSigningKeyID
	}

	ephemeralMode := strings.EqualFold(strings.TrimSpace(getenv("WALLPHP_DEV_EPHEMERAL_KEYS")), "true")
	devMemoryStore := ephemeralMode || strings.EqualFold(strings.TrimSpace(getenv("WALLPHP_DEV_MEMORY_STORE")), "true")
	privKeyB64 := strings.TrimSpace(getenv("WALLPHP_ED25519_PRIVATE_KEY_B64"))

	var signer *licensing.Signer
	var err error
	if privKeyB64 != "" {
		privKey, parseErr := licensing.ParsePrivateKeyBase64(privKeyB64)
		if parseErr != nil {
			return nil, errors.New("WALLPHP_ED25519_PRIVATE_KEY_B64 is invalid")
		}
		signer, err = licensing.NewSigner(keyID, privKey)
		if err != nil {
			return nil, fmt.Errorf("initialize Ed25519 signer: %w", err)
		}
	} else if ephemeralMode {
		signer, _, err = licensing.GenerateEphemeralSigner(keyID)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral dev Ed25519 signer: %w", err)
		}
		logger.Warn("ephemeral dev Ed25519 signing key generated; do NOT use WALLPHP_DEV_EPHEMERAL_KEYS=true in production",
			slog.String("signing_key_id", keyID),
		)
	} else {
		return nil, errors.New("WALLPHP_ED25519_PRIVATE_KEY_B64 is required (set WALLPHP_DEV_EPHEMERAL_KEYS=true for ephemeral local dev only)")
	}

	keyPepper := strings.TrimSpace(getenv("WALLPHP_KEY_PEPPER"))
	deviceSalt := strings.TrimSpace(getenv("WALLPHP_DEVICE_SALT"))
	if keyPepper == "" {
		if !ephemeralMode {
			return nil, errors.New("WALLPHP_KEY_PEPPER is required unless WALLPHP_DEV_EPHEMERAL_KEYS=true")
		}
		keyPepper, err = randomHexSecret(16)
		if err != nil {
			return nil, err
		}
	}
	if deviceSalt == "" {
		if !ephemeralMode {
			return nil, errors.New("WALLPHP_DEVICE_SALT is required unless WALLPHP_DEV_EPHEMERAL_KEYS=true")
		}
		deviceSalt, err = randomHexSecret(16)
		if err != nil {
			return nil, err
		}
	}

	var licStore licensing.Store
	var eventStore billing.EventStore
	var mysqlDB *mysqlstore.DB
	storageBackend := "memory-dev"

	mysqlDSN := strings.TrimSpace(getenv("WALLPHP_MYSQL_DSN"))
	if mysqlDSN != "" {
		db, openErr := mysqlstore.Open(context.Background(), mysqlDSN)
		if openErr != nil {
			return nil, fmt.Errorf("connect MySQL 8.x owner database: %w", openErr)
		}
		mysqlDB = db
		licStore = db.Licensing()
		eventStore = db.Webhooks()
		storageBackend = "mysql8"
	} else if devMemoryStore {
		licStore = licensing.NewMemoryStore()
		eventStore = billing.NewMemoryEventStore()
		logger.Warn("using ephemeral in-memory storage backend; configure WALLPHP_MYSQL_DSN for production MySQL 8.x")
	} else {
		return nil, errors.New("WALLPHP_MYSQL_DSN is required in production (set WALLPHP_DEV_MEMORY_STORE=true or WALLPHP_DEV_EPHEMERAL_KEYS=true for local dev only)")
	}

	ring := licensing.NewKeyRing()
	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licStore,
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clock.SystemClock{},
		KeyPepper:  keyPepper,
		DeviceSalt: deviceSalt,
	})
	if err != nil {
		if mysqlDB != nil {
			_ = mysqlDB.Close()
		}
		return nil, fmt.Errorf("initialize licensing service: %w", err)
	}

	registry := billing.NewRegistry()
	if sec := strings.TrimSpace(getenv("WALLPHP_PADDLE_WEBHOOK_SECRET")); sec != "" {
		paddleTol := billing.DefaultPaddleReplayTolerance
		if raw := strings.TrimSpace(getenv("WALLPHP_PADDLE_REPLAY_TOLERANCE")); raw != "" {
			d, parseErr := time.ParseDuration(raw)
			if parseErr != nil || d <= 0 {
				return nil, errors.New("WALLPHP_PADDLE_REPLAY_TOLERANCE must be a positive duration")
			}
			paddleTol = d
		}
		pdl, err := billing.NewPaddleProvider(billing.PaddleConfig{
			WebhookSecret:   sec,
			APIKey:          strings.TrimSpace(getenv("WALLPHP_PADDLE_API_KEY")),
			APIBaseURL:      strings.TrimSpace(getenv("WALLPHP_PADDLE_API_BASE_URL")),
			ReplayTolerance: paddleTol,
		})
		if err != nil {
			return nil, fmt.Errorf("configure paddle provider: %w", err)
		}
		if err := registry.Register(pdl); err != nil {
			return nil, err
		}
	}
	if sec := strings.TrimSpace(getenv("WALLPHP_POLAR_WEBHOOK_SECRET")); sec != "" {
		pol, err := billing.NewPolarProvider(billing.PolarConfig{
			WebhookSecret:   sec,
			AccessToken:     strings.TrimSpace(getenv("WALLPHP_POLAR_ACCESS_TOKEN")),
			APIBaseURL:      strings.TrimSpace(getenv("WALLPHP_POLAR_API_BASE_URL")),
			ReplayTolerance: apiCfg.WebhookTolerance,
		})
		if err != nil {
			return nil, fmt.Errorf("configure polar provider: %w", err)
		}
		if err := registry.Register(pol); err != nil {
			return nil, err
		}
	}
	if sec := strings.TrimSpace(getenv("WALLPHP_STRIPE_WEBHOOK_SECRET")); sec != "" {
		strp, err := billing.NewStripeProvider(billing.StripeConfig{
			WebhookSecret:   sec,
			SecretKey:       strings.TrimSpace(getenv("WALLPHP_STRIPE_SECRET_KEY")),
			APIBaseURL:      strings.TrimSpace(getenv("WALLPHP_STRIPE_API_BASE_URL")),
			ReplayTolerance: apiCfg.WebhookTolerance,
		})
		if err != nil {
			return nil, fmt.Errorf("configure stripe provider: %w", err)
		}
		if err := registry.Register(strp); err != nil {
			return nil, err
		}
	}

	processor, err := billing.NewWebhookProcessor(
		registry,
		eventStore,
		ownerapi.NewLicenseBridge(licSvc),
		clock.SystemClock{},
	)
	if err != nil {
		return nil, fmt.Errorf("initialize webhook processor: %w", err)
	}

	srv, err := ownerapi.NewServer(ownerapi.ServerConfig{
		APIConfig:         apiCfg,
		AdminToken:        strings.TrimSpace(getenv("WALLPHP_ADMIN_TOKEN")),
		TrustProxyHeaders: strings.EqualFold(strings.TrimSpace(getenv("WALLPHP_TRUST_PROXY_HEADERS")), "true"),
		Licensing:         licSvc,
		Webhooks:          processor,
		BillingRegistry:   registry,
		Clock:             clock.SystemClock{},
		Logger:            logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize ownerapi server: %w", err)
	}

	return &runtimeSettings{
		apiCfg:         apiCfg,
		server:         srv,
		mysqlDB:        mysqlDB,
		storageBackend: storageBackend,
		keyID:          keyID,
		ephemeralMode:  ephemeralMode,
		enabledBilling: registry.Names(),
	}, nil
}

func randomHexSecret(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate ephemeral secret: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
