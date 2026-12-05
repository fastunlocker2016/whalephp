-- ============================================================================
-- WALLPHP Owner API — Initial MySQL 8.x Schema Migration
-- File: migrations/mysql/001_initial_owner_schema.sql
-- Reference: docs/02-INFRASTRUCTURE/DATABASE.md
--
-- Security & Privacy Invariants:
--   1. All timestamps are stored in UTC using DATETIME(6).
--   2. NEVER store raw payment card numbers (PAN), CVV, or bank credentials.
--   3. NEVER store plaintext license keys or raw hardware serials; store only
--      salted/peppered SHA-256 hex digests (CHAR(64)).
--   4. NEVER store Ed25519 private signing keys in MySQL; signing_keys holds
--      PUBLIC key metadata only.
--   5. NEVER store customer PHP/Laravel/Go/Rust source code in MySQL.
-- ============================================================================

CREATE TABLE IF NOT EXISTS schema_migrations (
    version         VARCHAR(64)  NOT NULL,
    name            VARCHAR(255) NOT NULL,
    checksum_sha256 CHAR(64)     NOT NULL,
    applied_at      DATETIME(6)  NOT NULL,
    PRIMARY KEY (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 1. users: Owner, admin, support, and customer accounts (Argon2id password_hash).
CREATE TABLE IF NOT EXISTS users (
    id            CHAR(36)                                    NOT NULL,
    email         VARCHAR(255)                                NOT NULL,
    password_hash VARCHAR(255)                                NOT NULL,
    role          ENUM('owner','admin','support','customer')  NOT NULL,
    status        ENUM('active','suspended','deleted')        NOT NULL,
    mfa_enabled   TINYINT(1)                                  NOT NULL DEFAULT 0,
    created_at    DATETIME(6)                                 NOT NULL,
    updated_at    DATETIME(6)                                 NOT NULL,
    deleted_at    DATETIME(6)                                 NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_status_role (status, role),
    CONSTRAINT chk_users_mfa_bool CHECK (mfa_enabled IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 2. products: WALLPHP product catalog (e.g., wallphp-desktop, wallphp-team).
CREATE TABLE IF NOT EXISTS products (
    id          CHAR(36)                    NOT NULL,
    code        VARCHAR(64)                 NOT NULL,
    name        VARCHAR(128)                NOT NULL,
    description TEXT                        NULL,
    status      ENUM('active','archived')   NOT NULL,
    created_at  DATETIME(6)                 NOT NULL,
    updated_at  DATETIME(6)                 NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_products_code (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 3. plans: Provider-agnostic plans mapping WALLPHP entitlements to MoR price IDs.
CREATE TABLE IF NOT EXISTS plans (
    id                      CHAR(36)                                 NOT NULL,
    product_id              CHAR(36)                                 NOT NULL,
    code                    VARCHAR(64)                              NOT NULL,
    name                    VARCHAR(128)                             NOT NULL,
    billing_interval        ENUM('one_time','monthly','annual')      NOT NULL,
    seat_limit              INT UNSIGNED                             NOT NULL DEFAULT 1,
    max_activations         INT UNSIGNED                             NOT NULL DEFAULT 2,
    entitlements_json       JSON                                     NOT NULL,
    provider_price_map_json JSON                                     NOT NULL,
    status                  ENUM('active','grandfathered','archived') NOT NULL,
    created_at              DATETIME(6)                              NOT NULL,
    updated_at              DATETIME(6)                              NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_plans_code (code),
    KEY idx_plans_product_status (product_id, status),
    CONSTRAINT fk_plans_product FOREIGN KEY (product_id) REFERENCES products (id),
    CONSTRAINT chk_plans_positive_limits CHECK (seat_limit >= 1 AND max_activations >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 4. signing_keys: PUBLIC KEY METADATA ONLY. Private keys MUST NEVER exist in MySQL.
CREATE TABLE IF NOT EXISTS signing_keys (
    id                CHAR(36)                                           NOT NULL,
    key_id            VARCHAR(64)                                        NOT NULL,
    algorithm         ENUM('Ed25519')                                    NOT NULL DEFAULT 'Ed25519',
    purpose           ENUM('license','skill_pack','release_manifest')    NOT NULL,
    public_key_pem    TEXT                                               NOT NULL,
    public_key_sha256 CHAR(64)                                           NOT NULL,
    status            ENUM('staged','active','retiring','revoked')       NOT NULL,
    created_at        DATETIME(6)                                        NOT NULL,
    activated_at      DATETIME(6)                                        NULL,
    retired_at        DATETIME(6)                                        NULL,
    revoked_at        DATETIME(6)                                        NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_signing_keys_key_id (key_id),
    UNIQUE KEY uq_signing_keys_pub_sha256 (public_key_sha256),
    KEY idx_signing_keys_purpose_status (purpose, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 5. orders: Provider-agnostic order ledger (PCI-DSS SAQ-A; zero card data).
CREATE TABLE IF NOT EXISTS orders (
    id                   CHAR(36)                                                                   NOT NULL,
    user_id              CHAR(36)                                                                   NOT NULL,
    product_id           CHAR(36)                                                                   NOT NULL,
    plan_id              CHAR(36)                                                                   NOT NULL,
    provider             ENUM('paddle','polar','stripe')                                            NOT NULL,
    provider_order_id    VARCHAR(128)                                                               NOT NULL,
    provider_customer_id VARCHAR(128)                                                               NOT NULL,
    status               ENUM('pending','paid','refunded','partially_refunded','disputed','canceled') NOT NULL,
    currency             CHAR(3)                                                                    NOT NULL,
    amount_minor         BIGINT                                                                     NOT NULL,
    tax_minor            BIGINT                                                                     NOT NULL DEFAULT 0,
    paid_at              DATETIME(6)                                                                NULL,
    refunded_at          DATETIME(6)                                                                NULL,
    created_at           DATETIME(6)                                                                NOT NULL,
    updated_at           DATETIME(6)                                                                NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_orders_provider_order (provider, provider_order_id),
    KEY idx_orders_user_created (user_id, created_at DESC),
    KEY idx_orders_status (status),
    CONSTRAINT fk_orders_user    FOREIGN KEY (user_id)    REFERENCES users (id),
    CONSTRAINT fk_orders_product FOREIGN KEY (product_id) REFERENCES products (id),
    CONSTRAINT fk_orders_plan    FOREIGN KEY (plan_id)    REFERENCES plans (id),
    CONSTRAINT chk_orders_amounts CHECK (amount_minor >= 0 AND tax_minor >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 6. subscriptions: Recurring MoR/PSP subscription periods and reconciliation state.
CREATE TABLE IF NOT EXISTS subscriptions (
    id                       CHAR(36)                                                         NOT NULL,
    user_id                  CHAR(36)                                                         NOT NULL,
    product_id               CHAR(36)                                                         NOT NULL,
    plan_id                  CHAR(36)                                                         NOT NULL,
    provider                 ENUM('paddle','polar','stripe')                                  NOT NULL,
    provider_subscription_id VARCHAR(128)                                                     NOT NULL,
    provider_customer_id     VARCHAR(128)                                                     NOT NULL,
    status                   ENUM('active','trialing','past_due','paused','canceled','expired') NOT NULL,
    quantity                 INT UNSIGNED                                                     NOT NULL DEFAULT 1,
    current_period_start     DATETIME(6)                                                      NOT NULL,
    current_period_end       DATETIME(6)                                                      NOT NULL,
    cancel_at_period_end     TINYINT(1)                                                       NOT NULL DEFAULT 0,
    grace_until              DATETIME(6)                                                      NULL,
    created_at               DATETIME(6)                                                      NOT NULL,
    updated_at               DATETIME(6)                                                      NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_subs_provider_sub (provider, provider_subscription_id),
    KEY idx_subs_user_status (user_id, status),
    KEY idx_subs_period_end (status, current_period_end),
    CONSTRAINT fk_subs_user    FOREIGN KEY (user_id)    REFERENCES users (id),
    CONSTRAINT fk_subs_product FOREIGN KEY (product_id) REFERENCES products (id),
    CONSTRAINT fk_subs_plan    FOREIGN KEY (plan_id)    REFERENCES plans (id),
    CONSTRAINT chk_subs_qty_bool CHECK (quantity >= 1 AND cancel_at_period_end IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 7. payment_events: Strict webhook idempotency ledger storing redacted verified payloads.
CREATE TABLE IF NOT EXISTS payment_events (
    id                    BIGINT UNSIGNED                                    NOT NULL AUTO_INCREMENT,
    provider              ENUM('paddle','polar','stripe')                    NOT NULL,
    provider_event_id     VARCHAR(128)                                       NOT NULL,
    event_type            VARCHAR(128)                                       NOT NULL,
    signature_verified    TINYINT(1)                                         NOT NULL,
    payload_sha256        CHAR(64)                                           NOT NULL,
    payload_redacted_json JSON                                               NOT NULL,
    processing_status     ENUM('received','processed','ignored','failed')    NOT NULL,
    error_summary         VARCHAR(512)                                       NULL,
    received_at           DATETIME(6)                                        NOT NULL,
    processed_at          DATETIME(6)                                        NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_payment_events_dedup (provider, provider_event_id),
    KEY idx_payment_events_status_received (processing_status, received_at),
    CONSTRAINT chk_payment_events_sig CHECK (signature_verified IN (0, 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 8. licenses: Canonical entitlement authority (hashed license key + short prefix only).
CREATE TABLE IF NOT EXISTS licenses (
    id                  CHAR(36)                                                   NOT NULL,
    user_id             CHAR(36)                                                   NOT NULL,
    product_id          CHAR(36)                                                   NOT NULL,
    plan_id             CHAR(36)                                                   NOT NULL,
    order_id            CHAR(36)                                                   NULL,
    subscription_id     CHAR(36)                                                   NULL,
    license_key_hash    CHAR(64)                                                   NOT NULL,
    key_prefix          VARCHAR(16)                                                NOT NULL,
    status              ENUM('active','past_due','suspended','revoked','expired')  NOT NULL,
    max_activations     INT UNSIGNED                                               NOT NULL,
    issued_at           DATETIME(6)                                                NOT NULL,
    expires_at          DATETIME(6)                                                NOT NULL,
    offline_grace_hours INT UNSIGNED                                               NOT NULL DEFAULT 336,
    entitlements_json   JSON                                                       NOT NULL,
    signing_key_id      VARCHAR(64)                                                NOT NULL,
    revoked_at          DATETIME(6)                                                NULL,
    revocation_reason   VARCHAR(255)                                               NULL,
    created_at          DATETIME(6)                                                NOT NULL,
    updated_at          DATETIME(6)                                                NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_licenses_key_hash (license_key_hash),
    KEY idx_licenses_user_status (user_id, status),
    KEY idx_licenses_status_expires (status, expires_at),
    KEY idx_licenses_subscription (subscription_id),
    CONSTRAINT fk_licenses_user         FOREIGN KEY (user_id)         REFERENCES users (id),
    CONSTRAINT fk_licenses_product      FOREIGN KEY (product_id)      REFERENCES products (id),
    CONSTRAINT fk_licenses_plan         FOREIGN KEY (plan_id)         REFERENCES plans (id),
    CONSTRAINT fk_licenses_order        FOREIGN KEY (order_id)        REFERENCES orders (id),
    CONSTRAINT fk_licenses_subscription FOREIGN KEY (subscription_id) REFERENCES subscriptions (id),
    CONSTRAINT fk_licenses_signing_key  FOREIGN KEY (signing_key_id)  REFERENCES signing_keys (key_id),
    CONSTRAINT chk_licenses_max_act     CHECK (max_activations >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 9. activations: Salted device hashes bound to a license.
CREATE TABLE IF NOT EXISTS activations (
    id             CHAR(36)                                    NOT NULL,
    license_id     CHAR(36)                                    NOT NULL,
    device_id_hash CHAR(64)                                    NOT NULL,
    device_label   VARCHAR(128)                                NOT NULL,
    os_family      ENUM('windows','linux','macos','other')     NOT NULL,
    app_version    VARCHAR(32)                                 NOT NULL,
    status         ENUM('active','deactivated','revoked')      NOT NULL,
    activated_at   DATETIME(6)                                 NOT NULL,
    last_seen_at   DATETIME(6)                                 NOT NULL,
    deactivated_at DATETIME(6)                                 NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_activations_license_device (license_id, device_id_hash),
    KEY idx_activations_license_status (license_id, status),
    CONSTRAINT fk_activations_license FOREIGN KEY (license_id) REFERENCES licenses (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- 10. audit_logs: Append-only record of owner, webhook, and system actions.
CREATE TABLE IF NOT EXISTS audit_logs (
    id            BIGINT UNSIGNED                   NOT NULL AUTO_INCREMENT,
    actor_type    ENUM('user','webhook','system')   NOT NULL,
    actor_user_id CHAR(36)                          NULL,
    action        VARCHAR(96)                       NOT NULL,
    target_type   VARCHAR(64)                       NOT NULL,
    target_id     VARCHAR(64)                       NOT NULL,
    request_id    VARCHAR(64)                       NULL,
    ip_hash       CHAR(64)                          NULL,
    metadata_json JSON                              NOT NULL,
    created_at    DATETIME(6)                       NOT NULL,
    PRIMARY KEY (id),
    KEY idx_audit_target (target_type, target_id, created_at DESC),
    KEY idx_audit_created (created_at DESC),
    KEY idx_audit_actor (actor_user_id, created_at DESC),
    CONSTRAINT fk_audit_actor_user FOREIGN KEY (actor_user_id) REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
