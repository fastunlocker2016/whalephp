-- ============================================================================
-- WALLPHP Owner API — Migration 002: Revocations, App Licenses & Authoritative
-- License Store Tables (MySQL 8.x InnoDB)
-- File: migrations/mysql/002_revocations_and_app_licenses.sql
--
-- Security & Privacy Invariants:
--   1. All timestamps are stored in UTC using DATETIME(6).
--   2. NEVER store plaintext license keys, raw card data, or Ed25519 private keys.
--   3. Atomic activation quotas enforced via SELECT ... FOR UPDATE on license_records.
-- ============================================================================

CREATE TABLE IF NOT EXISTS license_records (
    id                  VARCHAR(64)                                                    NOT NULL,
    product_code        VARCHAR(64)                                                    NOT NULL,
    plan_code           VARCHAR(64)                                                    NOT NULL,
    customer_hash       CHAR(64)                                                       NOT NULL,
    license_key_hash    CHAR(64)                                                       NOT NULL,
    key_prefix          VARCHAR(16)                                                    NOT NULL,
    status              ENUM('active','past_due','suspended','revoked','expired')      NOT NULL,
    skills_json         JSON                                                           NOT NULL,
    max_activations     INT UNSIGNED                                                   NOT NULL,
    issued_at           DATETIME(6)                                                    NOT NULL,
    expires_at          DATETIME(6)                                                    NOT NULL,
    offline_grace_hours INT UNSIGNED                                                   NOT NULL DEFAULT 336,
    signing_key_id      VARCHAR(64)                                                    NOT NULL,
    revoked_at          DATETIME(6)                                                    NULL,
    revocation_reason   VARCHAR(255)                                                   NULL,
    created_at          DATETIME(6)                                                    NOT NULL,
    updated_at          DATETIME(6)                                                    NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_license_records_key_hash (license_key_hash),
    KEY idx_license_records_status_expires (status, expires_at),
    CONSTRAINT chk_license_records_max_act CHECK (max_activations >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS license_external_refs (
    external_ref VARCHAR(191) NOT NULL,
    license_id   VARCHAR(64)  NOT NULL,
    created_at   DATETIME(6)  NOT NULL,
    PRIMARY KEY (external_ref),
    KEY idx_license_ext_refs_lic (license_id),
    CONSTRAINT fk_license_ext_refs_lic FOREIGN KEY (license_id) REFERENCES license_records (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS license_activations (
    id             VARCHAR(64)                                NOT NULL,
    license_id     VARCHAR(64)                                NOT NULL,
    device_id_hash CHAR(64)                                   NOT NULL,
    device_label   VARCHAR(128)                               NOT NULL,
    os_family      ENUM('windows','linux','macos','other')    NOT NULL,
    app_version    VARCHAR(32)                                NOT NULL,
    status         ENUM('active','deactivated','revoked')     NOT NULL,
    activated_at   DATETIME(6)                                NOT NULL,
    last_seen_at   DATETIME(6)                                NOT NULL,
    deactivated_at DATETIME(6)                                NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_license_activations_device (license_id, device_id_hash),
    KEY idx_license_activations_status (license_id, status),
    CONSTRAINT fk_license_activations_lic FOREIGN KEY (license_id) REFERENCES license_records (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS license_audit_logs (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    actor_type    VARCHAR(32)     NOT NULL,
    actor_id      VARCHAR(128)    NOT NULL DEFAULT '',
    action        VARCHAR(96)     NOT NULL,
    target_type   VARCHAR(64)     NOT NULL,
    target_id     VARCHAR(128)    NOT NULL,
    metadata_json JSON            NOT NULL,
    created_at    DATETIME(6)     NOT NULL,
    PRIMARY KEY (id),
    KEY idx_license_audit_target (target_id, created_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Signed CRL authoritative revocation entries (keys & licenses).
CREATE TABLE IF NOT EXISTS revocations (
    target_type ENUM('key','license') NOT NULL,
    target_id   VARCHAR(128)          NOT NULL,
    reason      VARCHAR(255)          NOT NULL DEFAULT '',
    revoked_at  DATETIME(6)           NOT NULL,
    PRIMARY KEY (target_type, target_id),
    KEY idx_revocations_revoked_at (revoked_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Customer PHP server `.whalelic` runtime licenses issued via Owner API / Admin.
CREATE TABLE IF NOT EXISTS app_licenses (
    license_id           VARCHAR(128) NOT NULL,
    product_id           VARCHAR(128) NOT NULL,
    plan_code            VARCHAR(64)  NOT NULL,
    customer_hash        CHAR(64)     NOT NULL,
    key_id               VARCHAR(64)  NOT NULL,
    allowed_domains_json JSON         NOT NULL,
    features_json        JSON         NOT NULL,
    expires_at           DATETIME(6)  NOT NULL,
    status               VARCHAR(32)  NOT NULL,
    signed_json          LONGTEXT     NOT NULL,
    created_at           DATETIME(6)  NOT NULL,
    PRIMARY KEY (license_id),
    KEY idx_app_licenses_product (product_id, created_at DESC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
