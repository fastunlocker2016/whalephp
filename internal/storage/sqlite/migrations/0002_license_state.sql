-- 0002_license_state.sql: Persistent workstation license, device hash, monotonic anti-rollback watermark,
-- and cached Ed25519-signed CRL for WhalePHP v2.0.0 Desktop & CLI.
-- Security invariant: NEVER stores plaintext license keys or Ed25519 private signing keys.

CREATE TABLE IF NOT EXISTS license_state (
    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
    device_id_hash TEXT NOT NULL,
    entitlement_json TEXT NOT NULL DEFAULT '',
    signed_crl_json TEXT NOT NULL DEFAULT '',
    public_keys_json TEXT NOT NULL DEFAULT '',
    owner_api_url TEXT NOT NULL DEFAULT '',
    last_online_sync_at TEXT,
    monotonic_watermark_unix INTEGER NOT NULL DEFAULT 0,
    watermark_mac TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
