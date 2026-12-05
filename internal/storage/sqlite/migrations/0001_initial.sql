-- 0001_initial.sql: Initial local SQLite schema for WALLPHP desktop core.
-- Stores metadata, profiles, jobs, events, report references, skills, AI policy profiles, and non-secret preferences.
-- Never stores PHP source contents, passwords, raw vendor credentials, or Ed25519 private signing keys.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL,
    detected_stack TEXT NOT NULL DEFAULT '',
    php_constraint TEXT NOT NULL DEFAULT '',
    last_scanned_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_updated_at
    ON projects (updated_at DESC);

CREATE TABLE IF NOT EXISTS scan_profiles (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    max_files INTEGER NOT NULL,
    max_file_bytes INTEGER NOT NULL,
    max_total_bytes INTEGER NOT NULL,
    max_depth INTEGER NOT NULL,
    timeout_seconds INTEGER NOT NULL,
    exclude_patterns_json TEXT NOT NULL,
    options_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(project_id, name),
    CHECK(
        max_files > 0
        AND max_file_bytes > 0
        AND max_total_bytes > 0
        AND max_depth > 0
        AND timeout_seconds > 0
    )
);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    profile_id TEXT REFERENCES scan_profiles(id) ON DELETE SET NULL,
    job_type TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    source_digest_sha256 TEXT,
    output_digest_sha256 TEXT,
    error_code TEXT,
    error_summary TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK(status IN ('queued','preflight','running','validating','succeeded','failed','cancelled','blocked'))
);

CREATE INDEX IF NOT EXISTS idx_jobs_project_created
    ON jobs (project_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_jobs_status
    ON jobs (status);

CREATE TABLE IF NOT EXISTS job_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    stage TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata_json TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(job_id, seq),
    CHECK(level IN ('info','warn','error'))
);

CREATE INDEX IF NOT EXISTS idx_job_events_job_seq
    ON job_events (job_id, seq);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    format TEXT NOT NULL,
    output_path TEXT NOT NULL,
    digest_sha256 TEXT NOT NULL,
    manifest_sig_present INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    CHECK(format IN ('json','markdown','html')),
    CHECK(manifest_sig_present IN (0,1)),
    CHECK(size_bytes >= 0)
);

CREATE INDEX IF NOT EXISTS idx_reports_project_created
    ON reports (project_id, created_at DESC);

CREATE TABLE IF NOT EXISTS installed_skills (
    id TEXT PRIMARY KEY,
    skill_id TEXT NOT NULL,
    version TEXT NOT NULL,
    tier TEXT NOT NULL,
    source_path TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    signing_key_id TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    verified_at TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(skill_id, version),
    CHECK(tier IN ('builtin-go','declarative-pack','wasm-tier2')),
    CHECK(enabled IN (0,1))
);

CREATE INDEX IF NOT EXISTS idx_installed_skills_enabled
    ON installed_skills (enabled, skill_id);

CREATE TABLE IF NOT EXISTS ai_policy_profiles (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    robots_aipref_enabled INTEGER NOT NULL DEFAULT 1,
    http_content_usage_enabled INTEGER NOT NULL DEFAULT 1,
    well_known_ai_enabled INTEGER NOT NULL DEFAULT 1,
    tdmrep_enabled INTEGER NOT NULL DEFAULT 1,
    ide_ignore_targets_json TEXT NOT NULL,
    anti_nulling_strict INTEGER NOT NULL DEFAULT 1,
    policy_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(project_id, name),
    CHECK(
        robots_aipref_enabled IN (0,1)
        AND http_content_usage_enabled IN (0,1)
        AND well_known_ai_enabled IN (0,1)
        AND tdmrep_enabled IN (0,1)
        AND anti_nulling_strict IN (0,1)
    )
);

CREATE TABLE IF NOT EXISTS preferences (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    value_type TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK(value_type IN ('string','bool','int','json'))
);
