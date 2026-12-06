package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/storage/sqlite"
)

const testDigest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

func TestOpenFileDBIdempotentMigrationsAndPragmas(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested", "wallphp.db")
	fixed := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	db, err := sqlite.OpenWithClock(dbPath, clock.FixedClock{Current: fixed})
	if err != nil {
		t.Fatalf("OpenWithClock failed: %v", err)
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck failed: %v", err)
	}

	migs, err := db.AppliedMigrations(ctx)
	if err != nil || len(migs) != 2 || migs[0].Version != "0001" || migs[1].Version != "0002" {
		t.Fatalf("unexpected applied migrations: %+v err=%v", migs, err)
	}

	// Verify all 10 required tables exist.
	requiredTables := []string{
		"schema_migrations",
		"projects",
		"scan_profiles",
		"jobs",
		"job_events",
		"reports",
		"installed_skills",
		"ai_policy_profiles",
		"preferences",
		"license_state",
	}
	for _, tbl := range requiredTables {
		var name string
		err := db.SQL().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, tbl).Scan(&name)
		if err != nil || name != tbl {
			t.Fatalf("expected table %s to exist, got name=%q err=%v", tbl, name, err)
		}
	}

	// Verify LicenseStateStore save/get/clear round-trip
	syncTS := fixed
	if err := db.LicenseState().Save(ctx, sqlite.LicenseState{
		DeviceIDHash:           "dev-hash-test",
		EntitlementJSON:        `{"payload":{"license_id":"LIC-1"},"signature_b64":"sig"}`,
		SignedCRLJSON:          `{"payload":{"crl_version":1},"signature_b64":"crl"}`,
		OwnerAPIURL:            "https://api.whalephp.example",
		LastOnlineSyncAt:       &syncTS,
		MonotonicWatermarkUnix: syncTS.Unix(),
		WatermarkMAC:           "mac-hex",
		UpdatedAt:              syncTS,
	}); err != nil {
		t.Fatalf("LicenseState.Save failed: %v", err)
	}
	gotLS, err := db.LicenseState().Get(ctx)
	if err != nil || gotLS.DeviceIDHash != "dev-hash-test" || gotLS.MonotonicWatermarkUnix != syncTS.Unix() {
		t.Fatalf("LicenseState.Get mismatch: %+v err=%v", gotLS, err)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open existing file DB: migrations must be idempotent.
	db2, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer db2.Close()

	migs2, err := db2.AppliedMigrations(ctx)
	if err != nil || len(migs2) != 2 || migs2[0].ChecksumSHA256 != migs[0].ChecksumSHA256 || migs2[1].ChecksumSHA256 != migs[1].ChecksumSHA256 {
		t.Fatalf("re-open migration list mismatch: %+v err=%v", migs2, err)
	}
	if err := db2.LicenseState().ClearEntitlement(ctx); err != nil {
		t.Fatalf("ClearEntitlement failed: %v", err)
	}
	gotLS2, err := db2.LicenseState().Get(ctx)
	if err != nil || gotLS2.EntitlementJSON != "" || gotLS2.MonotonicWatermarkUnix != syncTS.Unix() {
		t.Fatalf("expected cleared entitlement with preserved watermark, got %+v err=%v", gotLS2, err)
	}
}

func TestMigrationChecksumTamperRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tamper.db")

	db, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE schema_migrations SET checksum_sha256 = 'deadbeef' WHERE version = '0001'`); err != nil {
		t.Fatalf("tamper update failed: %v", err)
	}
	_ = db.Close()

	if _, err := sqlite.Open(dbPath); !errors.Is(err, sqlite.ErrMigrationChecksumMismatch) {
		t.Fatalf("expected ErrMigrationChecksumMismatch, got %v", err)
	}
}

func TestMemoryDBFullCRUDAndForeignKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	db, err := sqlite.OpenWithClock(":memory:", clock.FixedClock{Current: now})
	if err != nil {
		t.Fatalf("Open :memory: failed: %v", err)
	}
	defer db.Close()

	// 1. Foreign key enforcement: inserting scan_profile for nonexistent project must fail.
	err = db.ScanProfiles().Create(ctx, sqlite.ScanProfile{
		ID:                  "prof_orphan",
		ProjectID:           "proj_missing",
		Name:                "default",
		MaxFiles:            1000,
		MaxFileBytes:        1024 * 1024,
		MaxTotalBytes:       10 * 1024 * 1024,
		MaxDepth:            16,
		TimeoutSeconds:      30,
		ExcludePatternsJSON: `[".git"]`,
		OptionsJSON:         `{}`,
		CreatedAt:           now,
		UpdatedAt:           now,
	})
	if err == nil {
		t.Fatalf("expected foreign key error when inserting orphan scan_profile")
	}

	// 2. Projects CRUD via ProjectStore + project.Service.
	projRoot := t.TempDir()
	projSvc := project.NewService(db.Projects(), clock.FixedClock{Current: now}, clock.CryptoIDGenerator{})
	p, err := projSvc.AddProject(ctx, "Demo App", projRoot)
	if err != nil {
		t.Fatalf("AddProject failed: %v", err)
	}

	// 3. ScanProfile CRUD + CHECK constraint failure test.
	if err := db.ScanProfiles().Create(ctx, sqlite.ScanProfile{
		ID:                  "prof_bad",
		ProjectID:           p.ID,
		Name:                "invalid-zero",
		MaxFiles:            0, // violates CHECK(max_files > 0)
		MaxFileBytes:        1024,
		MaxTotalBytes:       2048,
		MaxDepth:            8,
		TimeoutSeconds:      10,
		ExcludePatternsJSON: `[]`,
		OptionsJSON:         `{}`,
		CreatedAt:           now,
		UpdatedAt:           now,
	}); err == nil {
		t.Fatalf("expected CHECK constraint failure for max_files = 0")
	}

	prof := sqlite.ScanProfile{
		ID:                  "prof_1",
		ProjectID:           p.ID,
		Name:                "default",
		MaxFiles:            5000,
		MaxFileBytes:        1024 * 1024,
		MaxTotalBytes:       50 * 1024 * 1024,
		MaxDepth:            16,
		TimeoutSeconds:      30,
		ExcludePatternsJSON: `[".git","vendor"]`,
		OptionsJSON:         `{"follow_symlinks":false}`,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := db.ScanProfiles().Create(ctx, prof); err != nil {
		t.Fatalf("Create scan_profile failed: %v", err)
	}
	gotProf, err := db.ScanProfiles().Get(ctx, prof.ID)
	if err != nil || gotProf.MaxFiles != 5000 {
		t.Fatalf("Get scan_profile got %+v err=%v", gotProf, err)
	}
	prof.MaxFiles = 7500
	prof.UpdatedAt = now.Add(time.Minute)
	if err := db.ScanProfiles().Update(ctx, prof); err != nil {
		t.Fatalf("Update scan_profile failed: %v", err)
	}
	listProfs, err := db.ScanProfiles().ListByProject(ctx, p.ID)
	if err != nil || len(listProfs) != 1 || listProfs[0].MaxFiles != 7500 {
		t.Fatalf("ListByProject scan_profiles unexpected: %+v err=%v", listProfs, err)
	}

	// 4. Jobs + JobEvents via jobs.Manager backed by SQLite JobStore.
	jobMgr := jobs.NewManager(db.Jobs(), clock.FixedClock{Current: now}, clock.CryptoIDGenerator{})
	job, err := jobMgr.Run(ctx, p.ID, prof.ID, "inspect_dry_run",
		func(ctx context.Context) error { return nil },
		func(ctx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
			emit(jobs.LevelInfo, "scan", "Hashing project files")
			return jobs.RunOutcome{
				SourceDigestSHA256: testDigest,
				OutputDigestSHA256: testDigest,
				Summary:            "Inspection completed",
			}, nil
		},
	)
	if err != nil || job.Status != jobs.StatusSucceeded {
		t.Fatalf("jobMgr.Run got status=%s err=%v", job.Status, err)
	}
	events, err := db.Jobs().ListEvents(ctx, job.ID)
	if err != nil || len(events) != 5 {
		t.Fatalf("expected 5 persisted job_events, got %d err=%v", len(events), err)
	}

	// Verify deleting scan_profile sets jobs.profile_id = NULL (ON DELETE SET NULL).
	if err := db.ScanProfiles().Delete(ctx, prof.ID); err != nil {
		t.Fatalf("Delete scan_profile failed: %v", err)
	}
	reloadedJob, err := db.Jobs().GetJob(ctx, job.ID)
	if err != nil || reloadedJob.ProfileID != "" {
		t.Fatalf("expected job.ProfileID cleared by ON DELETE SET NULL, got %q err=%v", reloadedJob.ProfileID, err)
	}

	// 5. Reports CRUD + CHECK constraint.
	rep := sqlite.ReportRecord{
		ID:                 "rep_1",
		JobID:              job.ID,
		ProjectID:          p.ID,
		Format:             "json",
		OutputPath:         "/tmp/wallphp-reports/report.json",
		DigestSHA256:       testDigest,
		ManifestSigPresent: false,
		SizeBytes:          2048,
		CreatedAt:          now,
	}
	if err := db.Reports().Create(ctx, rep); err != nil {
		t.Fatalf("Create report failed: %v", err)
	}
	if err := db.Reports().Create(ctx, sqlite.ReportRecord{
		ID:           "rep_bad",
		JobID:        job.ID,
		ProjectID:    p.ID,
		Format:       "exe", // invalid CHECK
		OutputPath:   "/tmp/bad",
		DigestSHA256: testDigest,
		SizeBytes:    10,
		CreatedAt:    now,
	}); err == nil {
		t.Fatalf("expected CHECK failure for invalid report format")
	}
	repsByProj, err := db.Reports().ListByProject(ctx, p.ID, 10)
	if err != nil || len(repsByProj) != 1 || repsByProj[0].ID != rep.ID {
		t.Fatalf("ListByProject reports unexpected: %+v err=%v", repsByProj, err)
	}
	repsByJob, err := db.Reports().ListByJob(ctx, job.ID)
	if err != nil || len(repsByJob) != 1 {
		t.Fatalf("ListByJob reports unexpected: %+v err=%v", repsByJob, err)
	}

	// 6. InstalledSkills CRUD.
	sk := sqlite.InstalledSkill{
		ID:               "sk_1",
		SkillID:          "laravel-architecture",
		Version:          "1.0.0",
		Tier:             "declarative-pack",
		SourcePath:       "skills/laravel-architecture",
		ManifestSHA256:   testDigest,
		SigningKeyID:     "builtin-2026",
		CapabilitiesJSON: `["fs:read"]`,
		Enabled:          true,
		VerifiedAt:       now,
		InstalledAt:      now,
		UpdatedAt:        now,
	}
	if err := db.InstalledSkills().Create(ctx, sk); err != nil {
		t.Fatalf("Create installed_skill failed: %v", err)
	}
	if err := db.InstalledSkills().SetEnabled(ctx, sk.ID, false, now.Add(time.Minute)); err != nil {
		t.Fatalf("SetEnabled failed: %v", err)
	}
	enabledList, err := db.InstalledSkills().List(ctx, true)
	if err != nil || len(enabledList) != 0 {
		t.Fatalf("expected 0 enabled skills, got %d err=%v", len(enabledList), err)
	}
	allSkills, err := db.InstalledSkills().List(ctx, false)
	if err != nil || len(allSkills) != 1 {
		t.Fatalf("expected 1 total skill, got %d err=%v", len(allSkills), err)
	}

	// 7. AIPolicyProfiles CRUD.
	aiProf := sqlite.AIPolicyProfile{
		ID:                      "aip_1",
		ProjectID:               p.ID,
		Name:                    "strict-default",
		RobotsAIPrefEnabled:     true,
		HTTPContentUsageEnabled: true,
		WellKnownAIEnabled:      true,
		TDMRepEnabled:           true,
		IDEIgnoreTargetsJSON:    `[".aiignore",".cursorignore",".claudeignore"]`,
		AntiNullingStrict:       true,
		PolicyJSON:              `{"egress":"deny"}`,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	if err := db.AIPolicyProfiles().Create(ctx, aiProf); err != nil {
		t.Fatalf("Create ai_policy_profile failed: %v", err)
	}
	aiProf.TDMRepEnabled = false
	aiProf.UpdatedAt = now.Add(time.Minute)
	if err := db.AIPolicyProfiles().Update(ctx, aiProf); err != nil {
		t.Fatalf("Update ai_policy_profile failed: %v", err)
	}
	gotAI, err := db.AIPolicyProfiles().Get(ctx, aiProf.ID)
	if err != nil || gotAI.TDMRepEnabled != false {
		t.Fatalf("Get ai_policy_profile unexpected: %+v err=%v", gotAI, err)
	}

	// 8. Preferences CRUD + CHECK constraint.
	pref := sqlite.Preference{
		Key:       "ui.theme",
		ValueJSON: `"dark"`,
		ValueType: "string",
		UpdatedAt: now,
	}
	if err := db.Preferences().Set(ctx, pref); err != nil {
		t.Fatalf("Set preference failed: %v", err)
	}
	pref.ValueJSON = `"light"`
	if err := db.Preferences().Set(ctx, pref); err != nil {
		t.Fatalf("Upsert preference failed: %v", err)
	}
	gotPref, err := db.Preferences().Get(ctx, "ui.theme")
	if err != nil || gotPref.ValueJSON != `"light"` {
		t.Fatalf("Get preference unexpected: %+v err=%v", gotPref, err)
	}
	if err := db.Preferences().Set(ctx, sqlite.Preference{
		Key:       "bad.type",
		ValueJSON: `"x"`,
		ValueType: "secret", // disallowed CHECK
		UpdatedAt: now,
	}); err == nil {
		t.Fatalf("expected CHECK failure for invalid preference value_type")
	}

	// 9. Cascade delete test: deleting project cascades jobs, job_events, reports, ai_policy_profiles.
	if err := db.Projects().DeleteProject(ctx, p.ID); err != nil {
		t.Fatalf("DeleteProject failed: %v", err)
	}
	if _, err := db.Jobs().GetJob(ctx, job.ID); !errors.Is(err, jobs.ErrNotFound) {
		t.Fatalf("expected job cascaded on project delete, got %v", err)
	}
	if _, err := db.Reports().Get(ctx, rep.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("expected report cascaded on project delete, got %v", err)
	}
	if _, err := db.AIPolicyProfiles().Get(ctx, aiProf.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("expected ai_policy_profile cascaded on project delete, got %v", err)
	}
	if _, err := db.Preferences().Get(ctx, "ui.theme"); err != nil {
		t.Fatalf("preferences should survive project delete: %v", err)
	}
}

func TestOpenInvalidPath(t *testing.T) {
	t.Parallel()
	if _, err := sqlite.Open(""); !errors.Is(err, sqlite.ErrInvalidDBPath) {
		t.Fatalf("expected ErrInvalidDBPath for empty path, got %v", err)
	}
	if _, err := sqlite.Open("/tmp/\x00bad.db"); !errors.Is(err, sqlite.ErrInvalidDBPath) {
		t.Fatalf("expected ErrInvalidDBPath for NUL path, got %v", err)
	}
}
