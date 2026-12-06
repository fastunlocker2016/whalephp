package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/storage/sqlite"
)

func TestMigrationIdempotencyPreservesSchemaAndDataAcrossReopens(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "idempotent", "wallphp.db")
	now := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	scannedAt := now.Add(5 * time.Minute)
	startedAt := now.Add(1 * time.Minute)
	finishedAt := now.Add(2 * time.Minute)

	// Open #1: apply migrations and seed every entity table.
	db1, err := sqlite.OpenWithClock(dbPath, clock.FixedClock{Current: now})
	if err != nil {
		t.Fatalf("Open #1 failed: %v", err)
	}

	proj := project.Project{
		ID:            "proj_idem_1",
		Name:          "Laravel Billing App",
		RootPath:      "/workspace/laravel-billing",
		DetectedStack: "laravel",
		PHPConstraint: "^8.3",
		LastScannedAt: &scannedAt,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db1.Projects().CreateProject(ctx, proj); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	job := jobs.Job{
		ID:                 "job_idem_1",
		ProjectID:          proj.ID,
		JobType:            "protect_build",
		Status:             jobs.StatusSucceeded,
		StartedAt:          &startedAt,
		FinishedAt:         &finishedAt,
		SourceDigestSHA256: testDigest,
		OutputDigestSHA256: testDigest,
		CreatedAt:          now,
		UpdatedAt:          finishedAt,
	}
	initEv := jobs.JobEvent{
		JobID:        job.ID,
		Seq:          1,
		Stage:        "queued",
		Level:        jobs.LevelInfo,
		Message:      "Queued",
		MetadataJSON: `{"source":"test"}`,
		CreatedAt:    now,
	}
	if err := db1.Jobs().CreateJob(ctx, job, initEv); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	if err := db1.Reports().Create(ctx, sqlite.ReportRecord{
		ID:                 "rep_idem_1",
		JobID:              job.ID,
		ProjectID:          proj.ID,
		Format:             "markdown",
		OutputPath:         "/tmp/reports/idem.md",
		DigestSHA256:       testDigest,
		ManifestSigPresent: true,
		SizeBytes:          4096,
		CreatedAt:          finishedAt,
	}); err != nil {
		t.Fatalf("Reports.Create: %v", err)
	}
	if err := db1.InstalledSkills().Create(ctx, sqlite.InstalledSkill{
		ID:               "inst_idem_1",
		SkillID:          "pack.ai-policy-hardening",
		Version:          "1.0.0",
		Tier:             "declarative-pack",
		SourcePath:       "skills/ai-policy-hardening",
		ManifestSHA256:   testDigest,
		SigningKeyID:     "kid-v1",
		CapabilitiesJSON: `["fs:read","policy:ai"]`,
		Enabled:          true,
		VerifiedAt:       now,
		InstalledAt:      now,
		UpdatedAt:        now,
	}); err != nil {
		t.Fatalf("InstalledSkills.Create: %v", err)
	}
	if err := db1.AIPolicyProfiles().Create(ctx, sqlite.AIPolicyProfile{
		ID:                      "aip_idem_1",
		ProjectID:               proj.ID,
		Name:                    "default",
		RobotsAIPrefEnabled:     true,
		HTTPContentUsageEnabled: true,
		WellKnownAIEnabled:      true,
		TDMRepEnabled:           true,
		IDEIgnoreTargetsJSON:    `[".aiignore"]`,
		AntiNullingStrict:       true,
		PolicyJSON:              `{"strict":true}`,
		CreatedAt:               now,
		UpdatedAt:               now,
	}); err != nil {
		t.Fatalf("AIPolicyProfiles.Create: %v", err)
	}
	if err := db1.Preferences().Set(ctx, sqlite.Preference{
		Key:       "privacy.telemetry",
		ValueJSON: "false",
		ValueType: "bool",
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("Preferences.Set: %v", err)
	}

	migs1, err := db1.AppliedMigrations(ctx)
	if err != nil || len(migs1) == 0 {
		t.Fatalf("AppliedMigrations #1: %+v err=%v", migs1, err)
	}
	if err := db1.Close(); err != nil {
		t.Fatalf("Close #1: %v", err)
	}

	// Open #2 and #3: re-opening the same DB must keep migrations idempotent,
	// WAL & foreign_keys active, and all persisted data intact.
	for attempt := 2; attempt <= 3; attempt++ {
		db, err := sqlite.Open(dbPath)
		if err != nil {
			t.Fatalf("Open #%d failed: %v", attempt, err)
		}
		if err := db.IntegrityCheck(ctx); err != nil {
			_ = db.Close()
			t.Fatalf("IntegrityCheck #%d failed: %v", attempt, err)
		}
		var mode string
		if err := db.SQL().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
			_ = db.Close()
			t.Fatalf("Open #%d journal_mode = %q err=%v, want wal", attempt, mode, err)
		}
		var fk int
		if err := db.SQL().QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fk); err != nil || fk != 1 {
			_ = db.Close()
			t.Fatalf("Open #%d foreign_keys = %d err=%v, want 1", attempt, fk, err)
		}
		migs, err := db.AppliedMigrations(ctx)
		if err != nil || len(migs) != len(migs1) || migs[0].ChecksumSHA256 != migs1[0].ChecksumSHA256 {
			_ = db.Close()
			t.Fatalf("Open #%d migrations mismatch: %+v vs %+v (err=%v)", attempt, migs, migs1, err)
		}
		gotProj, err := db.Projects().GetProject(ctx, proj.ID)
		if err != nil || gotProj.Name != proj.Name || gotProj.LastScannedAt == nil || !gotProj.LastScannedAt.Equal(scannedAt) {
			_ = db.Close()
			t.Fatalf("Open #%d project mismatch: %+v err=%v", attempt, gotProj, err)
		}
		gotJob, err := db.Jobs().GetJob(ctx, job.ID)
		if err != nil || gotJob.OutputDigestSHA256 != testDigest {
			_ = db.Close()
			t.Fatalf("Open #%d job mismatch: %+v err=%v", attempt, gotJob, err)
		}
		gotEvs, err := db.Jobs().ListEvents(ctx, job.ID)
		if err != nil || len(gotEvs) != 1 || gotEvs[0].MetadataJSON != `{"source":"test"}` {
			_ = db.Close()
			t.Fatalf("Open #%d events mismatch: %+v err=%v", attempt, gotEvs, err)
		}
		gotRep, err := db.Reports().Get(ctx, "rep_idem_1")
		if err != nil || !gotRep.ManifestSigPresent || gotRep.SizeBytes != 4096 {
			_ = db.Close()
			t.Fatalf("Open #%d report mismatch: %+v err=%v", attempt, gotRep, err)
		}
		gotSkill, err := db.InstalledSkills().Get(ctx, "inst_idem_1")
		if err != nil || gotSkill.SkillID != "pack.ai-policy-hardening" {
			_ = db.Close()
			t.Fatalf("Open #%d skill mismatch: %+v err=%v", attempt, gotSkill, err)
		}
		gotAI, err := db.AIPolicyProfiles().Get(ctx, "aip_idem_1")
		if err != nil || !gotAI.AntiNullingStrict {
			_ = db.Close()
			t.Fatalf("Open #%d ai policy mismatch: %+v err=%v", attempt, gotAI, err)
		}
		gotPref, err := db.Preferences().Get(ctx, "privacy.telemetry")
		if err != nil || gotPref.ValueJSON != "false" {
			_ = db.Close()
			t.Fatalf("Open #%d pref mismatch: %+v err=%v", attempt, gotPref, err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("Close #%d: %v", attempt, err)
		}
	}
}

func TestConcurrentReadWriteStressSQLiteWAL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "wal_stress.db")
	now := time.Date(2026, 12, 5, 16, 30, 0, 0, time.UTC)

	db, err := sqlite.OpenWithClock(dbPath, clock.FixedClock{Current: now})
	if err != nil {
		t.Fatalf("Open WAL db: %v", err)
	}
	defer db.Close()

	baseProj := project.Project{
		ID:        "proj_wal_base",
		Name:      "WAL Stress Base",
		RootPath:  "/workspace/wal-base",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.Projects().CreateProject(ctx, baseProj); err != nil {
		t.Fatalf("seed project: %v", err)
	}

	baseJob := jobs.Job{
		ID:        "job_wal_base",
		ProjectID: baseProj.ID,
		JobType:   "inspect_dry_run",
		Status:    jobs.StatusRunning,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.Jobs().CreateJob(ctx, baseJob, jobs.JobEvent{
		JobID:     baseJob.ID,
		Seq:       1,
		Stage:     "queued",
		Level:     jobs.LevelInfo,
		Message:   "init",
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	const writerWorkers = 8
	const readerWorkers = 8
	const iters = 15

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, (writerWorkers+readerWorkers)*iters)

	for w := 0; w < writerWorkers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			<-start
			for i := 0; i < iters; i++ {
				seq := 2 + workerID*iters + i
				if err := db.Jobs().AppendEvent(ctx, jobs.JobEvent{
					JobID:     baseJob.ID,
					Seq:       seq,
					Stage:     "scan",
					Level:     jobs.LevelInfo,
					Message:   fmt.Sprintf("w=%d i=%d", workerID, i),
					CreatedAt: now.Add(time.Duration(seq) * time.Millisecond),
				}); err != nil {
					errs <- fmt.Errorf("writer %d AppendEvent seq=%d: %w", workerID, seq, err)
					return
				}
				if err := db.Preferences().Set(ctx, sqlite.Preference{
					Key:       fmt.Sprintf("stress.worker.%d", workerID),
					ValueJSON: fmt.Sprintf("%d", i),
					ValueType: "int",
					UpdatedAt: now.Add(time.Duration(i) * time.Second),
				}); err != nil {
					errs <- fmt.Errorf("writer %d Preferences.Set: %w", workerID, err)
					return
				}
				if err := db.Reports().Create(ctx, sqlite.ReportRecord{
					ID:           fmt.Sprintf("rep_w%d_i%d", workerID, i),
					JobID:        baseJob.ID,
					ProjectID:    baseProj.ID,
					Format:       "json",
					OutputPath:   fmt.Sprintf("/tmp/r_%d_%d.json", workerID, i),
					DigestSHA256: testDigest,
					SizeBytes:    int64(i * 10),
					CreatedAt:    now,
				}); err != nil {
					errs <- fmt.Errorf("writer %d Reports.Create: %w", workerID, err)
					return
				}
			}
		}(w)
	}

	for r := 0; r < readerWorkers; r++ {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			<-start
			for i := 0; i < iters; i++ {
				if _, err := db.Projects().ListProjects(ctx); err != nil {
					errs <- fmt.Errorf("reader %d ListProjects: %w", readerID, err)
					return
				}
				if _, err := db.Jobs().ListEvents(ctx, baseJob.ID); err != nil {
					errs <- fmt.Errorf("reader %d ListEvents: %w", readerID, err)
					return
				}
				if _, err := db.Jobs().ListJobs(ctx, baseProj.ID, 50); err != nil {
					errs <- fmt.Errorf("reader %d ListJobs: %w", readerID, err)
					return
				}
				if _, err := db.Preferences().List(ctx); err != nil {
					errs <- fmt.Errorf("reader %d Preferences.List: %w", readerID, err)
					return
				}
			}
		}(r)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("WAL stress failure: %v", err)
	}

	evs, err := db.Jobs().ListEvents(ctx, baseJob.ID)
	wantEvents := 1 + writerWorkers*iters
	if err != nil || len(evs) != wantEvents {
		t.Fatalf("expected %d job_events after WAL stress, got %d (err=%v)", wantEvents, len(evs), err)
	}
	prefs, err := db.Preferences().List(ctx)
	if err != nil || len(prefs) != writerWorkers {
		t.Fatalf("expected %d preference keys, got %d (err=%v)", writerWorkers, len(prefs), err)
	}
	reps, err := db.Reports().ListByProject(ctx, baseProj.ID, writerWorkers*iters+10)
	if err != nil || len(reps) != writerWorkers*iters {
		t.Fatalf("expected %d reports, got %d (err=%v)", writerWorkers*iters, len(reps), err)
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck after WAL stress failed: %v", err)
	}
}

func TestAllEntitiesRoundTripAndConstraintNegativeCases(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)

	// Closing a nil *DB must be a safe no-op.
	var nilDB *sqlite.DB
	if err := nilDB.Close(); err != nil {
		t.Fatalf("nilDB.Close() = %v, want nil", err)
	}

	db, err := sqlite.OpenWithClock(":memory:", clock.FixedClock{Current: now})
	if err != nil {
		t.Fatalf("Open :memory:: %v", err)
	}
	defer db.Close()

	// 1. Project round-trip + duplicate PK + ErrNotFound on missing Update/Delete/Get.
	p1 := project.Project{
		ID:            "proj_rt_1",
		Name:          "Alpha App",
		RootPath:      "/workspace/alpha",
		DetectedStack: "laravel",
		PHPConstraint: "^8.4",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := db.Projects().CreateProject(ctx, p1); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := db.Projects().CreateProject(ctx, p1); err == nil {
		t.Fatalf("expected unique PK violation for duplicate project ID")
	}
	p1.Name = "Alpha App Updated"
	p1.UpdatedAt = now.Add(time.Minute)
	if err := db.Projects().UpdateProject(ctx, p1); err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}
	projs, err := db.Projects().ListProjects(ctx)
	if err != nil || len(projs) != 1 || projs[0].Name != "Alpha App Updated" {
		t.Fatalf("ListProjects: %+v err=%v", projs, err)
	}
	if _, err := db.Projects().GetProject(ctx, "proj_missing"); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("GetProject missing: got %v, want project.ErrNotFound", err)
	}
	if err := db.Projects().UpdateProject(ctx, project.Project{ID: "proj_missing", UpdatedAt: now}); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("UpdateProject missing: got %v, want project.ErrNotFound", err)
	}
	if err := db.Projects().DeleteProject(ctx, "proj_missing"); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("DeleteProject missing: got %v, want project.ErrNotFound", err)
	}

	// 2. ScanProfile unique (project_id, name) + ErrNotFound paths.
	sp := sqlite.ScanProfile{
		ID:                  "sp_1",
		ProjectID:           p1.ID,
		Name:                "strict",
		MaxFiles:            1000,
		MaxFileBytes:        1024,
		MaxTotalBytes:       10240,
		MaxDepth:            10,
		TimeoutSeconds:      15,
		ExcludePatternsJSON: `[]`,
		OptionsJSON:         `{}`,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := db.ScanProfiles().Create(ctx, sp); err != nil {
		t.Fatalf("ScanProfiles.Create: %v", err)
	}
	spDup := sp
	spDup.ID = "sp_2"
	if err := db.ScanProfiles().Create(ctx, spDup); err == nil {
		t.Fatalf("expected UNIQUE(project_id, name) failure on scan_profiles")
	}
	if _, err := db.ScanProfiles().Get(ctx, "sp_missing"); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("ScanProfiles.Get missing: %v", err)
	}
	if err := db.ScanProfiles().Update(ctx, sqlite.ScanProfile{ID: "sp_missing", UpdatedAt: now}); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("ScanProfiles.Update missing: %v", err)
	}
	if err := db.ScanProfiles().Delete(ctx, "sp_missing"); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("ScanProfiles.Delete missing: %v", err)
	}

	// 3. Job + JobEvent round-trip + FK + UNIQUE(job_id, seq) + CHECK + ListJobs unfiltered/limit<=0.
	// FK failure: nonexistent project_id.
	if err := db.Jobs().CreateJob(ctx, jobs.Job{
		ID: "job_orphan", ProjectID: "proj_does_not_exist", JobType: "scan", Status: jobs.StatusQueued, CreatedAt: now, UpdatedAt: now,
	}, jobs.JobEvent{JobID: "job_orphan", Seq: 1, Stage: "queued", Level: jobs.LevelInfo, Message: "init", CreatedAt: now}); err == nil {
		t.Fatalf("expected FK violation for orphan job project_id")
	}
	// CHECK failure: invalid job status.
	if err := db.Jobs().CreateJob(ctx, jobs.Job{
		ID: "job_bad_st", ProjectID: p1.ID, JobType: "scan", Status: jobs.Status("bogus"), CreatedAt: now, UpdatedAt: now,
	}, jobs.JobEvent{JobID: "job_bad_st", Seq: 1, Stage: "queued", Level: jobs.LevelInfo, Message: "init", CreatedAt: now}); err == nil {
		t.Fatalf("expected CHECK violation for invalid job status")
	}

	j1 := jobs.Job{
		ID:        "job_rt_1",
		ProjectID: p1.ID,
		ProfileID: sp.ID,
		JobType:   "inspect_dry_run",
		Status:    jobs.StatusQueued,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.Jobs().CreateJob(ctx, j1, jobs.JobEvent{
		JobID: j1.ID, Seq: 1, Stage: "queued", Level: jobs.LevelInfo, Message: "queued", CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	// Duplicate (job_id, seq) must violate UNIQUE constraint.
	if err := db.Jobs().AppendEvent(ctx, jobs.JobEvent{
		JobID: j1.ID, Seq: 1, Stage: "dup", Level: jobs.LevelWarn, Message: "dup seq", CreatedAt: now,
	}); err == nil {
		t.Fatalf("expected UNIQUE(job_id, seq) violation on job_events")
	}
	// Orphan JobEvent FK violation.
	if err := db.Jobs().AppendEvent(ctx, jobs.JobEvent{
		JobID: "job_missing", Seq: 1, Stage: "s", Level: jobs.LevelInfo, Message: "orphan", CreatedAt: now,
	}); err == nil {
		t.Fatalf("expected FK violation for orphan job_event")
	}
	// Invalid JobEvent level CHECK violation.
	if err := db.Jobs().AppendEvent(ctx, jobs.JobEvent{
		JobID: j1.ID, Seq: 2, Stage: "s", Level: jobs.EventLevel("fatal"), Message: "bad level", CreatedAt: now,
	}); err == nil {
		t.Fatalf("expected CHECK violation for invalid job_event level")
	}
	// TransitionJob on nonexistent job returns jobs.ErrNotFound.
	if err := db.Jobs().TransitionJob(ctx, jobs.Job{ID: "job_missing", Status: jobs.StatusFailed, UpdatedAt: now}, jobs.JobEvent{
		JobID: "job_missing", Seq: 2, Stage: "failed", Level: jobs.LevelError, Message: "x", CreatedAt: now,
	}); !errors.Is(err, jobs.ErrNotFound) {
		t.Fatalf("TransitionJob missing: got %v, want jobs.ErrNotFound", err)
	}
	// ListJobs unfiltered with default limit (<=0).
	allJobs, err := db.Jobs().ListJobs(ctx, "", 0)
	if err != nil || len(allJobs) != 1 || allJobs[0].ID != j1.ID {
		t.Fatalf("ListJobs unfiltered: %+v err=%v", allJobs, err)
	}

	// 4. Report round-trip + FK + negative size CHECK + Delete + ErrNotFound.
	if err := db.Reports().Create(ctx, sqlite.ReportRecord{
		ID: "rep_orphan", JobID: "job_missing", ProjectID: p1.ID, Format: "json", OutputPath: "/tmp/x", DigestSHA256: testDigest, SizeBytes: 1, CreatedAt: now,
	}); err == nil {
		t.Fatalf("expected FK violation for report with missing job_id")
	}
	if err := db.Reports().Create(ctx, sqlite.ReportRecord{
		ID: "rep_neg", JobID: j1.ID, ProjectID: p1.ID, Format: "html", OutputPath: "/tmp/x.html", DigestSHA256: testDigest, SizeBytes: -5, CreatedAt: now,
	}); err == nil {
		t.Fatalf("expected CHECK violation for negative report size_bytes")
	}
	rep := sqlite.ReportRecord{
		ID: "rep_rt_1", JobID: j1.ID, ProjectID: p1.ID, Format: "html", OutputPath: "/tmp/report.html", DigestSHA256: testDigest, ManifestSigPresent: true, SizeBytes: 1024, CreatedAt: now,
	}
	if err := db.Reports().Create(ctx, rep); err != nil {
		t.Fatalf("Reports.Create: %v", err)
	}
	if reps, err := db.Reports().ListByProject(ctx, p1.ID, 0); err != nil || len(reps) != 1 {
		t.Fatalf("Reports.ListByProject default limit: %+v err=%v", reps, err)
	}
	if err := db.Reports().Delete(ctx, rep.ID); err != nil {
		t.Fatalf("Reports.Delete: %v", err)
	}
	if err := db.Reports().Delete(ctx, rep.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("Reports.Delete missing: got %v, want ErrNotFound", err)
	}

	// 5. InstalledSkill round-trip + UNIQUE(skill_id, version) + invalid tier CHECK + Delete + ErrNotFound.
	sk := sqlite.InstalledSkill{
		ID: "sk_rt_1", SkillID: "pack.custom", Version: "2.0.0", Tier: "declarative-pack",
		SourcePath: "skills/custom", ManifestSHA256: testDigest, SigningKeyID: "kid-1",
		CapabilitiesJSON: `["fs:read"]`, Enabled: true, VerifiedAt: now, InstalledAt: now, UpdatedAt: now,
	}
	if err := db.InstalledSkills().Create(ctx, sk); err != nil {
		t.Fatalf("InstalledSkills.Create: %v", err)
	}
	skDup := sk
	skDup.ID = "sk_rt_2"
	if err := db.InstalledSkills().Create(ctx, skDup); err == nil {
		t.Fatalf("expected UNIQUE(skill_id, version) violation on installed_skills")
	}
	skBadTier := sk
	skBadTier.ID = "sk_bad_tier"
	skBadTier.Version = "3.0.0"
	skBadTier.Tier = "native-dll"
	if err := db.InstalledSkills().Create(ctx, skBadTier); err == nil {
		t.Fatalf("expected CHECK violation for invalid skill tier")
	}
	if gotSk, err := db.InstalledSkills().Get(ctx, sk.ID); err != nil || gotSk.Version != "2.0.0" {
		t.Fatalf("InstalledSkills.Get: %+v err=%v", gotSk, err)
	}
	if err := db.InstalledSkills().SetEnabled(ctx, "sk_missing", true, now); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("InstalledSkills.SetEnabled missing: %v", err)
	}
	if err := db.InstalledSkills().Delete(ctx, sk.ID); err != nil {
		t.Fatalf("InstalledSkills.Delete: %v", err)
	}
	if err := db.InstalledSkills().Delete(ctx, sk.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("InstalledSkills.Delete missing: %v", err)
	}
	if _, err := db.InstalledSkills().Get(ctx, sk.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("InstalledSkills.Get after delete: %v", err)
	}

	// 6. AIPolicyProfile round-trip + FK + UNIQUE(project_id, name) + ListByProject + Delete + ErrNotFound.
	if err := db.AIPolicyProfiles().Create(ctx, sqlite.AIPolicyProfile{
		ID: "aip_orphan", ProjectID: "proj_missing", Name: "p", IDEIgnoreTargetsJSON: `[]`, PolicyJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}); err == nil {
		t.Fatalf("expected FK violation for orphan ai_policy_profile")
	}
	aip := sqlite.AIPolicyProfile{
		ID: "aip_rt_1", ProjectID: p1.ID, Name: "corp-strict",
		RobotsAIPrefEnabled: true, HTTPContentUsageEnabled: true, WellKnownAIEnabled: true, TDMRepEnabled: true,
		IDEIgnoreTargetsJSON: `[".aiignore"]`, AntiNullingStrict: true, PolicyJSON: `{}`, CreatedAt: now, UpdatedAt: now,
	}
	if err := db.AIPolicyProfiles().Create(ctx, aip); err != nil {
		t.Fatalf("AIPolicyProfiles.Create: %v", err)
	}
	aipDup := aip
	aipDup.ID = "aip_rt_2"
	if err := db.AIPolicyProfiles().Create(ctx, aipDup); err == nil {
		t.Fatalf("expected UNIQUE(project_id, name) violation on ai_policy_profiles")
	}
	aipList, err := db.AIPolicyProfiles().ListByProject(ctx, p1.ID)
	if err != nil || len(aipList) != 1 || aipList[0].ID != aip.ID {
		t.Fatalf("AIPolicyProfiles.ListByProject: %+v err=%v", aipList, err)
	}
	if err := db.AIPolicyProfiles().Update(ctx, sqlite.AIPolicyProfile{ID: "aip_missing", UpdatedAt: now}); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("AIPolicyProfiles.Update missing: %v", err)
	}
	if err := db.AIPolicyProfiles().Delete(ctx, aip.ID); err != nil {
		t.Fatalf("AIPolicyProfiles.Delete: %v", err)
	}
	if err := db.AIPolicyProfiles().Delete(ctx, aip.ID); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("AIPolicyProfiles.Delete missing: %v", err)
	}

	// 7. Preference round-trip + List + Delete + ErrNotFound.
	for _, pref := range []sqlite.Preference{
		{Key: "a.first", ValueJSON: `"one"`, ValueType: "string", UpdatedAt: now},
		{Key: "b.second", ValueJSON: `{"nested":true}`, ValueType: "json", UpdatedAt: now},
	} {
		if err := db.Preferences().Set(ctx, pref); err != nil {
			t.Fatalf("Preferences.Set(%s): %v", pref.Key, err)
		}
	}
	prefList, err := db.Preferences().List(ctx)
	if err != nil || len(prefList) != 2 || prefList[0].Key != "a.first" || prefList[1].Key != "b.second" {
		t.Fatalf("Preferences.List: %+v err=%v", prefList, err)
	}
	if err := db.Preferences().Delete(ctx, "a.first"); err != nil {
		t.Fatalf("Preferences.Delete: %v", err)
	}
	if err := db.Preferences().Delete(ctx, "a.first"); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("Preferences.Delete missing: %v", err)
	}
	if _, err := db.Preferences().Get(ctx, "a.first"); !errors.Is(err, sqlite.ErrNotFound) {
		t.Fatalf("Preferences.Get deleted: %v", err)
	}
}
