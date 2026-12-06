package jobs_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
)

const validDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type memJobRepo struct {
	mu     sync.Mutex
	jobs   map[string]jobs.Job
	events map[string][]jobs.JobEvent
	order  []string
}

func newMemJobRepo() *memJobRepo {
	return &memJobRepo{
		jobs:   make(map[string]jobs.Job),
		events: make(map[string][]jobs.JobEvent),
	}
}

func (r *memJobRepo) CreateJob(_ context.Context, j jobs.Job, ev jobs.JobEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs[j.ID] = j
	r.order = append(r.order, j.ID)
	ev.ID = 1
	r.events[j.ID] = append(r.events[j.ID], ev)
	return nil
}

func (r *memJobRepo) GetJob(_ context.Context, id string) (jobs.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return jobs.Job{}, jobs.ErrNotFound
	}
	return j, nil
}

func (r *memJobRepo) ListJobs(_ context.Context, projectID string, limit int) ([]jobs.Job, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []jobs.Job
	for _, id := range r.order {
		j := r.jobs[id]
		if projectID != "" && j.ProjectID != projectID {
			continue
		}
		out = append(out, j)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (r *memJobRepo) TransitionJob(_ context.Context, j jobs.Job, ev jobs.JobEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.jobs[j.ID]; !ok {
		return jobs.ErrNotFound
	}
	r.jobs[j.ID] = j
	ev.ID = int64(len(r.events[j.ID]) + 1)
	r.events[j.ID] = append(r.events[j.ID], ev)
	return nil
}

func (r *memJobRepo) AppendEvent(_ context.Context, ev jobs.JobEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.jobs[ev.JobID]; !ok {
		return jobs.ErrNotFound
	}
	ev.ID = int64(len(r.events[ev.JobID]) + 1)
	r.events[ev.JobID] = append(r.events[ev.JobID], ev)
	return nil
}

func (r *memJobRepo) ListEvents(_ context.Context, jobID string) ([]jobs.JobEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	src := r.events[jobID]
	out := make([]jobs.JobEvent, len(src))
	copy(out, src)
	return out, nil
}

func TestAllowedAndDisallowedStateTransitions(t *testing.T) {
	t.Parallel()

	allowed := [][2]jobs.Status{
		{jobs.StatusQueued, jobs.StatusPreflight},
		{jobs.StatusPreflight, jobs.StatusRunning},
		{jobs.StatusPreflight, jobs.StatusFailed},
		{jobs.StatusRunning, jobs.StatusSucceeded},
		{jobs.StatusRunning, jobs.StatusFailed},
		{jobs.StatusRunning, jobs.StatusCancelled},
	}
	for _, pair := range allowed {
		if !jobs.CanTransition(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be allowed", pair[0], pair[1])
		}
	}

	disallowed := [][2]jobs.Status{
		{jobs.StatusQueued, jobs.StatusRunning},
		{jobs.StatusQueued, jobs.StatusSucceeded},
		{jobs.StatusQueued, jobs.StatusFailed},
		{jobs.StatusQueued, jobs.StatusCancelled},
		{jobs.StatusPreflight, jobs.StatusSucceeded},
		{jobs.StatusPreflight, jobs.StatusCancelled},
		{jobs.StatusPreflight, jobs.StatusQueued},
		{jobs.StatusRunning, jobs.StatusQueued},
		{jobs.StatusRunning, jobs.StatusPreflight},
		{jobs.StatusSucceeded, jobs.StatusFailed},
		{jobs.StatusSucceeded, jobs.StatusCancelled},
		{jobs.StatusFailed, jobs.StatusRunning},
		{jobs.StatusCancelled, jobs.StatusRunning},
	}
	for _, pair := range disallowed {
		if jobs.CanTransition(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be rejected", pair[0], pair[1])
		}
	}
}

func TestManagerHappyPathAndEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newMemJobRepo()
	fixed := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	mgr := jobs.NewManager(repo, clock.FixedClock{Current: fixed}, clock.CryptoIDGenerator{})

	j, err := mgr.Run(ctx, "proj_1", "prof_1", "inspect_dry_run",
		func(ctx context.Context) error {
			return nil
		},
		func(ctx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
			emit(jobs.LevelInfo, "scan", "Scanned 42 files")
			return jobs.RunOutcome{
				SourceDigestSHA256: validDigest,
				OutputDigestSHA256: validDigest,
				Summary:            "Dry-run report written and verified",
			}, nil
		},
	)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if j.Status != jobs.StatusSucceeded {
		t.Fatalf("expected succeeded, got %s", j.Status)
	}
	if j.StartedAt == nil || j.FinishedAt == nil {
		t.Fatalf("expected started_at and finished_at timestamps")
	}
	if j.OutputDigestSHA256 != validDigest {
		t.Fatalf("expected output digest persisted")
	}

	events, err := mgr.Events(ctx, j.ID)
	if err != nil {
		t.Fatalf("Events failed: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("expected 5 ordered events (queued, preflight, running, scan, succeeded), got %d", len(events))
	}
	for i, ev := range events {
		if ev.Seq != i+1 {
			t.Fatalf("expected sequential seq %d, got %d", i+1, ev.Seq)
		}
	}
}

func TestManagerRejectsPartialOrInvalidDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newMemJobRepo()
	mgr := jobs.NewManager(repo, clock.SystemClock{}, clock.CryptoIDGenerator{})

	j, err := mgr.Run(ctx, "proj_1", "", "inspect_dry_run", nil,
		func(ctx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
			return jobs.RunOutcome{OutputDigestSHA256: "not-a-valid-sha256"}, nil
		},
	)
	if !errors.Is(err, jobs.ErrInvalidDigest) {
		t.Fatalf("expected ErrInvalidDigest, got %v", err)
	}
	if j.Status != jobs.StatusFailed {
		t.Fatalf("expected failed status when digest invalid, got %s", j.Status)
	}
	if j.OutputDigestSHA256 != "" {
		t.Fatalf("output digest must remain empty on failure")
	}
}

func TestManagerInvalidManualTransitions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newMemJobRepo()
	mgr := jobs.NewManager(repo, clock.SystemClock{}, clock.CryptoIDGenerator{})

	j, err := mgr.Create(ctx, "proj_1", "", "inspect_dry_run")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// Cannot jump directly queued -> running
	if _, err := mgr.StartRunning(ctx, j.ID, "skip"); !errors.Is(err, jobs.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for queued->running, got %v", err)
	}
	// Cannot complete directly from queued
	if _, err := mgr.Complete(ctx, j.ID, validDigest, validDigest, "skip"); !errors.Is(err, jobs.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for queued->succeeded, got %v", err)
	}
	// Transition queued -> preflight -> failed
	if _, err := mgr.StartPreflight(ctx, j.ID, "preflight"); err != nil {
		t.Fatalf("StartPreflight failed: %v", err)
	}
	if _, err := mgr.Fail(ctx, j.ID, "BAD_PATH", "Bearer secret_token_12345 failed"); err != nil {
		t.Fatalf("Fail failed: %v", err)
	}
	// Cannot transition out of terminal failed state
	if _, err := mgr.StartRunning(ctx, j.ID, "retry"); !errors.Is(err, jobs.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition out of failed, got %v", err)
	}

	persisted, err := mgr.Get(ctx, j.ID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if strings.Contains(persisted.ErrorSummary, "secret_token_12345") {
		t.Fatalf("secret leaked into persisted ErrorSummary: %q", persisted.ErrorSummary)
	}
	if !strings.Contains(persisted.ErrorSummary, "[REDACTED]") {
		t.Fatalf("expected redacted token marker, got %q", persisted.ErrorSummary)
	}
}

func TestManagerConcurrentCancellationRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := newMemJobRepo()
	mgr := jobs.NewManager(repo, clock.SystemClock{}, clock.CryptoIDGenerator{})

	queued, err := mgr.Create(ctx, "proj_race", "", "inspect_dry_run")
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	started := make(chan struct{})
	doneRun := make(chan struct{})

	var runJob jobs.Job
	var runErr error

	go func() {
		defer close(doneRun)
		runJob, runErr = mgr.RunExisting(ctx, queued.ID, nil, func(execCtx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
			close(started)
			for i := 0; i < 5; i++ {
				emit(jobs.LevelInfo, "scan", "working")
				select {
				case <-execCtx.Done():
					// Even if a buggy caller returns a valid digest after cancellation,
					// Manager must refuse to mark it succeeded!
					return jobs.RunOutcome{OutputDigestSHA256: validDigest}, execCtx.Err()
				case <-time.After(20 * time.Millisecond):
				}
			}
			return jobs.RunOutcome{OutputDigestSHA256: validDigest}, nil
		})
	}()

	<-started

	// Fire multiple concurrent Cancel calls to verify race safety.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.Cancel(ctx, queued.ID, "user clicked cancel")
		}()
	}
	wg.Wait()
	<-doneRun

	if runErr == nil {
		t.Fatalf("expected error from cancelled run")
	}
	if runJob.Status != jobs.StatusCancelled {
		t.Fatalf("expected cancelled status, got %s", runJob.Status)
	}
	if runJob.OutputDigestSHA256 != "" {
		t.Fatalf("cancelled job must never persist partial output digest")
	}
}

func TestRedactDiagnostic(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in     string
		forbid string
	}{
		{"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig", "eyJhbGciOiJIUzI1NiJ9"},
		{"stripe key " + "sk_live_" + "1234567890abcdef failed", "sk_live_" + "1234567890abcdef"},
		{"webhook whsec_abcdefghij123456 mismatch", "whsec_abcdefghij123456"},
		{"mysql://admin:SuperSecretPass@127.0.0.1:3306/db", "SuperSecretPass"},
		{"password=my_secret_pw token:tok999", "my_secret_pw"},
		{"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----", "MIIEvQIBADAN"},
	}
	for _, tc := range cases {
		got := jobs.RedactDiagnostic(tc.in)
		if strings.Contains(got, tc.forbid) {
			t.Errorf("RedactDiagnostic(%q) leaked %q -> %q", tc.in, tc.forbid, got)
		}
	}
}
