package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
)

func TestExhaustive36PairStateMachineAndIsTerminal(t *testing.T) {
	t.Parallel()

	allStates := []jobs.Status{
		jobs.StatusQueued,
		jobs.StatusPreflight,
		jobs.StatusRunning,
		jobs.StatusSucceeded,
		jobs.StatusFailed,
		jobs.StatusCancelled,
	}

	// Exact documented edges:
	//   queued    -> preflight
	//   preflight -> running | failed
	//   running   -> succeeded | failed | cancelled
	allowedEdges := map[[2]jobs.Status]bool{
		{jobs.StatusQueued, jobs.StatusPreflight}:  true,
		{jobs.StatusPreflight, jobs.StatusRunning}: true,
		{jobs.StatusPreflight, jobs.StatusFailed}:  true,
		{jobs.StatusRunning, jobs.StatusSucceeded}: true,
		{jobs.StatusRunning, jobs.StatusFailed}:    true,
		{jobs.StatusRunning, jobs.StatusCancelled}: true,
	}

	allowedCount := 0
	disallowedCount := 0
	for _, from := range allStates {
		for _, to := range allStates {
			got := jobs.CanTransition(from, to)
			want := allowedEdges[[2]jobs.Status{from, to}]
			if got != want {
				t.Errorf("CanTransition(%q, %q) = %v, want %v", from, to, got, want)
			}
			if got {
				allowedCount++
			} else {
				disallowedCount++
			}
		}
	}
	if allowedCount != 6 || disallowedCount != 30 {
		t.Fatalf("transition matrix counts: allowed=%d disallowed=%d, want 6 and 30", allowedCount, disallowedCount)
	}

	// Unknown states must never transition.
	if jobs.CanTransition(jobs.Status("unknown"), jobs.StatusRunning) {
		t.Fatalf("unknown state unexpectedly transitioned")
	}

	// IsTerminal verification for all 6 canonical states + unknown/empty.
	terminalExpectations := map[jobs.Status]bool{
		jobs.StatusQueued:    false,
		jobs.StatusPreflight: false,
		jobs.StatusRunning:   false,
		jobs.StatusSucceeded: true,
		jobs.StatusFailed:    true,
		jobs.StatusCancelled: true,
		jobs.Status(""):      false,
		jobs.Status("other"): false,
	}
	for st, want := range terminalExpectations {
		if got := st.IsTerminal(); got != want {
			t.Errorf("Status(%q).IsTerminal() = %v, want %v", st, got, want)
		}
	}
}

func TestPerJobEventLimit1000Boundary(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := newMemJobRepo()
	fixed := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	mgr := jobs.NewManager(repo, clock.FixedClock{Current: fixed}, clock.CryptoIDGenerator{})

	j, err := mgr.Create(ctx, "proj_limit", "prof_1", "inspect_dry_run")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Create already persisted Seq=1 ("Job queued").
	// Events 2..1000 (999 RecordEvent calls) must all succeed.
	for seq := 2; seq <= 1000; seq++ {
		ev, err := mgr.RecordEvent(ctx, j.ID, jobs.LevelInfo, "scan", fmt.Sprintf("progress %d", seq), "")
		if err != nil {
			t.Fatalf("RecordEvent seq=%d unexpectedly failed: %v", seq, err)
		}
		if ev.Seq != seq {
			t.Fatalf("RecordEvent seq=%d got ev.Seq=%d", seq, ev.Seq)
		}
	}

	// Event 1001 must fail closed with ErrEventLimitReached.
	if _, err := mgr.RecordEvent(ctx, j.ID, jobs.LevelWarn, "scan", "overflow 1001", ""); !errors.Is(err, jobs.ErrEventLimitReached) {
		t.Fatalf("event 1001: got %v, want ErrEventLimitReached", err)
	}
	// Subsequent RecordEvent attempts must remain rejected.
	if _, err := mgr.RecordEvent(ctx, j.ID, jobs.LevelError, "scan", "overflow 1002", ""); !errors.Is(err, jobs.ErrEventLimitReached) {
		t.Fatalf("event 1002: got %v, want ErrEventLimitReached", err)
	}

	events, err := mgr.Events(ctx, j.ID)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	if len(events) != 1000 {
		t.Fatalf("expected exactly 1000 persisted events, got %d", len(events))
	}

	// A fresh Manager instance initialized over the same repo must reload maxSeq from repo
	// and still enforce the 1000-event cap without resetting sequence numbers.
	mgrReloaded := jobs.NewManager(repo, clock.FixedClock{Current: fixed}, clock.CryptoIDGenerator{})
	if _, err := mgrReloaded.RecordEvent(ctx, j.ID, jobs.LevelInfo, "scan", "reloaded overflow", ""); !errors.Is(err, jobs.ErrEventLimitReached) {
		t.Fatalf("reloaded manager event 1001: got %v, want ErrEventLimitReached", err)
	}
}

func TestConcurrentRecordEventCancelCompleteStress(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// Scenario 1: Manual unmanaged running job bombarded concurrently by
	// RecordEvent + Cancel + Complete goroutines across 25 rounds.
	for round := 0; round < 25; round++ {
		repo := newMemJobRepo()
		mgr := jobs.NewManager(repo, clock.SystemClock{}, clock.CryptoIDGenerator{})

		j, err := mgr.Create(ctx, "proj_stress", "", "protect_build")
		if err != nil {
			t.Fatalf("round %d Create: %v", round, err)
		}
		if _, err := mgr.StartPreflight(ctx, j.ID, ""); err != nil {
			t.Fatalf("round %d StartPreflight: %v", round, err)
		}
		if _, err := mgr.StartRunning(ctx, j.ID, ""); err != nil {
			t.Fatalf("round %d StartRunning: %v", round, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var completeOK atomic.Int64
		var cancelOK atomic.Int64

		// 12 RecordEvent goroutines.
		for i := 0; i < 12; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				_, _ = mgr.RecordEvent(ctx, j.ID, jobs.LevelInfo, "worker", fmt.Sprintf("step %d", idx), "")
			}(i)
		}

		// 8 Complete goroutines.
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := mgr.Complete(ctx, j.ID, validDigest, validDigest, "done"); err == nil {
					completeOK.Add(1)
				} else if !errors.Is(err, jobs.ErrInvalidTransition) && !errors.Is(err, jobs.ErrJobCancelled) {
					t.Errorf("round %d unexpected Complete error: %v", round, err)
				}
			}()
		}

		// 8 Cancel goroutines.
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := mgr.Cancel(ctx, j.ID, "cancel race"); err == nil {
					cancelOK.Add(1)
				} else if !errors.Is(err, jobs.ErrInvalidTransition) {
					t.Errorf("round %d unexpected Cancel error: %v", round, err)
				}
			}()
		}

		close(start)
		wg.Wait()

		totalTerminalWins := completeOK.Load() + cancelOK.Load()
		if totalTerminalWins != 1 {
			t.Fatalf("round %d: terminal transitions succeeded = %d (complete=%d cancel=%d), want strictly 1",
				round, totalTerminalWins, completeOK.Load(), cancelOK.Load())
		}

		finalJob, err := mgr.Get(ctx, j.ID)
		if err != nil {
			t.Fatalf("round %d Get: %v", round, err)
		}
		if !finalJob.Status.IsTerminal() || finalJob.FinishedAt == nil {
			t.Fatalf("round %d final job not terminal: %+v", round, finalJob)
		}
		switch finalJob.Status {
		case jobs.StatusSucceeded:
			if completeOK.Load() != 1 || finalJob.OutputDigestSHA256 != validDigest {
				t.Fatalf("round %d succeeded job inconsistent: completeOK=%d job=%+v", round, completeOK.Load(), finalJob)
			}
		case jobs.StatusCancelled:
			if cancelOK.Load() != 1 || finalJob.OutputDigestSHA256 != "" {
				t.Fatalf("round %d cancelled job leaked partial digest or state mismatch: cancelOK=%d job=%+v", round, cancelOK.Load(), finalJob)
			}
		default:
			t.Fatalf("round %d unexpected terminal status: %s", round, finalJob.Status)
		}

		// Verify all persisted event sequence numbers are strictly unique.
		events, err := mgr.Events(ctx, j.ID)
		if err != nil {
			t.Fatalf("round %d Events: %v", round, err)
		}
		seenSeq := make(map[int]bool, len(events))
		for _, ev := range events {
			if seenSeq[ev.Seq] {
				t.Fatalf("round %d duplicate event seq %d", round, ev.Seq)
			}
			seenSeq[ev.Seq] = true
		}
	}

	// Scenario 2: Managed RunExisting racing against concurrent RecordEvent + Cancel right near completion.
	for round := 0; round < 15; round++ {
		repo := newMemJobRepo()
		mgr := jobs.NewManager(repo, clock.SystemClock{}, clock.CryptoIDGenerator{})

		queued, err := mgr.Create(ctx, "proj_managed_race", "", "inspect_dry_run")
		if err != nil {
			t.Fatalf("managed round %d Create: %v", round, err)
		}

		running := make(chan struct{})
		doneRun := make(chan struct{})
		go func() {
			defer close(doneRun)
			_, _ = mgr.RunExisting(ctx, queued.ID, nil, func(execCtx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
				close(running)
				emit(jobs.LevelInfo, "scan", "executing")
				time.Sleep(time.Millisecond)
				return jobs.RunOutcome{
					SourceDigestSHA256: validDigest,
					OutputDigestSHA256: validDigest,
					Summary:            "finished",
				}, nil
			})
		}()

		<-running
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, _ = mgr.RecordEvent(ctx, queued.ID, jobs.LevelInfo, "sidecar", fmt.Sprintf("evt %d", idx), "")
			}(i)
		}
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = mgr.Cancel(ctx, queued.ID, "late cancel")
			}()
		}
		wg.Wait()
		<-doneRun

		finalJob, err := mgr.Get(ctx, queued.ID)
		if err != nil {
			t.Fatalf("managed round %d Get: %v", round, err)
		}
		if !finalJob.Status.IsTerminal() {
			t.Fatalf("managed round %d job stuck in non-terminal status %q", round, finalJob.Status)
		}
		if (finalJob.Status == jobs.StatusCancelled || finalJob.Status == jobs.StatusFailed) && finalJob.OutputDigestSHA256 != "" {
			t.Fatalf("managed round %d non-succeeded job persisted partial output digest: %q", round, finalJob.OutputDigestSHA256)
		}
		if finalJob.Status == jobs.StatusSucceeded && finalJob.OutputDigestSHA256 != validDigest {
			t.Fatalf("managed round %d succeeded job missing verified digest", round)
		}
	}
}

func TestManagerNegativePathsRedactionAndList(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	repo := newMemJobRepo()
	mgr := jobs.NewManager(repo, nil, nil)

	// Invalid Create inputs.
	if _, err := mgr.Create(ctx, "", "", "scan"); !errors.Is(err, jobs.ErrInvalidInput) {
		t.Fatalf("empty project_id: %v", err)
	}
	if _, err := mgr.Create(ctx, "proj_1", "", "   "); !errors.Is(err, jobs.ErrInvalidInput) {
		t.Fatalf("empty job_type: %v", err)
	}

	// Nil execute callback rejected.
	if _, err := mgr.Run(ctx, "proj_1", "", "scan", nil, nil); !errors.Is(err, jobs.ErrInvalidInput) {
		t.Fatalf("Run nil execute: %v", err)
	}
	if _, err := mgr.RunExisting(ctx, "job_missing", nil, nil); !errors.Is(err, jobs.ErrInvalidInput) {
		t.Fatalf("RunExisting nil execute: %v", err)
	}

	// Preflight failure transitions queued -> preflight -> failed with empty output digest.
	preflightErr := errors.New("composer.json unreadable")
	jPF, err := mgr.Run(ctx, "proj_1", "", "scan",
		func(context.Context) error { return preflightErr },
		func(context.Context, jobs.EmitFunc) (jobs.RunOutcome, error) {
			t.Fatal("execute must not run when preflight fails")
			return jobs.RunOutcome{}, nil
		},
	)
	if !errors.Is(err, preflightErr) || jPF.Status != jobs.StatusFailed || jPF.ErrorCode != "PREFLIGHT_FAILED" || jPF.OutputDigestSHA256 != "" {
		t.Fatalf("preflight failure unexpected: job=%+v err=%v", jPF, err)
	}

	// Execution failure transitions running -> failed with empty output digest.
	execErr := errors.New("encoder exited 2")
	jExec, err := mgr.Run(ctx, "proj_2", "", "protect", nil,
		func(context.Context, jobs.EmitFunc) (jobs.RunOutcome, error) {
			return jobs.RunOutcome{OutputDigestSHA256: validDigest}, execErr
		},
	)
	if !errors.Is(err, execErr) || jExec.Status != jobs.StatusFailed || jExec.ErrorCode != "EXECUTION_FAILED" || jExec.OutputDigestSHA256 != "" {
		t.Fatalf("exec failure unexpected: job=%+v err=%v", jExec, err)
	}

	// Invalid digests rejected on Complete.
	jDig, _ := mgr.Create(ctx, "proj_1", "", "scan")
	_, _ = mgr.StartPreflight(ctx, jDig.ID, "")
	_, _ = mgr.StartRunning(ctx, jDig.ID, "")
	if _, err := mgr.Complete(ctx, jDig.ID, "", strings.ToUpper(validDigest), ""); !errors.Is(err, jobs.ErrInvalidDigest) {
		t.Fatalf("uppercase output digest: %v", err)
	}
	if _, err := mgr.Complete(ctx, jDig.ID, "bad-source-digest", validDigest, ""); !errors.Is(err, jobs.ErrInvalidDigest) {
		t.Fatalf("bad source digest: %v", err)
	}
	// RecordEvent defaults invalid level and empty stage.
	ev, err := mgr.RecordEvent(ctx, jDig.ID, jobs.EventLevel("bogus"), "", "msg", "{}")
	if err != nil || ev.Level != jobs.LevelInfo || ev.Stage != "progress" {
		t.Fatalf("RecordEvent defaults: ev=%+v err=%v", ev, err)
	}
	// Fail sanitizes overly long error codes and empty summaries.
	jFailed, err := mgr.Fail(ctx, jDig.ID, strings.Repeat("X", 90), "")
	if err != nil || len(jFailed.ErrorCode) != 64 || jFailed.ErrorSummary != "Job failed" {
		t.Fatalf("Fail sanitization: job=%+v err=%v", jFailed, err)
	}

	// List filtered by projectID and limit.
	p1Jobs, err := mgr.List(ctx, "proj_1", 10)
	if err != nil || len(p1Jobs) != 2 {
		t.Fatalf("List proj_1 got %d err=%v", len(p1Jobs), err)
	}
	allLimited, err := mgr.List(ctx, "", 2)
	if err != nil || len(allLimited) != 2 {
		t.Fatalf("List limit 2 got %d err=%v", len(allLimited), err)
	}

	// RedactDiagnostic: empty, control chars, dynamic token prefix, and >512 byte truncation.
	if jobs.RedactDiagnostic("") != "" {
		t.Fatalf("expected empty redaction for empty string")
	}
	dynTok := strings.Join([]string{"sk", "dyn", strings.Repeat("9", 18)}, "_")
	rawDiag := "err\x00\x07\t" + dynTok + " " + strings.Repeat("z", 700)
	redacted := jobs.RedactDiagnostic(rawDiag)
	if strings.Contains(redacted, dynTok) || strings.ContainsRune(redacted, '\x00') {
		t.Fatalf("redacted leaked secret or NUL: %q", redacted)
	}
	if !strings.HasSuffix(redacted, "...[truncated]") || len(redacted) > 512 {
		t.Fatalf("redacted truncation failed: len=%d val=%q", len(redacted), redacted)
	}
}
