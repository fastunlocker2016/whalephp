package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const maxEventsPerJob = 1000

// Status represents a persistent lifecycle state of a WALLPHP job.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusPreflight Status = "preflight"
	StatusRunning   Status = "running"
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// EventLevel classifies a persisted job event.
type EventLevel string

const (
	LevelInfo  EventLevel = "info"
	LevelWarn  EventLevel = "warn"
	LevelError EventLevel = "error"
)

var (
	// ErrNotFound indicates the requested job does not exist.
	ErrNotFound = errors.New("job not found")
	// ErrInvalidTransition indicates a disallowed state transition was attempted.
	ErrInvalidTransition = errors.New("invalid job state transition")
	// ErrInvalidDigest indicates a required SHA-256 hex digest is missing or malformed.
	ErrInvalidDigest = errors.New("invalid sha256 output digest")
	// ErrJobCancelled indicates the job was cancelled before completion.
	ErrJobCancelled = errors.New("job was cancelled")
	// ErrInvalidInput indicates missing or invalid job creation inputs.
	ErrInvalidInput = errors.New("invalid job input")
	// ErrEventLimitReached indicates the per-job event cap was reached.
	ErrEventLimitReached = errors.New("job event limit reached")
)

// Job represents a persisted background inspection or planning job.
type Job struct {
	ID                 string     `json:"id"`
	ProjectID          string     `json:"project_id"`
	ProfileID          string     `json:"profile_id,omitempty"`
	JobType            string     `json:"job_type"`
	Status             Status     `json:"status"`
	StartedAt          *time.Time `json:"started_at,omitempty"`
	FinishedAt         *time.Time `json:"finished_at,omitempty"`
	SourceDigestSHA256 string     `json:"source_digest_sha256,omitempty"`
	OutputDigestSHA256 string     `json:"output_digest_sha256,omitempty"`
	ErrorCode          string     `json:"error_code,omitempty"`
	ErrorSummary       string     `json:"error_summary,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// JobEvent records an ordered, redacted progress or diagnostic event for a job.
type JobEvent struct {
	ID           int64      `json:"id,omitempty"`
	JobID        string     `json:"job_id"`
	Seq          int        `json:"seq"`
	Stage        string     `json:"stage"`
	Level        EventLevel `json:"level"`
	Message      string     `json:"message"`
	MetadataJSON string     `json:"metadata_json,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Repository persists job rows and ordered job events atomically.
type Repository interface {
	CreateJob(ctx context.Context, job Job, initialEvent JobEvent) error
	GetJob(ctx context.Context, id string) (Job, error)
	ListJobs(ctx context.Context, projectID string, limit int) ([]Job, error)
	TransitionJob(ctx context.Context, job Job, event JobEvent) error
	AppendEvent(ctx context.Context, event JobEvent) error
	ListEvents(ctx context.Context, jobID string) ([]JobEvent, error)
}

// CanTransition enforces the Phase 1 job state machine:
//
//	queued -> preflight -> running -> succeeded | failed | cancelled
//	preflight ----------------------> failed
func CanTransition(from, to Status) bool {
	switch from {
	case StatusQueued:
		return to == StatusPreflight
	case StatusPreflight:
		return to == StatusRunning || to == StatusFailed
	case StatusRunning:
		return to == StatusSucceeded || to == StatusFailed || to == StatusCancelled
	default:
		return false
	}
}

// IsTerminal reports whether s is a final job state.
func (s Status) IsTerminal() bool {
	return s == StatusSucceeded || s == StatusFailed || s == StatusCancelled
}

// RunOutcome holds verified digests produced by a completed execution step.
type RunOutcome struct {
	SourceDigestSHA256 string
	OutputDigestSHA256 string
	Summary            string
}

// PreflightFunc validates preconditions before execution starts.
type PreflightFunc func(ctx context.Context) error

// EmitFunc records a redacted progress event during execution.
type EmitFunc func(level EventLevel, stage, message string)

// ExecuteFunc runs the cancellable body of a job and returns verified output digests.
type ExecuteFunc func(ctx context.Context, emit EmitFunc) (RunOutcome, error)

type activeJob struct {
	cancel     context.CancelFunc
	managed    bool
	cancelReq  bool
	cancelNote string
	done       chan struct{}
}

// Manager coordinates job state transitions, persistent events, and cooperative cancellation.
type Manager struct {
	repo Repository
	clk  clock.Clock
	ids  clock.IDGenerator

	transMu sync.Mutex
	mu      sync.Mutex
	active  map[string]*activeJob
	seqNums map[string]int
}

// NewManager constructs a job Manager backed by repo.
func NewManager(repo Repository, clk clock.Clock, ids clock.IDGenerator) *Manager {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if ids == nil {
		ids = clock.CryptoIDGenerator{}
	}
	return &Manager{
		repo:    repo,
		clk:     clk,
		ids:     ids,
		active:  make(map[string]*activeJob),
		seqNums: make(map[string]int),
	}
}

// Create queues a new job and persists its initial queued event.
func (m *Manager) Create(ctx context.Context, projectID, profileID, jobType string) (Job, error) {
	if strings.TrimSpace(projectID) == "" || strings.TrimSpace(jobType) == "" {
		return Job{}, fmt.Errorf("%w: project_id and job_type are required", ErrInvalidInput)
	}
	id, err := m.ids.NewID("job")
	if err != nil {
		return Job{}, fmt.Errorf("generate job id: %w", err)
	}
	now := m.clk.Now().UTC()
	job := Job{
		ID:        id,
		ProjectID: projectID,
		ProfileID: profileID,
		JobType:   jobType,
		Status:    StatusQueued,
		CreatedAt: now,
		UpdatedAt: now,
	}
	event := JobEvent{
		JobID:     id,
		Seq:       1,
		Stage:     string(StatusQueued),
		Level:     LevelInfo,
		Message:   "Job queued",
		CreatedAt: now,
	}
	if err := m.repo.CreateJob(ctx, job, event); err != nil {
		return Job{}, fmt.Errorf("create job: %w", err)
	}
	m.mu.Lock()
	m.seqNums[id] = 1
	m.mu.Unlock()
	return job, nil
}

// StartPreflight transitions a job from queued to preflight.
func (m *Manager) StartPreflight(ctx context.Context, jobID, message string) (Job, error) {
	if strings.TrimSpace(message) == "" {
		message = "Starting preflight checks"
	}
	return m.transition(ctx, jobID, StatusPreflight, LevelInfo, message, func(j *Job, now time.Time) error {
		ts := now
		j.StartedAt = &ts
		return nil
	})
}

// StartRunning transitions a job from preflight to running.
func (m *Manager) StartRunning(ctx context.Context, jobID, message string) (Job, error) {
	if strings.TrimSpace(message) == "" {
		message = "Preflight passed; executing job"
	}
	return m.transition(ctx, jobID, StatusRunning, LevelInfo, message, nil)
}

// Complete transitions a running job to succeeded only after verifying a valid output SHA-256 digest
// and confirming cancellation has not been requested.
func (m *Manager) Complete(ctx context.Context, jobID, sourceDigest, outputDigest, message string) (Job, error) {
	if !isValidSHA256Hex(outputDigest) {
		return Job{}, fmt.Errorf("%w: output digest must be 64 lowercase hex characters", ErrInvalidDigest)
	}
	if sourceDigest != "" && !isValidSHA256Hex(sourceDigest) {
		return Job{}, fmt.Errorf("%w: source digest must be 64 lowercase hex characters", ErrInvalidDigest)
	}

	if strings.TrimSpace(message) == "" {
		message = "Job completed with verified output digest"
	}
	return m.transition(ctx, jobID, StatusSucceeded, LevelInfo, message, func(j *Job, now time.Time) error {
		m.mu.Lock()
		cancelled := false
		if act, ok := m.active[jobID]; ok && act.cancelReq {
			cancelled = true
		}
		m.mu.Unlock()
		if cancelled {
			return ErrJobCancelled
		}
		ts := now
		j.FinishedAt = &ts
		j.SourceDigestSHA256 = sourceDigest
		j.OutputDigestSHA256 = outputDigest
		return nil
	})
}

// Fail transitions a preflight or running job to failed with redacted error details.
// Partial output digests are never stored on failed jobs.
func (m *Manager) Fail(ctx context.Context, jobID, errorCode, errorSummary string) (Job, error) {
	redacted := RedactDiagnostic(errorSummary)
	if redacted == "" {
		redacted = "Job failed"
	}
	code := sanitizeErrorCode(errorCode)
	return m.transition(ctx, jobID, StatusFailed, LevelError, redacted, func(j *Job, now time.Time) error {
		ts := now
		j.FinishedAt = &ts
		j.OutputDigestSHA256 = ""
		j.ErrorCode = code
		j.ErrorSummary = redacted
		return nil
	})
}

// Cancel cooperatively cancels an active job.
// If the job is managed by Run, Cancel triggers its context cancellation and waits for Run
// to persist the terminal state (or ctx cancellation). Otherwise it transitions a running job
// directly to cancelled.
func (m *Manager) Cancel(ctx context.Context, jobID, reason string) (Job, error) {
	redacted := RedactDiagnostic(reason)
	if redacted == "" {
		redacted = "Job cancelled by request"
	}

	m.mu.Lock()
	act, ok := m.active[jobID]
	if ok {
		act.cancelReq = true
		act.cancelNote = redacted
		cancelFn := act.cancel
		managed := act.managed
		doneCh := act.done
		m.mu.Unlock()

		if cancelFn != nil {
			cancelFn()
		}
		if managed && doneCh != nil {
			select {
			case <-doneCh:
			case <-ctx.Done():
				return Job{}, ctx.Err()
			}
			return m.repo.GetJob(context.WithoutCancel(ctx), jobID)
		}
	} else {
		m.mu.Unlock()
	}

	return m.transition(ctx, jobID, StatusCancelled, LevelWarn, redacted, func(j *Job, now time.Time) error {
		ts := now
		j.FinishedAt = &ts
		j.OutputDigestSHA256 = ""
		j.ErrorCode = "CANCELLED"
		j.ErrorSummary = redacted
		return nil
	})
}

// RecordEvent appends a redacted progress or warning event to an existing job.
func (m *Manager) RecordEvent(ctx context.Context, jobID string, level EventLevel, stage, message, metadataJSON string) (JobEvent, error) {
	if !isValidEventLevel(level) {
		level = LevelInfo
	}
	if strings.TrimSpace(stage) == "" {
		stage = "progress"
	}

	seq, err := m.nextSeq(ctx, jobID)
	if err != nil {
		return JobEvent{}, err
	}
	if seq > maxEventsPerJob {
		return JobEvent{}, ErrEventLimitReached
	}

	event := JobEvent{
		JobID:        jobID,
		Seq:          seq,
		Stage:        stage,
		Level:        level,
		Message:      RedactDiagnostic(message),
		MetadataJSON: metadataJSON,
		CreatedAt:    m.clk.Now().UTC(),
	}
	if err := m.repo.AppendEvent(ctx, event); err != nil {
		return JobEvent{}, fmt.Errorf("append job event: %w", err)
	}
	return event, nil
}

// Get returns a job by ID.
func (m *Manager) Get(ctx context.Context, jobID string) (Job, error) {
	return m.repo.GetJob(ctx, jobID)
}

// List returns jobs, optionally filtered by projectID.
func (m *Manager) List(ctx context.Context, projectID string, limit int) ([]Job, error) {
	return m.repo.ListJobs(ctx, projectID, limit)
}

// Events returns all persisted events for a job in sequence order.
func (m *Manager) Events(ctx context.Context, jobID string) ([]JobEvent, error) {
	return m.repo.ListEvents(ctx, jobID)
}

// Run executes a full persistent job lifecycle (queued -> preflight -> running -> terminal)
// with cooperative cancellation and guaranteed state persistence.
func (m *Manager) Run(
	ctx context.Context,
	projectID, profileID, jobType string,
	preflight PreflightFunc,
	execute ExecuteFunc,
) (Job, error) {
	if execute == nil {
		return Job{}, fmt.Errorf("%w: execute callback is required", ErrInvalidInput)
	}

	job, err := m.Create(ctx, projectID, profileID, jobType)
	if err != nil {
		return Job{}, err
	}
	return m.RunExisting(ctx, job.ID, preflight, execute)
}

// RunExisting runs a previously queued job through preflight, execution, and terminal transition.
func (m *Manager) RunExisting(
	ctx context.Context,
	jobID string,
	preflight PreflightFunc,
	execute ExecuteFunc,
) (Job, error) {
	if execute == nil {
		return Job{}, fmt.Errorf("%w: execute callback is required", ErrInvalidInput)
	}

	persistCtx := context.WithoutCancel(ctx)
	runCtx, cancel := context.WithCancel(ctx)
	entry := &activeJob{
		cancel:  cancel,
		managed: true,
		done:    make(chan struct{}),
	}

	m.mu.Lock()
	m.active[jobID] = entry
	m.mu.Unlock()

	defer func() {
		cancel()
		m.mu.Lock()
		delete(m.active, jobID)
		m.mu.Unlock()
		close(entry.done)
	}()

	job, err := m.StartPreflight(persistCtx, jobID, "Running preflight checks")
	if err != nil {
		return Job{}, err
	}

	if preflight != nil {
		if err := preflight(runCtx); err != nil {
			code := "PREFLIGHT_FAILED"
			if runCtx.Err() != nil {
				code = "PREFLIGHT_CANCELLED"
			}
			failed, fErr := m.Fail(persistCtx, jobID, code, err.Error())
			if fErr != nil {
				return job, fErr
			}
			return failed, err
		}
	}
	if runCtx.Err() != nil {
		failed, fErr := m.Fail(persistCtx, jobID, "PREFLIGHT_CANCELLED", runCtx.Err().Error())
		if fErr != nil {
			return job, fErr
		}
		return failed, runCtx.Err()
	}

	job, err = m.StartRunning(persistCtx, jobID, "Preflight succeeded; running task")
	if err != nil {
		return job, err
	}

	emit := func(level EventLevel, stage, message string) {
		_, _ = m.RecordEvent(persistCtx, jobID, level, stage, message, "")
	}

	outcome, execErr := execute(runCtx, emit)

	m.mu.Lock()
	cancelRequested := entry.cancelReq
	cancelNote := entry.cancelNote
	m.mu.Unlock()

	if cancelRequested || runCtx.Err() != nil || errors.Is(execErr, context.Canceled) || errors.Is(execErr, context.DeadlineExceeded) {
		reason := cancelNote
		if reason == "" && runCtx.Err() != nil {
			reason = runCtx.Err().Error()
		}
		if reason == "" && execErr != nil {
			reason = execErr.Error()
		}
		if reason == "" {
			reason = "Job cancelled"
		}
		cancelled, cErr := m.transition(persistCtx, jobID, StatusCancelled, LevelWarn, reason, func(j *Job, now time.Time) error {
			ts := now
			j.FinishedAt = &ts
			j.OutputDigestSHA256 = ""
			j.ErrorCode = "CANCELLED"
			j.ErrorSummary = RedactDiagnostic(reason)
			return nil
		})
		if cErr != nil {
			return job, cErr
		}
		if execErr != nil {
			return cancelled, execErr
		}
		return cancelled, ErrJobCancelled
	}

	if execErr != nil {
		failed, fErr := m.Fail(persistCtx, jobID, "EXECUTION_FAILED", execErr.Error())
		if fErr != nil {
			return job, fErr
		}
		return failed, execErr
	}

	if !isValidSHA256Hex(outcome.OutputDigestSHA256) {
		failed, fErr := m.Fail(persistCtx, jobID, "INVALID_OUTPUT_DIGEST", "output digest missing or invalid; refusing to mark succeeded")
		if fErr != nil {
			return job, fErr
		}
		return failed, ErrInvalidDigest
	}

	succeeded, sErr := m.Complete(persistCtx, jobID, outcome.SourceDigestSHA256, outcome.OutputDigestSHA256, outcome.Summary)
	if sErr != nil {
		if errors.Is(sErr, ErrJobCancelled) {
			m.mu.Lock()
			reason := entry.cancelNote
			m.mu.Unlock()
			if reason == "" {
				reason = "Job cancelled"
			}
			cancelled, cErr := m.transition(persistCtx, jobID, StatusCancelled, LevelWarn, reason, func(j *Job, now time.Time) error {
				ts := now
				j.FinishedAt = &ts
				j.OutputDigestSHA256 = ""
				j.ErrorCode = "CANCELLED"
				j.ErrorSummary = RedactDiagnostic(reason)
				return nil
			})
			if cErr != nil {
				return job, cErr
			}
			return cancelled, ErrJobCancelled
		}
		return job, sErr
	}
	return succeeded, nil
}

func (m *Manager) transition(
	ctx context.Context,
	jobID string,
	target Status,
	level EventLevel,
	message string,
	mutate func(j *Job, now time.Time) error,
) (Job, error) {
	m.transMu.Lock()
	defer m.transMu.Unlock()

	current, err := m.repo.GetJob(ctx, jobID)
	if err != nil {
		return Job{}, err
	}
	if !CanTransition(current.Status, target) {
		return Job{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, current.Status, target)
	}

	now := m.clk.Now().UTC()
	current.Status = target
	current.UpdatedAt = now
	if mutate != nil {
		if err := mutate(&current, now); err != nil {
			return Job{}, err
		}
	}

	seq, err := m.nextSeq(ctx, jobID)
	if err != nil {
		return Job{}, err
	}
	event := JobEvent{
		JobID:     jobID,
		Seq:       seq,
		Stage:     string(target),
		Level:     level,
		Message:   RedactDiagnostic(message),
		CreatedAt: now,
	}

	if err := m.repo.TransitionJob(ctx, current, event); err != nil {
		return Job{}, fmt.Errorf("persist job transition %s: %w", target, err)
	}
	return current, nil
}

func (m *Manager) nextSeq(ctx context.Context, jobID string) (int, error) {
	m.mu.Lock()
	if last, ok := m.seqNums[jobID]; ok {
		next := last + 1
		m.seqNums[jobID] = next
		m.mu.Unlock()
		return next, nil
	}
	m.mu.Unlock()

	events, err := m.repo.ListEvents(ctx, jobID)
	if err != nil {
		return 0, fmt.Errorf("load job events for seq: %w", err)
	}
	maxSeq := 0
	for _, ev := range events {
		if ev.Seq > maxSeq {
			maxSeq = ev.Seq
		}
	}

	m.mu.Lock()
	if existing, ok := m.seqNums[jobID]; ok && existing > maxSeq {
		maxSeq = existing
	}
	next := maxSeq + 1
	m.seqNums[jobID] = next
	m.mu.Unlock()
	return next, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidEventLevel(l EventLevel) bool {
	return l == LevelInfo || l == LevelWarn || l == LevelError
}

func sanitizeErrorCode(code string) string {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return "JOB_ERROR"
	}
	if len(trimmed) > 64 {
		return trimmed[:64]
	}
	return trimmed
}
