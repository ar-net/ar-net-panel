// Package nakivo defines the Nakivo Backup & Replication integration contract.
//
// HTTPClient talks to Director via official JSON-RPC POST /c/router
// (AuthenticationManagement.login + JobSummaryManagement / JobManagement).
// Auto-restore runs an existing RECOVERY_*/FLASH_BOOT job via JobManagement.run
// when target.recovery_job_id is set.
package nakivo

import (
	"context"
	"errors"
	"time"
)

// ErrNotImplemented is returned by the placeholder adapter.
var ErrNotImplemented = errors.New("nakivo: adapter not implemented yet — configure HTTPClient")

// Job is a backup job.
type Job struct {
	ID            string
	Name          string
	Type          string
	LastRunAt     *time.Time
	LastSuccessAt *time.Time
	LastStatus    string
}

// RecoveryPoint is a restorable point in time.
type RecoveryPoint struct {
	ID        string
	JobID     string
	CreatedAt time.Time
}

// RestoreRequest describes a restore to execute (only from an approved restore plan).
type RestoreRequest struct {
	JobID           string
	RecoveryPointID string
	Target          map[string]any
}

// TaskRef identifies a running Nakivo task.
type TaskRef struct{ ID string }

// TaskStatus of a running task.
type TaskStatus struct {
	State   string
	Message string
}

// Client is the integration contract; implementations must pin the Director TLS fingerprint,
// use timeouts, retry with backoff and a circuit breaker.
type Client interface {
	Login(ctx context.Context) error
	ListJobs(ctx context.Context) ([]Job, error)
	GetJob(ctx context.Context, id string) (Job, error)
	ListRecoveryPoints(ctx context.Context, jobID string) ([]RecoveryPoint, error)
	StartRestore(ctx context.Context, req RestoreRequest) (TaskRef, error)
	GetTask(ctx context.Context, ref TaskRef) (TaskStatus, error)
}

// Unimplemented is a placeholder that always fails closed.
type Unimplemented struct{}

func (Unimplemented) Login(context.Context) error                 { return ErrNotImplemented }
func (Unimplemented) ListJobs(context.Context) ([]Job, error)     { return nil, ErrNotImplemented }
func (Unimplemented) GetJob(context.Context, string) (Job, error) { return Job{}, ErrNotImplemented }
func (Unimplemented) ListRecoveryPoints(context.Context, string) ([]RecoveryPoint, error) {
	return nil, ErrNotImplemented
}
func (Unimplemented) StartRestore(context.Context, RestoreRequest) (TaskRef, error) {
	return TaskRef{}, ErrNotImplemented
}
func (Unimplemented) GetTask(context.Context, TaskRef) (TaskStatus, error) {
	return TaskStatus{}, ErrNotImplemented
}

var _ Client = Unimplemented{}
