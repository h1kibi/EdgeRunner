package db

import (
	"context"
	"time"
)

// TaskCyberspaceQuery is one provider call attempt. It deliberately excludes
// API keys; the query text is the only caller content.
type TaskCyberspaceQuery struct {
	ID                int64     `json:"id"`
	TaskID            int64     `json:"task_id"`
	Provider          string    `json:"provider"`
	Query             string    `json:"query"`
	Page              int       `json:"page"`
	PageSize          int       `json:"page_size"`
	Status            string    `json:"status"`
	ResultCount       int       `json:"result_count"`
	DurationMS        int64     `json:"duration_ms"`
	Error             string    `json:"error"`
	CreatedAt         time.Time `json:"created_at"`
	ProviderJobID     string    `json:"provider_job_id"`
	ProviderRequestID string    `json:"provider_request_id"`
}

// TaskCyberspaceUsage is the task-level operational summary shown beside the
// candidate list. Counts cover actual provider calls, not cache hits.
type TaskCyberspaceUsage struct {
	Queries        int64      `json:"queries"`
	Success        int64      `json:"success"`
	Errors         int64      `json:"errors"`
	Timeouts       int64      `json:"timeouts"`
	RateLimited    int64      `json:"rate_limited"`
	QuotaExhausted int64      `json:"quota_exhausted"`
	Results        int64      `json:"results"`
	LastStatus     string     `json:"last_status,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	LastQueryAt    *time.Time `json:"last_query_at,omitempty"`
	LastDuration   int64      `json:"last_duration_ms,omitempty"`
	LastResultNum  int        `json:"last_result_count,omitempty"`
}

// RecordTaskCyberspaceQuery stores one provider attempt. Callers record failures
// too; a failure is evidence, not an exception.
func (d *DB) RecordTaskCyberspaceQuery(ctx context.Context, q TaskCyberspaceQuery) error {
	_, err := d.RecordTaskCyberspaceQueryReturningID(ctx, q)
	return err
}

// RecordTaskCyberspaceQueryReturningID stores one provider attempt and returns
// its row id so successful searches can link candidates to the query record.
func (d *DB) RecordTaskCyberspaceQueryReturningID(ctx context.Context, q TaskCyberspaceQuery) (int64, error) {
	if d == nil || q.TaskID <= 0 || !validCyberspaceEngine(q.Provider) {
		return 0, nil
	}
	if q.Page <= 0 {
		q.Page = 1
	}
	if q.PageSize < 0 {
		q.PageSize = 0
	}
	if q.DurationMS < 0 {
		q.DurationMS = 0
	}
	if q.ResultCount < 0 {
		q.ResultCount = 0
	}
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO task_cyberspace_queries
(task_id, provider, query, page, page_size, status, result_count, duration_ms, error, provider_job_id, provider_request_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
		q.TaskID, q.Provider, q.Query, q.Page, q.PageSize, q.Status, q.ResultCount, q.DurationMS, q.Error,
		q.ProviderJobID, q.ProviderRequestID).Scan(&id)
	return id, err
}

// TaskCyberspaceUsage summarizes the task's actual provider calls.
func (d *DB) TaskCyberspaceUsage(taskID int64) (TaskCyberspaceUsage, error) {
	out := TaskCyberspaceUsage{}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	err := d.QueryRow(`SELECT COUNT(*),
COALESCE(SUM(CASE WHEN status='success' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN status='error' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN status='timeout' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN status='rate_limited' THEN 1 ELSE 0 END),0),
COALESCE(SUM(CASE WHEN status='quota_exhausted' THEN 1 ELSE 0 END),0),
COALESCE(SUM(result_count),0)
FROM task_cyberspace_queries WHERE task_id=$1`, taskID).Scan(
		&out.Queries, &out.Success, &out.Errors, &out.Timeouts, &out.RateLimited, &out.QuotaExhausted, &out.Results)
	if err != nil {
		return out, err
	}
	var createdAt time.Time
	err = d.QueryRow(`SELECT status, COALESCE(error,''), created_at, duration_ms, result_count
FROM task_cyberspace_queries WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT 1`, taskID).Scan(
		&out.LastStatus, &out.LastError, &createdAt, &out.LastDuration, &out.LastResultNum)
	if err != nil {
		return out, nil // no rows is a normal empty history
	}
	out.LastQueryAt = &createdAt
	return out, nil
}

// ListTaskCyberspaceQueries returns recent attempts for operator inspection.
func (d *DB) ListTaskCyberspaceQueries(taskID int64, limit int) ([]TaskCyberspaceQuery, error) {
	if d == nil || taskID <= 0 {
		return []TaskCyberspaceQuery{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id, task_id, provider, query, page, page_size, status,
result_count, duration_ms, error, created_at,
COALESCE(provider_job_id,''), COALESCE(provider_request_id,'')
FROM task_cyberspace_queries WHERE task_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskCyberspaceQuery{}
	for rows.Next() {
		var q TaskCyberspaceQuery
		if err := rows.Scan(&q.ID, &q.TaskID, &q.Provider, &q.Query, &q.Page, &q.PageSize,
			&q.Status, &q.ResultCount, &q.DurationMS, &q.Error, &q.CreatedAt,
			&q.ProviderJobID, &q.ProviderRequestID); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}
