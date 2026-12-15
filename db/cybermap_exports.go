package db

import (
	"database/sql"
	"time"
)

// CyberMapExport indexes one export job submitted to the external CyberMap
// service. The artifact itself stays in CyberMap; EdgeRunner stores only the
// download metadata and never persists the service token.
type CyberMapExport struct {
	ID          int64     `json:"id"`
	JobID       string    `json:"job_id"`
	Engine      string    `json:"engine"`
	Format      string    `json:"format"`
	Query       string    `json:"query"`
	Filename    string    `json:"filename"`
	Status      string    `json:"status"`
	RecordCount int64     `json:"record_count"`
	Error       string    `json:"error"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const cyberMapExportColumns = `id, job_id, engine, format, query, filename, status,
record_count, error, created_at, updated_at`

func scanCyberMapExport(sc interface{ Scan(...any) error }) (*CyberMapExport, error) {
	var e CyberMapExport
	if err := sc.Scan(&e.ID, &e.JobID, &e.Engine, &e.Format, &e.Query, &e.Filename,
		&e.Status, &e.RecordCount, &e.Error, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	return &e, nil
}

// CreateCyberMapExport records a newly submitted export job.
func (d *DB) CreateCyberMapExport(jobID, engine, format, query, filename, status string) (*CyberMapExport, error) {
	if d == nil {
		return nil, sql.ErrConnDone
	}
	if status == "" {
		status = "pending"
	}
	row := d.QueryRow(`INSERT INTO cybermap_exports(job_id, engine, format, query, filename, status)
VALUES($1,$2,$3,$4,$5,$6)
ON CONFLICT (job_id) DO UPDATE SET
  engine=EXCLUDED.engine, format=EXCLUDED.format, query=EXCLUDED.query,
  filename=EXCLUDED.filename, status=EXCLUDED.status, updated_at=now()
RETURNING `+cyberMapExportColumns, jobID, engine, format, query, filename, status)
	return scanCyberMapExport(row)
}

// GetCyberMapExport returns one export job, or nil when absent.
func (d *DB) GetCyberMapExport(jobID string) (*CyberMapExport, error) {
	if d == nil {
		return nil, nil
	}
	row := d.QueryRow(`SELECT `+cyberMapExportColumns+` FROM cybermap_exports WHERE job_id=$1`, jobID)
	e, err := scanCyberMapExport(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return e, err
}

// ListCyberMapExports returns recent export jobs, newest first.
func (d *DB) ListCyberMapExports(limit int) ([]*CyberMapExport, error) {
	if d == nil {
		return []*CyberMapExport{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+cyberMapExportColumns+` FROM cybermap_exports ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CyberMapExport{}
	for rows.Next() {
		e, err := scanCyberMapExport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpdateCyberMapExport refreshes the cached job status, filename and result summary.
func (d *DB) UpdateCyberMapExport(jobID, status, filename string, recordCount int64, errMsg string) error {
	if d == nil {
		return nil
	}
	if recordCount < 0 {
		recordCount = 0
	}
	_, err := d.Exec(`UPDATE cybermap_exports SET status=$2, filename=$3, record_count=$4, error=$5, updated_at=now() WHERE job_id=$1`,
		jobID, status, filename, recordCount, errMsg)
	return err
}
