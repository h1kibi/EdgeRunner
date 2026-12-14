package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Evidence quote match states. The set is small and closed: a report quote is
// either present in the cited evidence, demonstrably absent, or could not be
// assessed (empty excerpt, unreadable source).
const (
	EvidenceQuoteMatched     = "matched"
	EvidenceQuoteUnmatched   = "unmatched"
	EvidenceQuoteNotAssessed = "not_assessed"
)

// Demotion reasons keep a demonstrably absent quote distinct from a source that
// could not be read. The latter says nothing about whether the text exists.
const (
	evidenceQuoteUnmatchedReason   = "报告证据引用未在原文中命中"
	evidenceQuoteNotAssessedReason = "报告证据引用无法核验（来源缺失或不可访问），不能据此认为原文存在或不存在"
)

func ValidEvidenceQuoteStatus(status string) bool {
	switch status {
	case EvidenceQuoteMatched, EvidenceQuoteUnmatched, EvidenceQuoteNotAssessed:
		return true
	}
	return false
}

// FindingEvidenceQuote is one report excerpt and the result of matching it
// against the cited evidence source.
type FindingEvidenceQuote struct {
	ID              int64     `json:"id,string"`
	FindingID       int64     `json:"finding_id,string"`
	NodeID          int64     `json:"node_id,string,omitempty"`
	EvidenceVersion int64     `json:"evidence_version"`
	Ref             string    `json:"ref"`
	Excerpt         string    `json:"excerpt"`
	MatchStatus     string    `json:"match_status"`
	MatchMode       string    `json:"match_mode"`
	ContentHash     string    `json:"content_hash"`
	Reason          string    `json:"reason"`
	CreatedAt       time.Time `json:"created_at"`
}

const findingEvidenceQuoteCols = `id,finding_id,evidence_version,ref,excerpt,match_status,match_mode,content_hash,reason,created_at`

func scanFindingEvidenceQuote(sc interface{ Scan(...any) error }, q *FindingEvidenceQuote) error {
	return sc.Scan(&q.ID, &q.FindingID, &q.EvidenceVersion, &q.Ref, &q.Excerpt,
		&q.MatchStatus, &q.MatchMode, &q.ContentHash, &q.Reason, &q.CreatedAt)
}

// SetFindingReportAndEvidenceQuotes writes the report and replaces the finding's
// evidence quote rows in one transaction. A version conflict is detected before
// either write, so neither the report nor the quotes change on rejection.
func (d *DB) SetFindingReportAndEvidenceQuotes(ctx context.Context, findingID int64, report string, version *int64, quotes []FindingEvidenceQuote) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, findingID, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM finding_evidence_quotes WHERE finding_id=$1`, findingID); err != nil {
			return err
		}
		var quoteVersion int64
		if version != nil {
			quoteVersion = *version
		}
		for _, q := range quotes {
			if _, err := tx.Exec(`INSERT INTO finding_evidence_quotes
(finding_id,evidence_version,ref,excerpt,match_status,match_mode,content_hash,reason)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
				findingID, quoteVersion, q.Ref, q.Excerpt, q.MatchStatus, q.MatchMode, q.ContentHash, q.Reason); err != nil {
				return err
			}
		}
		// A confirmed finding may not keep its verdict when the report cites
		// evidence that is absent from the source or could not be assessed at all.
		// Demote it to verifying in the same transaction; prove_goal already rejects
		// non-confirmed findings. A forged reference that becomes not_assessed must
		// not preserve the confirmed verdict.
		var unmatched, notAssessed int
		if err := tx.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE match_status=$2),
 COUNT(*) FILTER (WHERE match_status=$3)
FROM finding_evidence_quotes WHERE finding_id=$1`,
			findingID, EvidenceQuoteUnmatched, EvidenceQuoteNotAssessed).Scan(&unmatched, &notAssessed); err != nil {
			return err
		}
		if unmatched > 0 || notAssessed > 0 {
			reason := evidenceQuoteUnmatchedReason
			if unmatched == 0 {
				reason = evidenceQuoteNotAssessedReason
			}
			var nodeID *int64
			err := tx.QueryRow(`UPDATE findings
SET triage_state='verifying',
    triage_evidence_version=evidence_version,
    triage_reason=$2
WHERE id=$1 AND triage_state='confirmed'
RETURNING node_id`, findingID, reason).Scan(&nodeID)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if nodeID != nil {
				if _, err := tx.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(
      jsonb_set(payload, '{triage_state}', to_jsonb('verifying'::text), true),
      '{triage_reason}', to_jsonb($2::text), true)
WHERE id=$1`, *nodeID, reason); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return n, err
}

func (d *DB) findingEvidenceQuotes(query string, args ...any) ([]FindingEvidenceQuote, error) {
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingEvidenceQuote{}
	for rows.Next() {
		var q FindingEvidenceQuote
		if err := scanFindingEvidenceQuote(rows, &q); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// FindingEvidenceHealth is the task-level report-quote aggregate used by the
// planner projection. It counts quote rows, not findings: one finding may cite
// several excerpts and only some may be assessed.
type FindingEvidenceHealth struct {
	Total       int
	Matched     int
	Unmatched   int
	NotAssessed int
}

func (d *DB) FindingEvidenceHealth(taskID int64) (FindingEvidenceHealth, error) {
	var out FindingEvidenceHealth
	if d == nil || taskID <= 0 {
		return out, errors.New("evidence health requires a task id")
	}
	err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE q.match_status=$2),
 COUNT(*) FILTER (WHERE q.match_status=$3),
 COUNT(*) FILTER (WHERE q.match_status=$4)
FROM finding_evidence_quotes q
JOIN findings f ON f.id=q.finding_id
WHERE f.task_id=$1`, taskID, EvidenceQuoteMatched, EvidenceQuoteUnmatched, EvidenceQuoteNotAssessed).Scan(
		&out.Total, &out.Matched, &out.Unmatched, &out.NotAssessed)
	return out, err
}

// FindingEvidenceQuotes lists the current report's quote checks for one finding.
func (d *DB) FindingEvidenceQuotes(findingID int64) ([]FindingEvidenceQuote, error) {
	return d.findingEvidenceQuotes(`SELECT `+findingEvidenceQuoteCols+` FROM finding_evidence_quotes WHERE finding_id=$1 ORDER BY id`, findingID)
}

// FindingEvidenceQuotesByTask groups quote checks by exploration node id, the id
// space the delivered report iterates. Quotes whose finding has no node are not
// addressable from the report and are omitted.
func (d *DB) FindingEvidenceQuotesByTask(taskID int64) (map[int64][]FindingEvidenceQuote, error) {
	rows, err := d.Query(`SELECT q.id,q.finding_id,COALESCE(f.node_id,0),q.evidence_version,q.ref,q.excerpt,
q.match_status,q.match_mode,q.content_hash,q.reason,q.created_at
FROM finding_evidence_quotes q
JOIN findings f ON f.id=q.finding_id
WHERE f.task_id=$1
ORDER BY q.finding_id,q.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]FindingEvidenceQuote{}
	for rows.Next() {
		var q FindingEvidenceQuote
		if err := rows.Scan(&q.ID, &q.FindingID, &q.NodeID, &q.EvidenceVersion, &q.Ref, &q.Excerpt,
			&q.MatchStatus, &q.MatchMode, &q.ContentHash, &q.Reason, &q.CreatedAt); err != nil {
			return nil, err
		}
		if q.NodeID > 0 {
			out[q.NodeID] = append(out[q.NodeID], q)
		}
	}
	return out, rows.Err()
}

// restoreFindingEvidenceQuotesTx restores quote checks after the findings rows.
// Archives written before the table existed have no entry and restore as an
// empty set. The archived quote id is not reused: it is a per-finding display
// ordering key, not an evidence reference.
func restoreFindingEvidenceQuotesTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	rows, err := decodeArchiveRows(snapshot.Tables["finding_evidence_quotes"])
	if err != nil {
		return err
	}
	for _, row := range rows {
		findingID, ok := jsonInt64(row["finding_id"])
		if !ok || findingID <= 0 {
			return errors.New("invalid archived evidence quote finding id")
		}
		var owned bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, findingID, snapshot.TaskID).Scan(&owned); err != nil {
			return err
		}
		if !owned {
			return fmt.Errorf("evidence quote references finding outside archived task: %d", findingID)
		}
		if status, _ := row["match_status"].(string); status != "" && !ValidEvidenceQuoteStatus(status) {
			return fmt.Errorf("invalid archived evidence quote status %q", status)
		}
		delete(row, "id")
		raw, err := json.Marshal(row)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO finding_evidence_quotes
(finding_id,evidence_version,ref,excerpt,match_status,match_mode,content_hash,reason,created_at)
SELECT finding_id,COALESCE(evidence_version,0),COALESCE(ref,''),COALESCE(excerpt,''),
       COALESCE(match_status,$1),COALESCE(match_mode,''),COALESCE(content_hash,''),COALESCE(reason,''),
       COALESCE(created_at,now())
FROM json_populate_record(NULL::finding_evidence_quotes,$2::json)`, EvidenceQuoteNotAssessed, string(raw)); err != nil {
			return err
		}
	}
	return nil
}
