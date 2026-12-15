package db

import (
	"context"
	"database/sql"
	"strconv"
)

// FindingCaseGroup is one root-cause bucket with its exact member and severity
// counts plus the first page of members. Ungrouped findings share one display
// bucket (CaseID == nil), which keeps legacy rows visible without inventing a
// case id.
type FindingCaseGroup struct {
	CaseID        *int64
	VulnClass     string
	Count         int
	Critical      int
	High          int
	Medium        int
	Low           int
	ReportVersion int64
	ReportStatus  string
	Items         []*DBFinding
}

// ListFindingCaseGroups pages root-cause buckets under the same filter as the
// flat findings list, and returns a bounded member page for each bucket. All
// reads share one repeatable-read snapshot, so a concurrent insert or delete
// cannot make a group count disagree with the members returned beside it.
func (d *DB) ListFindingCaseGroups(f FindingFilter, page, pageSize, memberLimit int) ([]FindingCaseGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 50 {
		pageSize = 50
	}
	if memberLimit <= 0 {
		memberLimit = 20
	}
	if memberLimit > 200 {
		memberLimit = 200
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	tx, err := d.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	where, args := f.where()
	base := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where
	const groupKey = `COALESCE(f.case_id, 0)`

	var groupTotal, findingTotal int
	countQuery := `SELECT COUNT(*), COALESCE(SUM(member_count),0) FROM (` +
		`SELECT COUNT(*) AS member_count` + base + ` GROUP BY ` + groupKey + `) grouped`
	if err := tx.QueryRow(countQuery, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		if err := tx.Commit(); err != nil {
			return nil, 0, 0, err
		}
		return []FindingCaseGroup{}, groupTotal, findingTotal, nil
	}

	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	keyQuery := `SELECT ` + groupKey + ` AS group_key` + base +
		` GROUP BY ` + groupKey + `
ORDER BY (` + groupKey + ` = 0), MAX(f.created_at) DESC, ` + groupKey + ` DESC
LIMIT $` + strconv.Itoa(len(args)+1) + ` OFFSET $` + strconv.Itoa(len(args)+2)
	rows, err := tx.Query(keyQuery, pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	keys := make([]int64, 0, pageSize)
	for rows.Next() {
		var key int64
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return nil, 0, 0, err
		}
		keys = append(keys, key)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, 0, err
	}
	if len(keys) == 0 {
		if err := tx.Commit(); err != nil {
			return nil, 0, 0, err
		}
		return []FindingCaseGroup{}, groupTotal, findingTotal, nil
	}

	metaArgs := append(append([]any{}, args...), keys)
	metaQuery := `SELECT ` + groupKey + ` AS group_key, COUNT(*), COALESCE(MAX(f.vulnclass),''),
 COUNT(*) FILTER (WHERE lower(f.severity)='critical'),
 COUNT(*) FILTER (WHERE lower(f.severity)='high'),
 COUNT(*) FILTER (WHERE lower(f.severity)='medium'),
 COUNT(*) FILTER (WHERE lower(f.severity)='low')` + base +
		` GROUP BY ` + groupKey + ` HAVING ` + groupKey + ` = ANY($` + strconv.Itoa(len(args)+1) + `::bigint[])`
	rows, err = tx.Query(metaQuery, metaArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	meta := make(map[int64]FindingCaseGroup, len(keys))
	for rows.Next() {
		var key int64
		var group FindingCaseGroup
		if err := rows.Scan(&key, &group.Count, &group.VulnClass, &group.Critical, &group.High, &group.Medium, &group.Low); err != nil {
			rows.Close()
			return nil, 0, 0, err
		}
		meta[key] = group
	}
	if err := rows.Close(); err != nil {
		return nil, 0, 0, err
	}

	index := make(map[int64]int, len(keys))
	groups := make([]FindingCaseGroup, 0, len(keys))
	for _, key := range keys {
		group := meta[key]
		if key > 0 {
			caseID := key
			group.CaseID = &caseID
		}
		index[key] = len(groups)
		groups = append(groups, group)
	}
	caseKeys := make([]int64, 0, len(keys))
	for _, key := range keys {
		if key > 0 {
			caseKeys = append(caseKeys, key)
		}
	}
	if len(caseKeys) > 0 {
		reportRows, err := tx.Query(`SELECT case_id, version, status FROM finding_case_reports WHERE case_id = ANY($1)`, caseKeys)
		if err != nil {
			return nil, 0, 0, err
		}
		for reportRows.Next() {
			var caseID, version int64
			var status string
			if err := reportRows.Scan(&caseID, &version, &status); err != nil {
				reportRows.Close()
				return nil, 0, 0, err
			}
			if position, ok := index[caseID]; ok {
				groups[position].ReportVersion = version
				groups[position].ReportStatus = status
			}
		}
		if err := reportRows.Close(); err != nil {
			return nil, 0, 0, err
		}
	}

	memberScope := " WHERE "
	if where != "" {
		memberScope = " AND "
	}
	memberArgs := append(append([]any{}, args...), keys, memberLimit)
	memberQuery := `WITH ranked AS (
	SELECT f.id AS finding_id,
	       ROW_NUMBER() OVER (PARTITION BY ` + groupKey + ` ORDER BY ` + findingOrderClause(f.Sort) + `) AS rn
	FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where + memberScope +
		groupKey + ` = ANY($` + strconv.Itoa(len(args)+1) + `::bigint[])
)
SELECT ` + findingSelectCols + `
FROM findings f
LEFT JOIN tasks t ON f.task_id=t.id
JOIN ranked r ON r.finding_id=f.id
WHERE r.rn <= $` + strconv.Itoa(len(args)+2) + `
ORDER BY ` + groupKey + ` DESC, r.rn`
	rows, err = tx.Query(memberQuery, memberArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	findings, err := scanFindings(rows)
	rows.Close()
	if err != nil {
		return nil, 0, 0, err
	}
	for _, finding := range findings {
		key := int64(0)
		if finding.CaseID != nil {
			key = *finding.CaseID
		}
		if position, ok := index[key]; ok {
			groups[position].Items = append(groups[position].Items, finding)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, 0, err
	}
	return groups, groupTotal, findingTotal, nil
}
