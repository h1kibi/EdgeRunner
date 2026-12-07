package db

import "database/sql"

// ActivitiesByIDs loads execution steps by id, limited to the current
// exploration and its direct source tasks. Anything else returns no row, which
// keeps a proof check from reading another task's trace by guessing ids.
func (s *ExplorationStore) ActivitiesByIDs(ids []int64) ([]Activity, error) {
	if s == nil {
		return nil, nil
	}
	return scopedActivitiesByIDs(s.db, s.expID, ids)
}

func scopedActivitiesByIDs(q rowsQuerier, explorationID int64, ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(`SELECT a.id, COALESCE(a.worker,''), COALESCE(a.kind,''),
       COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error,
       COALESCE(a.summary,''), COALESCE(a.detail,''), a.metadata, a.created_at
FROM activity a
WHERE a.id = ANY($1)
  AND (
    a.exploration_id = $2
    OR a.exploration_id IN (
      SELECT source.exploration_id
      FROM tasks owner
      JOIN task_relations relation ON relation.task_id = owner.id
      JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at IS NULL
      WHERE owner.exploration_id = $2 AND owner.deleted_at IS NULL
    )
  )
ORDER BY a.id`, ids, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Activity, 0, len(ids))
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID,
			&a.IsError, &a.Summary, &a.Detail, &a.Metadata, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecentActivities returns the newest execution steps (detail included) for one
// node, or for the whole exploration when nodeID <= 0. Used by zero-friction
// credential capture to locate a verbatim secret in recent tool output.
func (s *ExplorationStore) RecentActivities(nodeID int64, limit int) ([]Activity, error) {
	if s == nil {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	const cols = `id, COALESCE(node_id,0), COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''),
 COALESCE(summary,''), COALESCE(detail,''), is_error, created_at`
	var rows *sql.Rows
	var err error
	if nodeID > 0 {
		rows, err = s.db.Query(`SELECT `+cols+` FROM activity
WHERE exploration_id=$1 AND node_id=$2 ORDER BY id DESC LIMIT $3`, s.expID, nodeID, limit)
	} else {
		rows, err = s.db.Query(`SELECT `+cols+` FROM activity
WHERE exploration_id=$1 ORDER BY id DESC LIMIT $2`, s.expID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Activity, 0, limit)
	for rows.Next() {
		var a Activity
		var node int64
		if err := rows.Scan(&a.ID, &node, &a.Worker, &a.Kind, &a.Tool,
			&a.Summary, &a.Detail, &a.IsError, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.NodeID = &node
		out = append(out, a)
	}
	return out, rows.Err()
}
