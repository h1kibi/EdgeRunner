package db

import (
	"database/sql"
	"errors"
)

// ProofSources reads evidence within a goal update transaction. It is valid
// only during the verification callback.
type ProofSources struct {
	tx            *sql.Tx
	explorationID int64
}

// ProofActivity includes the recorded result and text from its matched call.
type ProofActivity struct {
	Tool   string
	Result string
	Input  string
}

// Node returns a fact or finding from this exploration or a live direct source.
func (s ProofSources) Node(id int64) (*Node, error) {
	var n Node
	err := s.tx.QueryRow(`SELECT n.id,n.kind,n.state,n.payload,n.exploration_id<>$2
FROM exploration_nodes n
WHERE n.id=$1 AND n.kind IN ('fact','finding') AND (
    n.exploration_id=$2 OR EXISTS (
        SELECT 1 FROM tasks owner
        JOIN task_relations r ON r.task_id=owner.id
        JOIN tasks src ON src.id=r.source_task_id AND src.deleted_at IS NULL
        WHERE owner.exploration_id=$2 AND owner.deleted_at IS NULL AND src.exploration_id=n.exploration_id
    )
)
FOR SHARE OF n`, id, s.explorationID).Scan(&n.ID, &n.Kind, &n.State, &n.Payload, &n.Inherited)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// Finding resolves a finding record ID in the same scope. It also accepts a
// legacy finding node ID where no in-scope finding record uses that number.
func (s ProofSources) Finding(id int64) (*Node, error) {
	var nodeID sql.NullInt64
	err := s.tx.QueryRow(`SELECT f.node_id FROM findings f
JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
WHERE f.id=$1 AND (t.exploration_id=$2 OR EXISTS (
    SELECT 1 FROM tasks owner
    JOIN task_relations r ON r.task_id=owner.id
    WHERE owner.exploration_id=$2 AND owner.deleted_at IS NULL AND r.source_task_id=t.id
))`, id, s.explorationID).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		nodeID = sql.NullInt64{Int64: id, Valid: true}
	} else if err != nil {
		return nil, err
	}
	if !nodeID.Valid {
		return nil, nil
	}
	n, err := s.Node(nodeID.Int64)
	if n != nil && n.Kind != KindFinding {
		return nil, nil
	}
	return n, err
}

// Activities reads successful tool results from this exploration or a direct
// source. Both the result and its matched earlier call are locked for proof.
func (s ProofSources) Activities(ids []int64) ([]ProofActivity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.tx.Query(`SELECT COALESCE(a.tool,''),
 COALESCE(a.summary,'') || E'\n' || COALESCE(a.detail,''), COALESCE(u.input,'')
FROM activity a
LEFT JOIN LATERAL (
 SELECT COALESCE(prior.summary,'') || E'\n' || COALESCE(prior.detail,'') AS input
 FROM activity prior
 WHERE prior.kind = 'tool_use' AND prior.id < a.id
 AND prior.exploration_id = a.exploration_id AND prior.tool_use_id = a.tool_use_id
 AND prior.worker IS NOT DISTINCT FROM a.worker
 AND prior.node_id IS NOT DISTINCT FROM a.node_id
 AND prior.tool IS NOT DISTINCT FROM a.tool
 AND COALESCE(prior.main_seg,0) = COALESCE(a.main_seg,0)
 ORDER BY prior.id DESC LIMIT 1 FOR SHARE OF prior
) u ON a.tool_use_id <> ''
WHERE a.id = ANY($1) AND a.kind = 'tool_result' AND NOT a.is_error
 AND (a.exploration_id = $2 OR EXISTS (
 SELECT 1 FROM tasks owner
 JOIN task_relations r ON r.task_id=owner.id
 JOIN tasks src ON src.id=r.source_task_id AND src.deleted_at IS NULL
 WHERE owner.exploration_id=$2 AND owner.deleted_at IS NULL AND src.exploration_id=a.exploration_id
 ))
ORDER BY a.id FOR SHARE OF a`, ids, s.explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProofActivity, 0, len(ids))
	for rows.Next() {
		var a ProofActivity
		if err := rows.Scan(&a.Tool, &a.Result, &a.Input); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
