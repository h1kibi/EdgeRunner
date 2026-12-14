package db

import (
	"errors"
	"strings"
)

// FactDedupeKeys returns existing fact dedupe keys for one scan source. Scan
// ingestion loads this once per file instead of issuing one query per candidate.
func (s *ExplorationStore) FactDedupeKeys(source string, limit int) (map[string]bool, error) {
	if s == nil || s.expID <= 0 {
		return nil, errors.New("fact dedupe lookup requires an exploration")
	}
	if limit <= 0 {
		limit = 10000
	}
	if limit > 100000 {
		limit = 100000
	}
	source = strings.TrimSpace(source)
	rows, err := s.db.Query(`SELECT payload->>'dedupe_key' FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact'
  AND payload->>'dedupe_key' IS NOT NULL
  AND ($2::text='' OR payload->>'source'=$2)
LIMIT $3`, s.expID, source, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool, 64)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		if key = strings.TrimSpace(key); key != "" {
			out[key] = true
		}
	}
	return out, rows.Err()
}
