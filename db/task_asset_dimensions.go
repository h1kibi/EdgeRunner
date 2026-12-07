package db

import (
	"context"
	"errors"
	"strings"
)

var ErrTaskAssetDimensionInvalid = errors.New("invalid task asset dimension")

// ListTaskAssetDimensions returns the explicit overrides grouped by asset.
func (s *AssetStore) ListTaskAssetDimensions(taskID int64) (map[int64]map[string]bool, error) {
	out := map[int64]map[string]bool{}
	if s == nil || s.db == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT asset_id, dimension, applicable
FROM task_asset_dimensions WHERE task_id=$1 ORDER BY asset_id, dimension`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var assetID int64
		var dimension string
		var applicable bool
		if err := rows.Scan(&assetID, &dimension, &applicable); err != nil {
			return nil, err
		}
		if out[assetID] == nil {
			out[assetID] = map[string]bool{}
		}
		out[assetID][dimension] = applicable
	}
	return out, rows.Err()
}

// ReplaceTaskAssetDimensions replaces one asset's explicit set. Empty dimensions
// clears the override and restores the class heuristic. The asset must already
// be linked to the task.
func (s *AssetStore) ReplaceTaskAssetDimensions(ctx context.Context, taskID, assetID int64, dimensions []string, source, evidenceRef string) error {
	if s == nil || s.db == nil || taskID <= 0 || assetID <= 0 {
		return ErrTaskAssetDimensionInvalid
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "manual"
	}
	evidenceRef = strings.TrimSpace(evidenceRef)
	seen := map[string]bool{}
	cleaned := make([]string, 0, len(dimensions))
	for _, dimension := range dimensions {
		dimension = strings.TrimSpace(dimension)
		if dimension == "" || seen[dimension] {
			continue
		}
		seen[dimension] = true
		cleaned = append(cleaned, dimension)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var linked bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
SELECT 1 FROM task_asset_links WHERE task_id=$1 AND asset_id=$2)`, taskID, assetID).Scan(&linked); err != nil {
		return err
	}
	if !linked {
		return ErrTaskAssetAssetNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM task_asset_dimensions WHERE task_id=$1 AND asset_id=$2`, taskID, assetID); err != nil {
		return err
	}
	for _, dimension := range cleaned {
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_asset_dimensions(task_id, asset_id, dimension, applicable, source, evidence_ref)
VALUES($1,$2,$3,true,$4,$5)`, taskID, assetID, dimension, source, evidenceRef); err != nil {
			return err
		}
	}
	return tx.Commit()
}
