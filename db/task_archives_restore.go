package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// CompleteTaskArchive performs the hot-store compaction only after the external
// package has been fully written and checksummed. The task/exploration rows remain
// as minimal ID stubs; all heavyweight task-owned rows move into the package.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	var dependent int64
	err = tx.QueryRow(`SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Prevent task/asset ownership from changing while exclusivity is rechecked.
	if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if err := deleteWatchdogTaskDataTx(tx, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID); err != nil {
		return err
	}
	for _, table := range []string{"skill_usage", "tool_usage"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE task_id=$1 OR exploration_id=$2`, taskID, expID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM finding_case_reports WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM finding_cases WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_dimensions WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_footholds WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM target_closures WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_authorized_cidrs WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_policy_changes WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_cyberspace_candidates WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_cyberspace_queries WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_service_defenses WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_business_health WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM coverage_ledger WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM capability_ledger WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_channels WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_sessions WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM application_models WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM credential_attempt_reservations WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM credential_attempts WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_credentials WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_identity_relations WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_identity_entities WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
	} {
		if _, err := tx.Exec(statement.query, statement.args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)`, taskID); err != nil {
		return err
	}
	if len(snapshot.ExclusiveAssetIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
)`, taskID, snapshot.ExclusiveAssetIDs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE explorations SET description='',goal='',status='open' WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), snapshot.FormatVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreTaskArchive restores PostgreSQL rows from a verified manifest. It is
// idempotent for accounting/traffic retry scenarios and returns non-fatal
// warnings for global objects that intentionally are not recreated.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores a v2 package whose heavyweight LLM
// record history is stored as a sequence of JSON objects outside manifest.json.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return nil, fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return nil, fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	// 资产先于台账恢复，来源引用在台账行插入前写入；只在本事务内延迟校验。
	if _, err := tx.Exec(`SET CONSTRAINTS assets_via_foothold_id_fkey DEFERRED`); err != nil {
		return nil, err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return nil, err
	}
	if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return nil, fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	warnings := []string{}
	validFootholds, err := archivedTaskFootholdIDs(snapshot.Tables["task_footholds"], taskID)
	if err != nil {
		return nil, err
	}
	assetMap, assetWarnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"], validFootholds)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, assetWarnings...)

	// The task row exists as an archived stub. Restore its global references only
	// when the current instance still owns them; never recreate categories/profiles.
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	// json_populate_record turns an absent key into NULL, which a NOT NULL column
	// rejects. Older archives predate these fields; use the column defaults.
	for key, def := range map[string]any{
		"finish_reason":        "",
		"auto_pivot_scope":     true,
		"pivot_cloud_metadata": false,
	} {
		if value, exists := taskRow[key]; !exists || value == nil {
			taskRow[key] = def
		}
	}
	categoryID, _ := jsonInt64(taskRow["category_id"])
	if categoryID > 0 && !rowExists(tx, "task_categories", categoryID) {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("任务分类 %d 已删除，已恢复为未分类", categoryID))
	}
	companyID, _ := jsonInt64(taskRow["company_id"])
	if companyID > 0 && !rowExists(tx, "companies", companyID) {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("任务企业 %d 已删除，企业关联已跳过", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		profileID, _ := jsonInt64(taskRow[key])
		if profileID > 0 && !rowExists(tx, "llm_profiles", profileID) {
			taskRow[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM 配置 %d 已删除，已从任务配置中移除", profileID))
		}
	}
	if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], expID); err != nil {
		return nil, err
	}
	if err := restoreTaskStub(tx, taskRow, taskID, remainingTimeoutSeconds); err != nil {
		return nil, err
	}

	remappedTables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingTriageFields(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	// Insert graph rows in foreign-key order. The archived stub has no graph rows,
	// so an ID conflict signals external corruption and must stop the restore.
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskRelations(tx, taskID, remappedTables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"side_question_sessions", "side_question_requests"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskScopes(tx, remappedTables["task_scope"], assetMap); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if warning, err := restoreTaskLLMProfiles(tx, remappedTables["task_llm_profiles"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"task_asset_links", "task_asset_dimensions", "task_footholds", "target_closures", "task_authorized_cidrs", "task_policy_changes", "task_cyberspace_candidates", "task_cyberspace_queries", "task_service_defenses", "task_business_health", "coverage_ledger", "capability_ledger", "task_credentials", "task_identity_entities", "task_identity_relations", "task_sessions", "credential_attempts", "credential_attempt_reservations", "task_channels", "application_models", "finding_cases", "finding_case_reports", "findings"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := insertArchiveRows(tx, "finding_retests", remappedTables["finding_retests"]); err != nil {
		return nil, fmt.Errorf("restore finding_retests: %w", err)
	}
	// A retest that was pending/running when the archive was written has no live
	// conversation after restore. Keep the history but release the per-finding
	// active slot so a new retest can be started; the unique partial index makes
	// restoring it verbatim block every future retest for that finding.
	if _, err := tx.Exec(`UPDATE finding_retests r
SET status='stopped', error=CASE WHEN error='' THEN '归档恢复时发现未结束的复测，已置为 stopped' ELSE error END,
    finished_at=COALESCE(finished_at, now())
FROM findings f
WHERE f.id=r.finding_id AND f.task_id=$1 AND r.status IN ('pending','running')`, taskID); err != nil {
		return nil, fmt.Errorf("settle archived finding_retests: %w", err)
	}
	// The archive barrier quiesced every authentication, so a pending
	// reservation in the package has no live owner. Restore it as unresolved
	// instead of pretending it is still in flight.
	if _, err := tx.Exec(`UPDATE credential_attempt_reservations
SET state=$2, detail=CASE WHEN detail='' THEN $3 ELSE detail END, updated_at=now()
WHERE task_id=$1 AND state=$4`,
		taskID, CredentialReservationUnsettled,
		"归档恢复时发现未结算的认证预留：结果未知，需人工复核", CredentialReservationPending); err != nil {
		return nil, fmt.Errorf("restore unresolved credential reservations: %w", err)
	}
	if err := insertArchiveRows(tx, "finding_followups", remappedTables["finding_followups"]); err != nil {
		return nil, fmt.Errorf("restore finding_followups: %w", err)
	}
	if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding traffic: %w", err)
	}
	if err := restoreFindingEvidenceQuotesTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding evidence quotes: %w", err)
	}
	if streamedLLMRecords != "" {
		count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
		if err != nil {
			return nil, fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return nil, fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return nil, fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := restoreInterceptRows(tx, remappedTables["intercept_pending"]); err != nil {
		return nil, err
	}
	warningsRaw, _ := json.Marshal(warnings)
	if _, err := tx.Exec(`UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); err != nil {
		return nil, err
	}
	return warnings, tx.Commit()
}

func restoreExplorationStub(tx *sql.Tx, raw json.RawMessage, expID int64) error {
	_, err := tx.Exec(`UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(raw)))
	return err
}

func restoreTaskStub(tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 finish_reason=archived.finish_reason,auto_pivot_scope=archived.auto_pivot_scope,
 pivot_cloud_metadata=archived.pivot_cloud_metadata,
 deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(raw), remaining)
	return err
}

// normalizeArchivedFindingTriageFields fills the triage result columns added by
// ALTER after the first archive format. NULL would violate their NOT NULL
// constraints; the empty values are truthful for a row archived before them.
func normalizeArchivedFindingTriageFields(raw json.RawMessage) (json.RawMessage, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if refs, ok := row["triage_refs"]; !ok || refs == nil {
			row["triage_refs"] = []any{}
		}
		if reason, ok := row["triage_reason"]; !ok || reason == nil {
			row["triage_reason"] = ""
		}
	}
	return json.Marshal(rows)
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func archiveRowString(row map[string]any, key string) string {
	value, ok := row[key]
	if !ok || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return strings.TrimSpace(text)
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func archiveRowStrings(row map[string]any, key string) []string {
	value, ok := row[key]
	if !ok || value == nil {
		return nil
	}
	switch list := value.(type) {
	case []string:
		return normalizeLedgerEvidenceRefs(list)
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return normalizeLedgerEvidenceRefs(out)
	case string:
		return normalizeLedgerEvidenceRefs([]string{list})
	default:
		return nil
	}
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func rowExists(tx *sql.Tx, table string, id int64) bool {
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" {
		return false
	}
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists)
	return exists
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	// json_populate_recordset inserts NULL for absent columns, bypassing SQL
	// defaults; fill required historical fields before restoring rows.
	if table == "llm_usage" && len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			if len(row["error_code"]) == 0 || string(row["error_code"]) == "null" {
				row["error_code"] = json.RawMessage(`""`)
			}
			if legacy := row["queue_ms"]; len(row["first_event_ms"]) == 0 && len(legacy) != 0 {
				var ms int
				if err := json.Unmarshal(legacy, &ms); err != nil {
					return fmt.Errorf("restore legacy LLM first event latency: %w", err)
				}
				// Zero in the old column could mean either unmeasured or immediate.
				if ms != 0 {
					row["first_event_ms"] = legacy
				}
			}
			delete(row, "queue_ms")
			legacyContent, totalLatency := row["ttft_ms"], row["latency_ms"]
			if len(row["first_content_ms"]) == 0 && len(legacyContent) != 0 && string(legacyContent) != "null" && len(totalLatency) != 0 && string(totalLatency) != "null" {
				var first, total int
				if err := json.Unmarshal(legacyContent, &first); err != nil {
					return fmt.Errorf("restore legacy LLM first content latency: %w", err)
				}
				if err := json.Unmarshal(totalLatency, &total); err != nil {
					return fmt.Errorf("restore legacy LLM total latency: %w", err)
				}
				if first < total {
					row["first_content_ms"] = legacyContent
				}
			}
			delete(row, "ttft_ms")
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	if table == "capability_ledger" && len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			if len(row["channel"]) == 0 || string(row["channel"]) == "null" || string(row["channel"]) == `""` {
				row["channel"] = json.RawMessage(`"unknown"`)
			}
			if len(row["instance"]) == 0 || string(row["instance"]) == "null" {
				row["instance"] = json.RawMessage(`""`)
			}
			if len(row["preconditions"]) == 0 || string(row["preconditions"]) == "null" {
				row["preconditions"] = json.RawMessage(`[]`)
			}
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	if table == "task_channels" && len(raw) > 0 {
		// Released archives may contain rows that differ only by name casing.
		// Modern schema uses a case-insensitive unique identity, so two such rows
		// cannot both exist. Renaming one during restore would silently change the
		// name other records use to refer to a target-side resource, so stop and
		// return every conflicting row for manual resolution instead.
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		type channelRow struct {
			taskID int64
			kind   string
			name   string
			id     int64
		}
		seen := make(map[string]channelRow, len(rows))
		var conflicts []string
		for _, row := range rows {
			var item channelRow
			if len(row["task_id"]) > 0 {
				_ = json.Unmarshal(row["task_id"], &item.taskID)
			}
			if len(row["kind"]) > 0 {
				_ = json.Unmarshal(row["kind"], &item.kind)
			}
			if len(row["name"]) > 0 {
				_ = json.Unmarshal(row["name"], &item.name)
			}
			if len(row["id"]) > 0 {
				_ = json.Unmarshal(row["id"], &item.id)
			}
			identity := fmt.Sprintf("%d\x00%s\x00%s", item.taskID, item.kind, strings.ToLower(item.name))
			if previous, exists := seen[identity]; exists {
				conflicts = append(conflicts, fmt.Sprintf("task=%d kind=%s name=%q（id=%d）与 name=%q（id=%d）",
					item.taskID, item.kind, previous.name, previous.id, item.name, item.id))
				continue
			}
			seen[identity] = item
		}
		if len(conflicts) > 0 {
			return fmt.Errorf("%w：%s；恢复会改变清理台账名称引用，已停止。请人工合并或改名后重新导出归档",
				ErrTaskArchiveChannelConflict, strings.Join(conflicts, "；"))
		}
		// owner / cleanup_blocked_reason were added after the first archive
		// format. json_populate_recordset writes NULL for absent columns and
		// bypasses their NOT NULL defaults, so backfill released archives.
		for _, row := range rows {
			for _, field := range []string{"owner", "cleanup_blocked_reason"} {
				if len(row[field]) == 0 || string(row[field]) == "null" {
					row[field] = json.RawMessage(`""`)
				}
			}
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	if (table == "task_cyberspace_candidates" || table == "task_cyberspace_queries") && len(raw) > 0 {
		// provider_job_id / provider_request_id were added after the first
		// cyberspace archive format. json_populate_recordset writes NULL for absent
		// columns and bypasses their NOT NULL defaults, so backfill released archives.
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		fields := []string{"provider_job_id"}
		if table == "task_cyberspace_queries" {
			fields = append(fields, "provider_request_id")
		}
		for _, row := range rows {
			for _, field := range fields {
				if len(row[field]) == 0 || string(row[field]) == "null" {
					row[field] = json.RawMessage(`""`)
				}
			}
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	if (table == "task_identity_entities" || table == "task_identity_relations") && len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, row := range rows {
			defaults := map[string]string{
				"attributes": `{}`, "source": `""`, "confidence": `"observed"`, "evidence_refs": `[]`,
			}
			if table == "task_identity_entities" {
				defaults["domain"] = `""`
				defaults["object_id"] = `""`
			}
			for field, value := range defaults {
				if len(row[field]) == 0 || string(row[field]) == "null" {
					row[field] = json.RawMessage(value)
				}
			}
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	if (table == "side_question_sessions" || table == "side_question_requests") && len(raw) > 0 {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		field := "memory"
		if table == "side_question_requests" {
			field = "context_info"
		}
		for _, row := range rows {
			if len(row[field]) == 0 || string(row[field]) == "null" {
				row[field] = json.RawMessage(`{}`)
			}
		}
		var err error
		raw, err = json.Marshal(rows)
		if err != nil {
			return err
		}
	}
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "task_asset_dimensions": true, "finding_cases": true, "finding_case_reports": true, "findings": true, "finding_retests": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
		"task_footholds": true, "target_closures": true, "task_authorized_cidrs": true, "task_policy_changes": true, "task_cyberspace_candidates": true, "task_cyberspace_queries": true, "task_service_defenses": true, "task_business_health": true, "coverage_ledger": true, "capability_ledger": true, "task_channels": true, "task_sessions": true, "application_models": true, "task_credentials": true, "task_identity_entities": true, "task_identity_relations": true,
		"credential_attempts": true, "credential_attempt_reservations": true,
		"finding_followups": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	if table == "coverage_ledger" || table == "capability_ledger" {
		rows, err := decodeArchiveRows(raw)
		if err != nil {
			return err
		}
		for _, row := range rows {
			status := archiveRowString(row, "status")
			refs := archiveRowStrings(row, "evidence_refs")
			reason := archiveRowString(row, "reason")
			if table == "coverage_ledger" {
				if err := validateCoverageEvidence(status, refs, reason); err != nil {
					return fmt.Errorf("archive %s row: %w", table, err)
				}
			} else if err := validateCapabilityEvidence(status, refs, reason); err != nil {
				return fmt.Errorf("archive %s row: %w", table, err)
			}
		}
	}
	_, err := tx.Exec(`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`, string(raw))
	return err
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	statement, err := tx.Prepare(`INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer statement.Close()
	decoder := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := statement.Exec(string(trimmed)); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// archivedTaskFootholdIDs validates the restored task's ledger before any
// archived asset can reference it.
func archivedTaskFootholdIDs(raw json.RawMessage, taskID int64) (map[int64]bool, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	ids := make(map[int64]bool, len(rows))
	for _, row := range rows {
		id, ok := jsonInt64(row["id"])
		if !ok || id <= 0 {
			return nil, errors.New("archived foothold has invalid id")
		}
		if owner, ok := jsonInt64(row["task_id"]); !ok || owner != taskID {
			return nil, errors.New("archived foothold belongs to a different task")
		}
		if ids[id] {
			return nil, errors.New("archived foothold id is duplicated")
		}
		ids[id] = true
	}
	return ids, nil
}

func restoreArchiveAssets(tx *sql.Tx, taskID int64, raw json.RawMessage, validFootholds map[int64]bool) (map[int64]int64, []string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	warnings := []string{}
	type viaLink struct {
		assetID int64
		viaOld  int64
	}
	viaLinks := make([]viaLink, 0)
	type viaFootholdLink struct {
		assetID    int64
		footholdID int64
	}
	viaFootholdLinks := make([]viaFootholdLink, 0)
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		// 旧归档没有 network_zone；json_populate_record 会把缺失字段写成 NULL，
		// 绕过 NOT NULL 默认值。via_asset_id 与 via_foothold_id 先置空，全部
		// 资产映射完成后再回填，避免中间态触发外键。
		if zone, _ := row["network_zone"].(string); strings.TrimSpace(zone) == "" {
			row["network_zone"] = "global"
		}
		viaOld, _ := jsonInt64(row["via_asset_id"])
		row["via_asset_id"] = nil
		viaFootholdOld, hasViaFoothold := jsonInt64(row["via_foothold_id"])
		row["via_foothold_id"] = nil
		restoreViaFoothold := hasViaFoothold && viaFootholdOld > 0 && validFootholds[viaFootholdOld]
		if hasViaFoothold && viaFootholdOld > 0 && !restoreViaFoothold {
			warnings = append(warnings, fmt.Sprintf("资产 %d 的来源立足点 %d 不在本次归档快照中，来源引用已清空", oldID, viaFootholdOld))
		}
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			row["company_id"] = nil
			row["company_source"] = "explicit"
			warnings = append(warnings, fmt.Sprintf("资产 %d 的企业 %d 已删除，已恢复为未归属", oldID, companyID))
		}
		if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if viaOld > 0 {
				viaLinks = append(viaLinks, viaLink{assetID: existing, viaOld: viaOld})
			}
			if restoreViaFoothold {
				viaFootholdLinks = append(viaFootholdLinks, viaFootholdLink{assetID: existing, footholdID: viaFootholdOld})
			}
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		if rowExists(tx, "assets", oldID) {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); err != nil {
				return nil, nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("资产 ID %d 已被占用，恢复为 %d", oldID, candidate))
		}
		row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
		assetRaw, _ := json.Marshal(row)
		res, err := tx.Exec(`INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
		if err != nil {
			return nil, nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			existing, found, findErr := findArchiveAssetNaturalID(tx, row)
			if findErr != nil || !found {
				return nil, nil, errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
			}
			candidate = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
		}
		mapping[oldID] = candidate
		if viaOld > 0 {
			viaLinks = append(viaLinks, viaLink{assetID: candidate, viaOld: viaOld})
		}
		if restoreViaFoothold {
			viaFootholdLinks = append(viaFootholdLinks, viaFootholdLink{assetID: candidate, footholdID: viaFootholdOld})
		}
	}
	for _, link := range viaLinks {
		viaID, ok := mapping[link.viaOld]
		if !ok || viaID == link.assetID {
			continue
		}
		if _, err := tx.Exec(`UPDATE assets SET via_asset_id=$1 WHERE id=$2`, viaID, link.assetID); err != nil {
			return nil, nil, err
		}
	}
	if len(viaFootholdLinks) > 0 {
		assetIDs := make([]int64, len(viaFootholdLinks))
		footholdIDs := make([]int64, len(viaFootholdLinks))
		for i, link := range viaFootholdLinks {
			assetIDs[i] = link.assetID
			footholdIDs[i] = link.footholdID
		}
		// 外键延迟到提交时校验，台账行在后续步骤写入。复用同一自然键资产时只
		// 填充空引用，不覆盖其他任务仍持有的真实来源关系。
		if _, err := tx.Exec(`UPDATE assets asset SET via_foothold_id=link.foothold_id
FROM unnest($1::bigint[],$2::bigint[]) AS link(asset_id,foothold_id)
WHERE asset.id=link.asset_id AND (asset.via_foothold_id IS NULL OR asset.via_foothold_id=link.foothold_id)`,
			assetIDs, footholdIDs); err != nil {
			return nil, nil, err
		}
	}
	return mapping, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

func findArchiveAssetNaturalID(tx *sql.Tx, row map[string]any) (int64, bool, error) {
	typeName, _ := row["type"].(string)
	stringValue := func(key string) string {
		value, _ := row[key].(string)
		return value
	}
	zone := strings.TrimSpace(stringValue("network_zone"))
	if zone == "" {
		zone = "global"
	}
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1 AND network_zone=$2`, []any{stringValue("domain"), zone}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1 AND network_zone=$2`, []any{stringValue("ip"), zone}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2 AND network_zone=$3`, []any{stringValue("domain"), stringValue("record_type"), zone}
	case "app":
		if bundle := stringValue("bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{stringValue("app_name")}
		}
	case "service":
		if stringValue("service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1 AND network_zone=$2`, []any{stringValue("url"), zone}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4 AND network_zone=$5`, []any{stringValue("domain"), stringValue("ip"), port, stringValue("service_name"), zone}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2 AND network_zone=$3`, []any{stringValue("url"), stringValue("method"), zone}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id int64
	err := tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	for name, raw := range tables {
		out[name] = raw
	}
	for _, table := range []string{"exploration_anchors", "task_asset_links", "task_asset_dimensions", "task_footholds"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if old, ok := jsonInt64(row["asset_id"]); ok {
				if replacement, exists := mapping[old]; exists {
					row["asset_id"] = replacement
				}
			}
			if table == "task_footholds" {
				// json_populate_recordset writes absent keys as NULL; older archives
				// predate these NOT NULL columns, so restore their empty value.
				for _, key := range []string{"self_ips", "gateway_ips"} {
					if value, exists := row[key]; !exists || value == nil {
						row[key] = []string{}
					}
				}
				for key, value := range map[string]any{
					"instance_epoch":    0,
					"entry_fingerprint": "",
				} {
					if existing, exists := row[key]; !exists || existing == nil {
						row[key] = value
					}
				}
				if _, exists := row["last_verified_at"]; !exists {
					row["last_verified_at"] = nil
				}
			}
		}
		out[table], _ = json.Marshal(rows)
	}
	if rows, err := decodeArchiveRows(tables["task_credentials"]); err != nil {
		return nil, err
	} else {
		for _, row := range rows {
			if old, ok := jsonInt64(row["source_asset_id"]); ok {
				if replacement, exists := mapping[old]; exists {
					row["source_asset_id"] = replacement
				}
			}
			// Older archives predate header_name; json_populate_recordset writes
			// absent keys as NULL, which would violate the NOT NULL column.
			if value, exists := row["header_name"]; !exists || value == nil {
				row["header_name"] = ""
			}
		}
		out["task_credentials"], _ = json.Marshal(rows)
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			key := "asset_ids"
			container := row
			if table == "exploration_nodes" {
				payload, ok := row["payload"].(map[string]any)
				if !ok {
					continue
				}
				container = payload
			}
			if values, ok := container[key].([]any); ok {
				for i, value := range values {
					if old, ok := jsonInt64(value); ok {
						if replacement, exists := mapping[old]; exists {
							values[i] = replacement
						}
					}
				}
				container[key] = values
			}
		}
		out[table], _ = json.Marshal(rows)
	}
	return out, nil
}

func restoreTaskRelations(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, ok := jsonInt64(row["source_task_id"])
		if !ok || !liveTaskExists(tx, sourceID) {
			warnings = append(warnings, fmt.Sprintf("来源任务 %d 不可用，继承关系已跳过", sourceID))
			continue
		}
		created, _ := row["created_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(tx *sql.Tx, raw json.RawMessage, assetMap map[int64]int64) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("企业 %d 已删除，关联范围已跳过", companyID))
			continue
		}
		// 旧归档没有 network_zone 与 origin_asset_id；缺失键会被写成 NULL。
		if zone, _ := row["network_zone"].(string); strings.TrimSpace(zone) == "" {
			row["network_zone"] = "global"
		}
		originOld, _ := jsonInt64(row["origin_asset_id"])
		row["origin_asset_id"] = nil
		if originNew, ok := assetMap[originOld]; ok && originOld > 0 {
			row["origin_asset_id"] = originNew
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(kept)
	_, err = tx.Exec(`INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
	return warnings, err
}

func restoreTaskLLMProfiles(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID, ok := jsonInt64(row["profile_id"])
		if !ok || !rowExists(tx, "llm_profiles", profileID) {
			warnings = append(warnings, fmt.Sprintf("LLM 配置 %d 已删除，配置链项已跳过", profileID))
			continue
		}
		taskID, _ := jsonInt64(row["task_id"])
		status, _ := row["status"].(string)
		lastError, _ := row["last_error"].(string)
		exhaustedAt, _ := row["exhausted_at"].(string)
		createdAt, _ := row["created_at"].(string)
		updatedAt, _ := row["updated_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, taskID, profileID, position, status, lastError,
			nilIfEmptyString(exhaustedAt), nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(tx *sql.Tx, raw json.RawMessage) error {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		// Archives predating approval snapshots lack this NOT NULL column.
		if source, _ := row["decision_source"].(string); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason, _ := row["reason"].(string); strings.HasPrefix(reason, "[模型]") {
				source = "model"
			}
			row["decision_source"] = source
		}
		if status, _ := row["status"].(string); status == "pending" {
			row["status"] = "timeout"
			row["reason"] = "任务归档期间审批已超时"
			row["decided_at"] = time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "任务归档期间审批已超时"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			// An archived run cannot resume its former result callback.
			audit["execution_status"] = "unknown"
		}
	}
	if len(rows) == 0 {
		return nil
	}
	encoded, _ := json.Marshal(rows)
	_, err = tx.Exec(`INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
	return err
}

func liveTaskExists(tx *sql.Tx, id int64) bool {
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists)
	return exists
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore removes compact metadata after every external
// component has been verified and the package has been consumed.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	res, err := d.Exec(`DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub permanently removes the cold task after its package has
// been staged for deletion. Dependency protection is rechecked transactionally.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = tx.QueryRow(`SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchivedAggregateStats returns compact summaries used by global dashboards so
// cold data does not disappear from historical totals.
func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	rows, err := d.Query(`SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}
