package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestTaskChannelsUpsertStatesAndLimits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels")

	expires := time.Now().UTC().Add(24 * time.Hour)
	first, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "bridge_file", Name: "bridge.php", State: "active",
		Location: "shared/scripts/bridge.php", ExpiresAt: &expires,
		Capabilities: []string{"http_bridge_template"}, CleanupRequired: true,
		CleanupNote: "部署后删除目标侧文件",
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID <= 0 || first.State != "active" || first.ExpiresAt == nil || !first.CleanupRequired {
		t.Fatalf("first channel = %+v", first)
	}
	second, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "bridge_file", Name: "bridge.php", State: "verified",
		Location: "shared/scripts/bridge.php", ExpiresAt: &expires,
		Capabilities: []string{"http", "probe"}, CleanupRequired: true,
		CleanupNote: "重新生成后清理旧副本",
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.State != "verified" {
		t.Fatalf("upsert = %+v, first = %+v", second, first)
	}
	channels, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(channels) != 1 {
		t.Fatalf("channels = %+v err=%v", channels, err)
	}
	if len(channels[0].Capabilities) != 2 || channels[0].Capabilities[0] != "http" {
		t.Fatalf("capabilities = %+v", channels[0].Capabilities)
	}

	if ok, err := d.SetTaskChannelState(task.ID, "bridge_file", "bridge.php", "closed", "已关闭但待确认删除"); err != nil || !ok {
		t.Fatalf("set closed = %v err=%v", ok, err)
	}
	closed, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(closed) != 1 || closed[0].State != "closed" || !closed[0].CleanupRequired {
		t.Fatalf("closed channel = %+v err=%v", closed, err)
	}
	if ok, err := d.SetTaskChannelState(task.ID, "bridge_file", "bridge.php", "cleaned", "目标侧已删除"); err != nil || !ok {
		t.Fatalf("set cleaned = %v err=%v", ok, err)
	}
	cleaned, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(cleaned) != 1 || cleaned[0].CleanupRequired {
		t.Fatalf("cleaned channel = %+v err=%v", cleaned, err)
	}

	for _, kind := range []string{"pivot", "listener"} {
		name := kind + "-one"
		if _, err := d.UpsertTaskChannel(TaskChannel{
			TaskID: task.ID, Kind: kind, Name: name, State: "active", CleanupRequired: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	limited, err := d.ListTaskChannels(task.ID, 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("limited channels = %+v err=%v", limited, err)
	}
}

func TestTaskChannelsRejectInvalidAndCarryNoSecretColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels invalid")

	cases := []TaskChannel{
		{TaskID: 0, Kind: "pivot", Name: "x"},
		{TaskID: task.ID, Kind: "unknown", Name: "x"},
		{TaskID: task.ID, Kind: "pivot", Name: ""},
		{TaskID: task.ID, Kind: "pivot", Name: "x", State: "unknown"},
	}
	for _, in := range cases {
		if _, err := d.UpsertTaskChannel(in); err == nil {
			t.Fatalf("invalid channel accepted: %+v", in)
		}
	}
	if ok, err := d.SetTaskChannelState(task.ID, "pivot", "missing", "closed", ""); err != nil || ok {
		t.Fatalf("missing state update = %v err=%v", ok, err)
	}

	rows, err := d.Query(`SELECT column_name FROM information_schema.columns
WHERE table_name='task_channels'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			t.Fatal(err)
		}
		if column == "token" || column == "secret" || column == "secret_hint" {
			t.Fatalf("task_channels contains secret column %q", column)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestTaskChannelOperatorEditsWriteAudit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels audit")

	_, change, err := d.UpsertTaskChannelWithAudit(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "test-user", State: "active",
		Location: "target portal /admin/users", CleanupRequired: true,
		CleanupNote: "删除测试账号",
	}, "alice", "创建测试账号")
	if err != nil {
		t.Fatal(err)
	}
	if change.Kind != "channel_inventory" || change.Operator != "alice" || change.Reason != "创建测试账号" ||
		len(change.Before) != 0 || len(change.After) != 1 || !strings.Contains(change.After[0], "test-user") {
		t.Fatalf("inventory audit = %+v", change)
	}

	cleaned, change, err := d.SetTaskChannelStateWithAudit(task.ID, "account", "test-user", "cleaned", "目标侧已删除", "bob", "人工确认清理")
	if err != nil {
		t.Fatal(err)
	}
	if cleaned.State != "cleaned" || cleaned.CleanupRequired {
		t.Fatalf("cleaned channel = %+v", cleaned)
	}
	if change.Kind != "channel_cleanup" || change.Operator != "bob" || change.Reason != "人工确认清理" ||
		len(change.Before) != 1 || len(change.After) != 1 ||
		!strings.Contains(change.Before[0], "state=active") || !strings.Contains(change.After[0], "state=cleaned") {
		t.Fatalf("cleanup audit = %+v", change)
	}
	// The audit keeps identity and state but not the target-side location or note.
	if strings.Contains(change.Before[0], "location=") || strings.Contains(change.Before[0], "note=") ||
		strings.Contains(change.Before[0], "target portal /admin/users") ||
		strings.Contains(change.Before[0], "删除测试账号") {
		t.Fatalf("cleanup audit leaked inventory details: %+v", change.Before)
	}
	changes, err := d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil || len(changes) != 2 || changes[0].Kind != "channel_cleanup" || changes[1].Kind != "channel_inventory" {
		t.Fatalf("policy changes = %+v err=%v", changes, err)
	}

	if _, _, err := d.SetTaskChannelStateWithAudit(task.ID, "account", "test-user", "closed", "", "bob", ""); err == nil {
		t.Fatal("empty reason was accepted")
	}
	if _, _, err := d.SetTaskChannelStateWithAudit(task.ID, "account", "missing", "closed", "", "bob", "确认清理"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing channel err = %v", err)
	}
	summary, err := d.SummarizeTaskChannels(task.ID)
	if err != nil || summary.Total != 1 || summary.Cleaned != 1 || summary.CleanupRequired != 0 {
		t.Fatalf("summary = %+v err=%v", summary, err)
	}

	// Manual registration must not overwrite the cleaned row, even when the
	// operator changes the name casing.
	if _, _, err := d.UpsertTaskChannelWithAudit(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "TEST-USER", State: "active", CleanupRequired: true,
	}, "alice", "重复登记"); !errors.Is(err, ErrTaskChannelExists) {
		t.Fatalf("duplicate registration err = %v, want ErrTaskChannelExists", err)
	}
	stored, err := d.GetTaskChannel(task.ID, "account", "test-user")
	if err != nil || stored == nil || stored.State != "cleaned" || stored.CleanupRequired {
		t.Fatalf("duplicate registration changed the row: %+v err=%v", stored, err)
	}

	// Re-enabling a cleaned resource puts it back in the cleanup queue.
	reopened, _, err := d.SetTaskChannelStateWithAudit(task.ID, "account", "test-user", "active", "重新启用验证", "bob", "恢复测试账号")
	if err != nil {
		t.Fatal(err)
	}
	if reopened.State != "active" || !reopened.CleanupRequired {
		t.Fatalf("re-enabled channel = %+v, want active and cleanup_required", reopened)
	}
	summary, err = d.SummarizeTaskChannels(task.ID)
	if err != nil || summary.CleanupRequired != 1 || summary.Cleaned != 0 {
		t.Fatalf("re-enabled summary = %+v err=%v", summary, err)
	}
}

func TestTaskChannelsCaseInsensitiveIdentity(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels case identity")

	first, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "Ops-User", State: "active", CleanupRequired: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Tool-driven upsert treats casing as the same identity and refreshes it.
	second, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "OPS-USER", State: "verified", CleanupRequired: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Name != "Ops-User" || second.State != "verified" {
		t.Fatalf("case-variant upsert = %+v, first = %+v", second, first)
	}
	// Manual registration must not overwrite the same identity with new casing.
	if _, _, err := d.UpsertTaskChannelWithAudit(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "ops-user", State: "active", CleanupRequired: true,
	}, "alice", "重复登记"); !errors.Is(err, ErrTaskChannelExists) {
		t.Fatalf("case-variant registration err = %v, want ErrTaskChannelExists", err)
	}
	// The database itself rejects a duplicate even when application checks race.
	_, err = d.Exec(`INSERT INTO task_channels(task_id, kind, name, state)
VALUES($1,'account','oPs-UsEr','active')`, task.ID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("direct case duplicate err = %v, want 23505", err)
	}
	channels, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(channels) != 1 {
		t.Fatalf("channels = %+v err=%v", channels, err)
	}
}

func TestTaskChannelsConcurrentCaseVariantRegistration(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels case race")

	const attempts = 8
	start := make(chan struct{})
	errs := make(chan error, attempts)
	var wg sync.WaitGroup
	for i := range attempts {
		name := "race-user"
		if i%2 == 1 {
			name = "RACE-USER"
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			<-start
			_, _, err := d.UpsertTaskChannelWithAudit(TaskChannel{
				TaskID: task.ID, Kind: "account", Name: name, State: "active", CleanupRequired: true,
			}, "alice", "并发登记")
			errs <- err
		}(name)
	}
	close(start)
	wg.Wait()
	close(errs)

	succeeded := 0
	for err := range errs {
		switch {
		case err == nil:
			succeeded++
		case !errors.Is(err, ErrTaskChannelExists):
			t.Fatalf("concurrent registration err = %v", err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("succeeded = %d, want exactly one registration", succeeded)
	}
	channels, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(channels) != 1 {
		t.Fatalf("channels = %+v err=%v", channels, err)
	}
}

func TestSchemaRejectsTaskChannelCaseDuplicatesWithoutDataLoss(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels case migration")

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // tests roll back simulated legacy data

	// Simulate a released database: case-sensitive UNIQUE, no lower(name) index.
	if _, err := tx.Exec(`DROP INDEX IF EXISTS task_channels_task_kind_lower_name_uidx`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`ALTER TABLE task_channels ADD CONSTRAINT task_channels_task_id_kind_name_key
UNIQUE (task_id, kind, name)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO task_channels(task_id, kind, name, state, cleanup_note)
VALUES($1,'account','LegacyName','active','保留最新一次清理说明')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO task_channels(task_id, kind, name, state, cleanup_note)
VALUES($1,'account','legacyname','closed','保留关闭状态')`, task.ID); err != nil {
		t.Fatal(err)
	}

	type channelRow struct {
		id    int64
		name  string
		state string
		note  string
	}
	readRows := func() []channelRow {
		t.Helper()
		rows, err := tx.Query(`SELECT id, name, state, cleanup_note FROM task_channels
WHERE task_id=$1 ORDER BY id`, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []channelRow
		for rows.Next() {
			var row channelRow
			if err := rows.Scan(&row.id, &row.name, &row.state, &row.note); err != nil {
				t.Fatal(err)
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// The migration must stop and leave both identities untouched.
	if _, err := tx.Exec(`SAVEPOINT channel_duplicates`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(schemaSQL); err == nil {
		t.Fatal("schema migration accepted case-insensitive duplicate channels")
	} else if !strings.Contains(err.Error(), "大小写") || !strings.Contains(err.Error(), "人工") {
		t.Fatalf("migration error does not identify the required manual step: %v", err)
	}
	if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT channel_duplicates`); err != nil {
		t.Fatal(err)
	}

	before := readRows()
	if len(before) != 2 {
		t.Fatalf("migration lost channel rows: %+v", before)
	}
	if before[0].name != "LegacyName" || before[0].state != "active" || before[0].note != "保留最新一次清理说明" {
		t.Fatalf("first row changed: %+v", before[0])
	}
	if before[1].name != "legacyname" || before[1].state != "closed" || before[1].note != "保留关闭状态" {
		t.Fatalf("duplicate row was renamed or otherwise changed: %+v", before[1])
	}
	var oldConstraint int
	if err := tx.QueryRow(`SELECT count(*) FROM pg_constraint
WHERE conrelid=to_regclass('task_channels')
  AND conname='task_channels_task_id_kind_name_key'`).Scan(&oldConstraint); err != nil {
		t.Fatal(err)
	}
	if oldConstraint != 1 {
		t.Fatalf("failed migration must not drop the legacy constraint before the conflict is resolved: count=%d", oldConstraint)
	}
	var indexDef string
	if err := tx.QueryRow(`SELECT COALESCE(pg_get_indexdef(to_regclass('task_channels_task_kind_lower_name_uidx')), '')`).Scan(&indexDef); err != nil {
		t.Fatal(err)
	}
	if indexDef != "" {
		t.Fatalf("unique index was created over unresolved duplicates: %q", indexDef)
	}

	// After the operator resolves the conflict, the same schema migrates cleanly
	// and preserves every row that was not explicitly renamed by the operator.
	if _, err := tx.Exec(`UPDATE task_channels SET name='legacyname-resolved' WHERE id=$1`, before[1].id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema migration after manual resolution: %v", err)
	}
	if err := tx.QueryRow(`SELECT count(*) FROM pg_constraint
WHERE conrelid=to_regclass('task_channels')
  AND conname='task_channels_task_id_kind_name_key'`).Scan(&oldConstraint); err != nil {
		t.Fatal(err)
	}
	if oldConstraint != 0 {
		t.Fatal("legacy case-sensitive unique constraint must be dropped after migration")
	}
	if err := tx.QueryRow(`SELECT COALESCE(pg_get_indexdef(to_regclass('task_channels_task_kind_lower_name_uidx')), '')`).Scan(&indexDef); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(indexDef, "lower(name)") {
		t.Fatalf("unique index definition = %q", indexDef)
	}
	after := readRows()
	if len(after) != 2 {
		t.Fatalf("migration lost channel rows: %+v", after)
	}
	if after[0].name != "LegacyName" || after[0].state != "active" || after[0].note != "保留最新一次清理说明" {
		t.Fatalf("first row changed: %+v", after[0])
	}
	if after[1].name != "legacyname-resolved" || after[1].state != "closed" || after[1].note != "保留关闭状态" {
		t.Fatalf("resolved row changed beyond the operator rename: %+v", after[1])
	}

	// Re-running the whole schema must stay a no-op.
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema second run must be idempotent: %v", err)
	}
}

func TestArchiveRestoreRejectsCaseDuplicateChannelsWithoutRenaming(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task channels archive duplicates")

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // test rolls back the restored rows

	var firstID, secondID int64
	if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('task_channels','id'))`).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('task_channels','id'))`).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	stamp := "2026-01-01T00:00:00Z"
	rows := []map[string]any{
		{"id": firstID, "task_id": task.ID, "kind": "account", "name": "Legacy", "state": "active",
			"location": "", "capabilities": []string{}, "cleanup_required": true, "cleanup_note": "keep active",
			"created_at": stamp, "updated_at": stamp},
		{"id": secondID, "task_id": task.ID, "kind": "account", "name": "legacy", "state": "closed",
			"location": "", "capabilities": []string{}, "cleanup_required": true, "cleanup_note": "keep closed",
			"created_at": stamp, "updated_at": stamp},
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	err = insertArchiveRows(tx, "task_channels", raw)
	if !errors.Is(err, ErrTaskArchiveChannelConflict) {
		t.Fatalf("restore case duplicates err = %v, want %v", err, ErrTaskArchiveChannelConflict)
	}
	if !strings.Contains(err.Error(), "人工") || !strings.Contains(err.Error(), `"legacy"`) {
		t.Fatalf("restore error does not name the manual step and conflicting rows: %v", err)
	}
	var inserted int
	if err := tx.QueryRow(`SELECT count(*) FROM task_channels WHERE task_id=$1`, task.ID).Scan(&inserted); err != nil {
		t.Fatal(err)
	}
	if inserted != 0 {
		t.Fatalf("rejected restore wrote %d channel rows", inserted)
	}

	// A manually resolved archive restores the exact archived names; the restore
	// must not append suffixes or otherwise rewrite them.
	rows[1]["name"] = "legacy-closed"
	raw, err = json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_channels", raw); err != nil {
		t.Fatalf("restore resolved channels: %v", err)
	}
	restored, err := tx.Query(`SELECT name, state, cleanup_note FROM task_channels
WHERE task_id=$1 ORDER BY id`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var names []string
	var states, notes []string
	for restored.Next() {
		var name, state, note string
		if err := restored.Scan(&name, &state, &note); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
		states = append(states, state)
		notes = append(notes, note)
	}
	if err := restored.Err(); err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] != "Legacy" || names[1] != "legacy-closed" {
		t.Fatalf("restored names = %v", names)
	}
	if states[0] != "active" || states[1] != "closed" || notes[0] != "keep active" || notes[1] != "keep closed" {
		t.Fatalf("restored rows = %v %v", states, notes)
	}
}
