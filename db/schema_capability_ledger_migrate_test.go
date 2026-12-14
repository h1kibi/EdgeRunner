package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// channel、instance、preconditions 是在 capability_ledger 初始建表之后新增的列，
// 已发版库只能靠 schema.sql 的幂等 ALTER 补齐。schema 里的唯一索引引用这三列，
// 因此补列必须先于建索引执行。这里把表回退到旧形态（4 列唯一约束、无新列），
// 再执行真实 schema，验证迁移顺序、列定义和唯一索引。DDL 在事务内执行，测试
// 结束回滚，不影响现有数据。
func TestSchemaMigrateAddsCapabilityLedgerChannelBeforeIndex(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // 测试不提交

	// 回退到加列前的形态：旧唯一约束、无 channel/instance/preconditions。
	// 先清空行，避免新唯一键允许的同域多通道数据挡住旧 4 列约束的建立。
	for _, stmt := range []string{
		`DELETE FROM capability_ledger`,
		`DROP INDEX IF EXISTS capability_ledger_scope_channel_uidx`,
		`ALTER TABLE capability_ledger
		    DROP COLUMN IF EXISTS channel,
		    DROP COLUMN IF EXISTS instance,
		    DROP COLUMN IF EXISTS preconditions`,
		`ALTER TABLE capability_ledger
		    ADD CONSTRAINT capability_ledger_task_id_capability_subject_trust_zone_key
		    UNIQUE (task_id, capability, subject, trust_zone)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			t.Fatalf("simulate pre-upgrade table: %v", err)
		}
	}

	// 执行真实 schema：旧库在此处曾因索引先于补列而报 column "channel" does not exist。
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema on pre-upgrade table: %v", err)
	}

	// 三列补齐，且默认值与建表定义一致。
	rows, err := tx.Query(`
SELECT column_name, is_nullable, column_default
  FROM information_schema.columns
 WHERE table_name='capability_ledger'
   AND column_name IN ('channel','instance','preconditions')`)
	if err != nil {
		t.Fatalf("inspect columns: %v", err)
	}
	got := map[string][2]string{}
	for rows.Next() {
		var name, nullable, def string
		if err := rows.Scan(&name, &nullable, &def); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		got[name] = [2]string{nullable, def}
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close columns: %v", err)
	}
	wantDefaults := map[string]string{
		"channel":       "'unknown'::text",
		"instance":      "''::text",
		"preconditions": "'[]'::jsonb",
	}
	for name, def := range wantDefaults {
		col, ok := got[name]
		if !ok {
			t.Fatalf("column %s missing after migration", name)
		}
		if col[0] != "NO" {
			t.Fatalf("column %s must be NOT NULL, got is_nullable=%s", name, col[0])
		}
		if col[1] != def {
			t.Fatalf("column %s default = %q, want %q", name, col[1], def)
		}
	}

	// 旧 4 列唯一约束被移除，新的 6 列唯一索引存在。
	var oldConstraints int
	if err := tx.QueryRow(`
SELECT count(*) FROM pg_constraint
 WHERE conrelid = to_regclass('capability_ledger')
   AND conname = 'capability_ledger_task_id_capability_subject_trust_zone_key'`).Scan(&oldConstraints); err != nil {
		t.Fatalf("inspect old constraint: %v", err)
	}
	if oldConstraints != 0 {
		t.Fatal("legacy 4-column unique constraint must be dropped")
	}
	var indexDef string
	if err := tx.QueryRow(`
SELECT COALESCE(pg_get_indexdef(to_regclass('capability_ledger_scope_channel_uidx')), '')`).Scan(&indexDef); err != nil {
		t.Fatalf("inspect unique index: %v", err)
	}
	if !strings.Contains(indexDef, "(task_id, capability, subject, trust_zone, channel, instance)") {
		t.Fatalf("unique index columns = %q", indexDef)
	}

	// 唯一键语义：同一能力、主体、信任域可经不同通道/实例各存一行，完全相同则冲突。
	var taskID int64
	if err := tx.QueryRow(`SELECT id FROM tasks LIMIT 1`).Scan(&taskID); err == nil {
		capability := fmt.Sprintf("migrate-channel-%d", time.Now().UnixNano())
		insert := func(channel, instance string) error {
			_, err := tx.Exec(`INSERT INTO capability_ledger
    (task_id, capability, subject, trust_zone, status, channel, instance)
VALUES ($1,$2,'subject','zone','required',$3,$4)`, taskID, capability, channel, instance)
			return err
		}
		if err := insert("direct", "i1"); err != nil {
			t.Fatalf("insert channel direct: %v", err)
		}
		if err := insert("pivot:p1", "i2"); err != nil {
			t.Fatalf("insert channel pivot: %v", err)
		}
		if _, err := tx.Exec(`SAVEPOINT dup_channel`); err != nil {
			t.Fatalf("savepoint: %v", err)
		}
		if err := insert("direct", "i1"); err == nil {
			t.Fatal("duplicate scope/channel/instance must be rejected")
		}
		if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT dup_channel`); err != nil {
			t.Fatalf("rollback to savepoint: %v", err)
		}
	}

	// 生产每次启动都整份执行 schema，第二次必须幂等。
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema second run must be idempotent: %v", err)
	}
}
