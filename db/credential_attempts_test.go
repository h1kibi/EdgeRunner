package db

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCredentialAttemptCellsSeparateNetworkZones(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credzone")
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "zone-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	zone := fmt.Sprintf("task:%d:direct", task.ID)
	if _, err := d.Assets().UpsertIP(UpsertIPReq{IP: "10.7.0.9", TaskID: task.ID, NetworkZone: zone}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.7.0.9", 5432, "postgres", AttemptOK, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].NetworkZone != zone {
		t.Fatalf("attempt zone = %+v, want %q", attempts, zone)
	}
	// The same address recorded from another namespace is a distinct cell.
	if err := d.RecordCredentialOutcomeInZone(task.ID, cred.ID, "10.7.0.9", 5432, "postgres",
		"task:other:via", AttemptFail, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	attempts, err = d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 2 {
		t.Fatalf("zone-separated attempts = %+v err=%v", attempts, err)
	}
	zones := map[string]bool{}
	for _, attempt := range attempts {
		zones[attempt.NetworkZone] = true
	}
	if !zones[zone] || !zones["task:other:via"] {
		t.Fatalf("attempt zones = %+v", zones)
	}
}

func TestSeedCredentialUntestedIsIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credseed")
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "seed-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.SeedCredentialUntested(task.ID, cred.ID, "10.0.0.6", 3306, "mysql"); err != nil {
			t.Fatal(err)
		}
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptUntested || attempts[0].AttemptCount != 0 {
		t.Fatalf("seeded matrix = %+v", attempts)
	}
}

func TestCredentialAttemptMatrixDoesNotBlameTransport(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credattempt")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		Endpoint: "10.0.0.5:5432", Protocol: "postgres",
		SecretCipher: []byte{1, 2, 3}, SecretHint: "s3cr3t", SecretHash: "h1",
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptNetErr, "dial tcp: i/o timeout", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "unknown" || got.FailCount != 0 || got.CooldownUntil != nil {
		t.Fatalf("transport error changed credential state: %+v", got)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptNetErr || attempts[0].AttemptCount != 2 {
		t.Fatalf("attempt cell = %+v", attempts)
	}

	if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptOK, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "ok" || got.FailCount != 0 || got.LastVerifiedAt == nil {
		t.Fatalf("auth_ok not recorded: %+v", got)
	}
	attempts, err = d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptOK || attempts[0].AttemptCount != 3 {
		t.Fatalf("attempt cell after success = %+v", attempts)
	}

	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptFail, "Access denied", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "failed" || got.FailCount != 2 || got.CooldownUntil == nil {
		t.Fatalf("breaker not opened after two auth failures: %+v", got)
	}
}

func TestCredentialAttemptMethodUnsupportedDoesNotBlame(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credmethod")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "app",
		Endpoint: "10.0.0.8:22", Protocol: "ssh",
		SecretCipher: []byte{1, 2, 3}, SecretHint: "s", SecretHash: "h-method",
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.8", 22, "ssh", AttemptMethodUnsupported, "no supported methods remain", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "unknown" || got.FailCount != 0 || got.CooldownUntil != nil {
		t.Fatalf("unsupported method changed credential state: %+v", got)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptMethodUnsupported || attempts[0].AttemptCount != 2 {
		t.Fatalf("attempt cell = %+v", attempts)
	}
	var definition string
	if err := d.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint
 WHERE conrelid = to_regclass('credential_attempts')
   AND conname='credential_attempts_status_check'`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(definition, AttemptMethodUnsupported) {
		t.Fatalf("status constraint = %s", definition)
	}
}

func TestCredentialWriteSeedsUntestedCell(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credseed")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "admin",
		Endpoint: "https://10.0.0.5:8443/login", SecretCipher: []byte{1}, SecretHint: "s", SecretHash: "h-seed",
	})
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptUntested || attempts[0].TargetHost != "10.0.0.5" ||
		attempts[0].TargetPort != 8443 || attempts[0].Protocol != "https" || attempts[0].AttemptCount != 0 {
		t.Fatalf("seeded cell = %+v", attempts)
	}

	if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 8443, "https", AttemptOK, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "admin",
		Endpoint: "https://10.0.0.5:8443/login", SecretCipher: []byte{1}, SecretHint: "s", SecretHash: "h-seed",
	}); err != nil {
		t.Fatal(err)
	}
	attempts, err = d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptOK {
		t.Fatalf("re-upsert erased verification: %+v", attempts)
	}
}

func TestCredentialAttemptBudgetIsolatesIdentityAndCountsAllZones(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credcell")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "alice",
		Endpoint: "10.8.0.4:5432", Protocol: "postgres",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "cell-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.8.0.4", 5432, "postgres"
	direct := "task:" + strconv.FormatInt(task.ID, 10) + ":direct"
	via := "task:" + strconv.FormatInt(task.ID, 10) + ":via:fh:9"
	aliceProxy := CredentialCellKey{Identity: "alice@corp.example", Zone: direct}
	bobDirect := CredentialCellKey{Identity: `corp\bob`, Zone: direct}
	for range 2 {
		if err := d.RecordCredentialOutcomeDetail(task.ID, cred.ID, host, port, protocol, aliceProxy,
			AttemptFail, AttemptErrorAuthRejected, "HTTP 401", time.Now(), DefaultCredentialPolicy); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, aliceProxy); err != nil || got != 2 {
		t.Fatalf("proxy identity attempts = %d err=%v, want 2", got, err)
	}
	for _, key := range []CredentialCellKey{bobDirect, {}} {
		if got, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key); err != nil || got != 0 {
			t.Fatalf("cell %+v attempts = %d err=%v, want isolated 0", key, got, err)
		}
	}
	if got, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{Identity: "alice@corp.example", Zone: via}); err != nil || got != 2 {
		t.Fatalf("other zone attempts = %d err=%v, want 2", got, err)
	}
	if got, err := d.CredentialAttemptCount(task.ID, cred.ID, host, port, protocol); err != nil || got != 0 {
		t.Fatalf("legacy default cell attempts = %d err=%v, want 0", got, err)
	}

	// A different identity keeps its own attempt counter.
	if err := d.RecordCredentialOutcomeDetail(task.ID, cred.ID, host, port, protocol, bobDirect,
		AttemptNetErr, AttemptErrorTransport, "i/o timeout", time.Now(), DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if got, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, bobDirect); err != nil || got != 1 {
		t.Fatalf("bob attempts = %d err=%v, want 1", got, err)
	}
	if got, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, aliceProxy); err != nil || got != 2 {
		t.Fatalf("proxy attempts changed after another identity: %d err=%v", got, err)
	}
}

func TestCredentialUnknownResultDoesNotBlameOrDegradeChannel(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credunknown")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "alice",
		Endpoint: "10.8.0.5:443", Protocol: "https",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "unknown-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "alice-session", State: "verified",
		Location: "10.8.0.5", CleanupRequired: true, CredentialID: &cred.ID,
	}); err != nil {
		t.Fatal(err)
	}
	// The credential's own endpoint seeded the default cell; using the same
	// resolved zone and identity updates that row instead of creating a new one.
	key := CredentialCellKey{Identity: "alice"}
	for range 2 {
		if err := d.RecordCredentialOutcomeDetail(task.ID, cred.ID, "10.8.0.5", 443, "https", key,
			AttemptUnknown, AttemptErrorTargetDenied, "HTTP 403", time.Now(), DefaultCredentialPolicy); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "unknown" || got.FailCount != 0 || got.CooldownUntil != nil {
		t.Fatalf("unknown result changed credential health: %+v", got)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts = %+v err=%v", attempts, err)
	}
	if attempts[0].Status != AttemptUnknown || attempts[0].ErrorKind != AttemptErrorTargetDenied ||
		attempts[0].AttemptCount != 2 || attempts[0].Identity != "alice" {
		t.Fatalf("unknown cell = %+v", attempts[0])
	}
	channel, err := d.GetTaskChannel(task.ID, "account", "alice-session")
	if err != nil || channel == nil || channel.State != "verified" {
		t.Fatalf("unknown result degraded a channel: %+v err=%v", channel, err)
	}
}

// network_zone 与 identity 是在 credential_attempts 初始建表之后新增的列。
// 旧行没有可信的信任区，迁移只能留空，不能按当前资产记录回填，否则历史尝试
// 会被错误地归入某个任务信任区。这里把表回退到旧形态、写入历史行，再执行
// 真实 schema 验证：旧行保留空信任区，identity 从凭据用户名补齐，5 列旧唯一
// 约束被 7 列单元唯一索引取代。DDL 在事务内执行，测试结束回滚。
func TestSchemaMigrateKeepsLegacyCredentialAttemptZoneUnknown(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credlegacymigrate")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "legacy-migrate-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host := "10.9.3.9"
	if _, err := d.Assets().UpsertIP(UpsertIPReq{IP: host, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // 测试不提交
	for _, stmt := range []string{
		`DELETE FROM credential_attempts`,
		`DROP INDEX IF EXISTS idx_cred_attempts_cell`,
		`ALTER TABLE credential_attempts
		    DROP COLUMN IF EXISTS network_zone,
		    DROP COLUMN IF EXISTS identity,
		    DROP COLUMN IF EXISTS error_kind`,
		`ALTER TABLE credential_attempts
		    ADD CONSTRAINT credential_attempts_legacy_cell_key
		    UNIQUE (task_id, credential_id, target_host, target_port, protocol)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			t.Fatalf("simulate pre-upgrade table: %v", err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, status, last_error, attempt_count)
VALUES ($1,$2,$3,5432,'postgres','auth_fail','legacy denial',4)`,
		task.ID, cred.ID, host); err != nil {
		t.Fatalf("insert legacy attempt: %v", err)
	}

	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema on pre-upgrade table: %v", err)
	}

	var zone, identity string
	var attempts int
	if err := tx.QueryRow(`SELECT network_zone, identity, attempt_count FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`, task.ID, cred.ID, host).
		Scan(&zone, &identity, &attempts); err != nil {
		t.Fatalf("read migrated legacy row: %v", err)
	}
	if zone != "" {
		t.Fatalf("migration guessed legacy network_zone = %q, want empty", zone)
	}
	if identity != "app" {
		t.Fatalf("migrated identity = %q, want app", identity)
	}
	if attempts != 4 {
		t.Fatalf("migrated attempt_count = %d, want 4", attempts)
	}
	var oldConstraints int
	if err := tx.QueryRow(`SELECT count(*) FROM pg_constraint
WHERE conrelid = to_regclass('credential_attempts') AND contype = 'u'
  AND conname = 'credential_attempts_legacy_cell_key'`).Scan(&oldConstraints); err != nil {
		t.Fatalf("inspect legacy constraint: %v", err)
	}
	if oldConstraints != 0 {
		t.Fatal("legacy 5-column unique constraint must be dropped")
	}
	var indexDef string
	if err := tx.QueryRow(`SELECT COALESCE(pg_get_indexdef(to_regclass('idx_cred_attempts_cell')), '')`).Scan(&indexDef); err != nil {
		t.Fatalf("inspect cell unique index: %v", err)
	}
	for _, column := range []string{"network_zone", "identity"} {
		if !strings.Contains(indexDef, column) {
			t.Fatalf("cell unique index missing %s: %q", column, indexDef)
		}
	}
}
