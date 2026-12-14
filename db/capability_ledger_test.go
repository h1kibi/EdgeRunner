package db

import (
	"fmt"
	"testing"
)

func TestCapabilityLedgerUpsertSummaryAndHeldList(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability ledger")

	held, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "deploy@app-01",
		Privilege: "root", TrustZone: "task:direct",
		Status: CapabilityHeld, EvidenceRefs: []string{"credential:3", "activity:41"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if held.LastVerifiedAt == nil {
		t.Fatal("held capability has no last_verified_at")
	}
	required, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.0.0.8:5432",
		Status: CapabilityRequired,
	})
	if err != nil {
		t.Fatal(err)
	}
	closed, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "domain_user", Subject: "bob",
		Status: CapabilityClosed, Reason: "账号已锁定",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Same unique key refreshes the existing row instead of inserting a new one.
	refreshed, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.0.0.8:5432",
		Status: CapabilityHeld, Privilege: "user", TrustZone: "",
		EvidenceRefs: []string{"activity:52"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.ID != required.ID || refreshed.Status != CapabilityHeld {
		t.Fatalf("upsert = %+v, required row was %+v", refreshed, required)
	}
	if len(refreshed.EvidenceRefs) != 1 || refreshed.EvidenceRefs[0] != "activity:52" {
		t.Fatalf("evidence refs = %+v", refreshed.EvidenceRefs)
	}
	if refreshed.LastVerifiedAt == nil {
		t.Fatal("refreshed held capability has no last_verified_at")
	}

	entries, err := d.ListCapabilityEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	if entries[0].ID != refreshed.ID {
		t.Fatalf("list order = %+v, want newest first", entries)
	}
	limited, err := d.ListCapabilityEntries(task.ID, 1)
	if err != nil || len(limited) != 1 || limited[0].ID != refreshed.ID {
		t.Fatalf("limited list = %+v err=%v", limited, err)
	}

	summary, err := d.SummarizeCapabilities(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 3 || summary.Counts[CapabilityHeld] != 2 ||
		summary.Counts[CapabilityRequired] != 0 || summary.Counts[CapabilityClosed] != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(summary.Held) != 2 {
		t.Fatalf("held list = %+v", summary.Held)
	}
	// Newest verification first; refreshed has a later last_verified_at.
	if summary.Held[0].ID != refreshed.ID || summary.Held[1].ID != held.ID {
		t.Fatalf("held order = %+v", summary.Held)
	}
	if closed.Status != CapabilityClosed || closed.Reason == "" {
		t.Fatalf("closed row = %+v", closed)
	}
}

// 唯一键包含通道与实例：同一能力经不同通道或不同入口实例取得时各保留一行，
// 只有完全相同的来源才刷新原行。
func TestCapabilityLedgerKeepsSeparateChannelAndInstanceRows(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability key")

	viaA, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:1"}, Channel: "pivot:a", Instance: "foothold:11",
	})
	if err != nil {
		t.Fatal(err)
	}
	viaB, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:2"}, Channel: "pivot:b", Instance: "foothold:12",
	})
	if err != nil {
		t.Fatal(err)
	}
	viaARebuilt, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:3"}, Channel: "pivot:a", Instance: "foothold:13",
	})
	if err != nil {
		t.Fatal(err)
	}
	if viaA.ID == viaB.ID || viaA.ID == viaARebuilt.ID || viaB.ID == viaARebuilt.ID {
		t.Fatalf("distinct channel/instance rows collapsed: %d %d %d", viaA.ID, viaB.ID, viaARebuilt.ID)
	}

	// The exact same capability, subject, zone, channel and instance refreshes
	// the existing row instead of inserting another one.
	refreshed, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityRequired,
		Reason: "需要重新验证", Channel: "pivot:a", Instance: "foothold:11",
	})
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.ID != viaA.ID || refreshed.Status != CapabilityRequired {
		t.Fatalf("same-source upsert = %+v, first row = %+v", refreshed, viaA)
	}
	entries, err := d.ListCapabilityEntries(task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3 (one per channel/instance): %+v", len(entries), entries)
	}

	// The old 4-column unique constraint must be gone; a direct insert that only
	// differs by channel proves the database enforces the wider key.
	if _, err := d.Exec(`INSERT INTO capability_ledger(
 task_id, capability, subject, status, channel, instance)
VALUES($1,'ssh_shell','app-01','held','pivot:c','foothold:14')`, task.ID); err != nil {
		t.Fatalf("wider unique key rejected a distinct channel row: %v", err)
	}
	var legacyConstraint int
	if err := d.QueryRow(`SELECT count(*) FROM pg_constraint
WHERE conrelid=to_regclass('capability_ledger')
  AND conname='capability_ledger_task_id_capability_subject_trust_zone_key'`).Scan(&legacyConstraint); err != nil {
		t.Fatal(err)
	}
	if legacyConstraint != 0 {
		t.Fatalf("legacy 4-column unique constraint still present")
	}
	var scopedIndex int
	if err := d.QueryRow(`SELECT count(*) FROM pg_indexes
WHERE schemaname=current_schema() AND tablename='capability_ledger'
  AND indexname='capability_ledger_scope_channel_uidx'`).Scan(&scopedIndex); err != nil {
		t.Fatal(err)
	}
	if scopedIndex != 1 {
		t.Fatalf("scoped unique index missing")
	}
}

// 归档恢复必须接受旧数据中同一能力在不同通道上的多行，不能因旧唯一键丢弃。
func TestArchiveRestoreKeepsSameCapabilityOnDifferentChannels(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability archive channels")
	legacy := fmt.Sprintf(`[
 {"id":%d,"task_id":%d,"capability":"ssh_shell","subject":"archived","privilege":"root",
  "trust_zone":"","status":"held","evidence_refs":["activity:1"],"reason":"",
  "channel":"pivot:a","instance":"foothold:1","preconditions":[],"updated_at":"2026-12-01T00:00:00Z"},
 {"id":%d,"task_id":%d,"capability":"ssh_shell","subject":"archived","privilege":"root",
  "trust_zone":"","status":"held","evidence_refs":["activity:2"],"reason":"",
  "channel":"pivot:b","instance":"foothold:2","preconditions":[],"updated_at":"2026-12-02T00:00:00Z"}
]`, 910000000+task.ID, task.ID, 910000001+task.ID, task.ID)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := insertArchiveRows(tx, "capability_ledger", []byte(legacy)); err != nil {
		t.Fatalf("restore capability rows: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	entries, err := d.queryCapabilityEntries(task.ID, `subject='archived' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("restored rows = %d, want 2: %+v", len(entries), entries)
	}
	channels := map[string]bool{}
	for _, entry := range entries {
		channels[entry.Channel] = true
	}
	if !channels["pivot:a"] || !channels["pivot:b"] {
		t.Fatalf("restored channels = %v", channels)
	}
}

func TestCapabilityLedgerRejectsInvalidInput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability invalid")

	cases := []CapabilityEntryInput{
		{TaskID: 0, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld},
		{TaskID: task.ID, Capability: "", Subject: "a", Status: CapabilityHeld},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "", Status: CapabilityHeld},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: "unknown"},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld, Privilege: "owner"},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld},
		{TaskID: task.ID, Capability: "domain_user", Subject: "bob", Status: CapabilityClosed},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld, EvidenceRefs: []string{" "}},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"}, Channel: "socks"},
		{TaskID: task.ID, Capability: "ssh_shell", Subject: "a", Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"}, Channel: "pivot:"},
	}
	for _, in := range cases {
		if _, err := d.UpsertCapabilityEntry(in); err == nil {
			t.Fatalf("invalid input accepted: %+v", in)
		}
	}
	entries, err := d.ListCapabilityEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid writes left rows: %+v", entries)
	}
	summary, err := d.SummarizeCapabilities(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != 0 || len(summary.Held) != 0 {
		t.Fatalf("empty summary = %+v", summary)
	}
}

func TestArchiveRestoreFillsCapabilityChannelDefaults(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability archive defaults", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	legacy := fmt.Sprintf(`[{"id":%d,"task_id":%d,"capability":"ssh_shell","subject":"legacy",
 "privilege":"root","trust_zone":"","status":"held","evidence_refs":["activity:1"],
 "reason":"","updated_at":"2026-12-01T00:00:00Z"}]`, 900000000+task.ID, task.ID)
	if err := insertArchiveRows(tx, "capability_ledger", []byte(legacy)); err != nil {
		t.Fatalf("restore legacy capability row: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var channel, instance, preconditions string
	if err := d.QueryRow(`SELECT channel, instance, preconditions::text FROM capability_ledger
WHERE task_id=$1 AND subject='legacy'`, task.ID).Scan(&channel, &instance, &preconditions); err != nil {
		t.Fatal(err)
	}
	if channel != CapabilityChannelUnknown || instance != "" || preconditions != "[]" {
		t.Fatalf("legacy row defaults = channel=%q instance=%q preconditions=%s", channel, instance, preconditions)
	}
}

func TestCapabilitySummaryPreviewsRequiredConditions(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability required preview")

	for i := 0; i < 6; i++ {
		if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: "credential_reuse", Subject: fmt.Sprintf("host-%d", i),
			Status: CapabilityRequired, Reason: "凭据验证失败，需重新核对",
			Channel: "pivot:jump", Instance: "foothold:7",
			Preconditions: []string{"credential:42", "channel:jump"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	summary, err := d.SummarizeCapabilities(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Counts[CapabilityRequired] != 6 || summary.Total != 6 {
		t.Fatalf("counts = %+v total=%d", summary.Counts, summary.Total)
	}
	if len(summary.Required) != capabilityRequiredPreview {
		t.Fatalf("required preview = %d, want %d", len(summary.Required), capabilityRequiredPreview)
	}
	for _, entry := range summary.Required {
		if entry.Status != CapabilityRequired || entry.Reason == "" ||
			entry.Channel != "pivot:jump" || len(entry.Preconditions) != 2 {
			t.Fatalf("required preview row = %+v", entry)
		}
	}
	if len(summary.Held) != 0 {
		t.Fatalf("held list = %+v", summary.Held)
	}
}
