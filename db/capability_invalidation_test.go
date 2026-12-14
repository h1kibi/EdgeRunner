package db

import (
	"strings"
	"testing"
)

func TestCapabilityInvalidationReasonValidationAndLegacyRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability invalidation reason")

	closed, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01",
		Status: CapabilityClosed, Reason: "凭据轮换",
		InvalidationReason: CapabilityInvalidationCredentialRevoked,
	})
	if err != nil {
		t.Fatal(err)
	}
	if closed.InvalidationReason != CapabilityInvalidationCredentialRevoked {
		t.Fatalf("invalidation reason = %q", closed.InvalidationReason)
	}

	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "app-02",
		Status: CapabilityClosed, Reason: "free text",
		InvalidationReason: "guessed_from_reason",
	}); err == nil {
		t.Fatal("unknown invalidation reason must be rejected")
	}

	// Old archives are written through json_populate_recordset, which puts NULL
	// into a column absent from the archive. The reader must treat that as none
	// instead of failing the restore or the ledger read.
	var legacyID int64
	if err := d.QueryRow(`INSERT INTO capability_ledger(
 task_id, capability, subject, status, reason, invalidation_reason)
VALUES($1,'legacy_capability','legacy-subject','closed','旧归档行',NULL)
RETURNING id`, task.ID).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	entries, err := d.ListCapabilityEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.ID == legacyID {
			if entry.InvalidationReason != CapabilityInvalidationNone {
				t.Fatalf("legacy row invalidation reason = %q", entry.InvalidationReason)
			}
			return
		}
	}
	t.Fatalf("legacy row %d missing from %+v", legacyID, entries)
}

func TestCapabilityPathInvalidationReasonDrivesReadiness(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "capability invalidation readiness")

	cases := map[string]string{
		"revoked":   CapabilityInvalidationCredentialRevoked,
		"removed":   CapabilityInvalidationEntryRemoved,
		"reclaimed": CapabilityInvalidationIdleReclaim,
		"changed":   CapabilityInvalidationInstanceChanged,
		"absent":    CapabilityInvalidationVerifiedAbsent,
		"none":      CapabilityInvalidationNone,
	}
	want := map[string]string{
		"revoked":   CapabilityReadinessBlocked,
		"removed":   CapabilityReadinessBlocked,
		"reclaimed": CapabilityReadinessTransportClosed,
		"changed":   CapabilityReadinessUnknown,
		"absent":    CapabilityReadinessBlocked,
		"none":      CapabilityReadinessInactive,
	}
	ids := map[int64]string{}
	for name, reason := range cases {
		entry, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: "cap_" + name, Subject: "host-" + name,
			Status: CapabilityClosed, Reason: "operator note " + name,
			InvalidationReason: reason,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids[entry.ID] = name
	}

	view, err := d.CapabilityPath(task.ID, "", "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range view.Closed {
		name, ok := ids[entry.ID]
		if !ok {
			t.Fatalf("unexpected closed entry %+v", entry)
		}
		if entry.Readiness != want[name] {
			t.Fatalf("%s readiness = %q, want %q (reason=%q)", name, entry.Readiness, want[name], entry.ReadinessReason)
		}
		if strings.Contains(entry.ReadinessReason, "operator note") && name != "none" {
			t.Fatalf("%s readiness used the free-text reason: %q", name, entry.ReadinessReason)
		}
	}
	if len(view.Closed) != len(cases) {
		t.Fatalf("closed entries = %d, want %d", len(view.Closed), len(cases))
	}
}
