package db

import (
	"strings"
	"testing"
)

func TestSetTaskProgramProfileWithChangeAuditsAndRecomputesReadOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{EngagementType: EngagementSRC})
	if !task.ReadOnly {
		t.Fatalf("real task without a boundary was not read-only: %+v", task)
	}

	profile := ProgramProfile{
		Scope:            []string{"app.example"},
		Excluded:         []string{"admin.app.example"},
		Services:         []string{"https"},
		AllowedActions:   []string{ProgramActionRead, ProgramActionWrite},
		ApprovalRequired: []string{ProgramActionWrite},
		EmergencyContact: "soc@example.test",
		RPS:              2,
		WindowStart:      "09:00",
		WindowEnd:        "18:00",
		MaxConcurrency:   3,
	}
	updated, err := d.SetTaskProgramProfileWithChange(task.ID, profile, "oncall", "客户确认测试窗口")
	if err != nil {
		t.Fatal(err)
	}
	if updated == nil || updated.ReadOnly || updated.ReadOnlyReason != "" {
		t.Fatalf("scoped task still read-only: %+v", updated)
	}
	if strings.Join(updated.ProgramProfile.Scope, ",") != "app.example" ||
		updated.ProgramProfile.RPS != 2 || updated.ProgramProfile.MaxConcurrency != 3 {
		t.Fatalf("stored profile = %+v", updated.ProgramProfile)
	}
	changes, err := d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Kind != "program_profile" ||
		changes[0].Operator != "oncall" || !strings.Contains(changes[0].Reason, "测试窗口") {
		t.Fatalf("policy changes = %+v", changes)
	}
	if len(changes[0].Before) != 1 || !strings.Contains(changes[0].Before[0], "rps") {
		t.Fatalf("before snapshot = %+v", changes[0].Before)
	}
	if len(changes[0].After) != 1 || !strings.Contains(changes[0].After[0], "app.example") {
		t.Fatalf("after snapshot = %+v", changes[0].After)
	}

	// Repeating the same value is not a change and must not append a second row.
	if _, err := d.SetTaskProgramProfileWithChange(task.ID, profile, "oncall", "再次确认"); err != nil {
		t.Fatal(err)
	}
	if changes, err = d.ListTaskPolicyChanges(task.ID, 10); err != nil || len(changes) != 1 {
		t.Fatalf("no-op policy change appended a row: %+v err=%v", changes, err)
	}

	// Clearing the policy restores fail-closed mode for a real task without
	// another authorization source.
	cleared, err := d.SetTaskProgramProfileWithChange(task.ID, ProgramProfile{}, "oncall", "测试结束，撤销授权")
	if err != nil {
		t.Fatal(err)
	}
	if cleared == nil || !cleared.ReadOnly || !cleared.ProgramProfile.IsEmpty() {
		t.Fatalf("cleared profile = %+v", cleared)
	}
	changes, err = d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || !strings.Contains(changes[0].Reason, "撤销授权") {
		t.Fatalf("clear policy record = %+v", changes)
	}
}

func TestSetTaskProgramProfileRejectsInvalidInputWithoutWriting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{EngagementType: EngagementSRC})

	if _, err := d.SetTaskProgramProfileWithChange(task.ID, ProgramProfile{RPS: 101}, "oncall", "invalid"); err == nil {
		t.Fatal("invalid rps was accepted")
	}
	if _, err := d.SetTaskProgramProfileWithChange(task.ID, ProgramProfile{Scope: []string{"app.example"}}, "oncall", " "); err == nil {
		t.Fatal("reasonless change was accepted")
	}
	stored, err := d.GetTask(task.ID)
	if err != nil || stored == nil {
		t.Fatalf("get task = %+v err=%v", stored, err)
	}
	if !stored.ReadOnly || len(stored.ProgramProfile.Scope) != 0 || stored.ProgramProfile.RPS != 1 {
		t.Fatalf("invalid update changed the task: %+v", stored)
	}
	changes, err := d.ListTaskPolicyChanges(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("invalid update wrote policy records: %+v", changes)
	}
}
