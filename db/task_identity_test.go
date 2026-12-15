package db

import (
	"errors"
	"strings"
	"testing"
)

func TestIdentityEntityRelationUpsertTaskIsolation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	taskA := newLedgerTestTask(t, d, "identity graph A")
	taskB := newLedgerTestTask(t, d, "identity graph B")

	input := IdentityEntityInput{
		TaskID: taskA.ID, Kind: "user", Name: "ALICE", Domain: "CORP.LOCAL",
		ObjectID: "S-1-5-21-1000", Source: "fixture",
		Attributes: map[string]any{
			"enabled": true, "department": "IT",
			"password": "Secret123!", "nthash": "deadbeef", "ticket": "krb-cipher",
		},
		EvidenceRefs: []string{"artifact:identity.json"},
	}
	alice, created, err := d.UpsertIdentityEntity(input)
	if err != nil || !created {
		t.Fatalf("create alice = %+v created=%v err=%v", alice, created, err)
	}
	if alice.Domain != "corp.local" || alice.Confidence != IdentityConfidenceObserved {
		t.Fatalf("normalized entity = %+v", alice)
	}
	for _, key := range []string{"password", "nthash", "ticket"} {
		if _, exists := alice.Attributes[key]; exists {
			t.Fatalf("sensitive attribute %q stored: %#v", key, alice.Attributes)
		}
	}
	if alice.Attributes["enabled"] != true || alice.Attributes["department"] != "IT" {
		t.Fatalf("safe attributes missing: %#v", alice.Attributes)
	}

	updated, created, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: taskA.ID, Kind: "user", Name: "Alice", Domain: "corp.local",
		ObjectID: "S-1-5-21-1000", Attributes: map[string]any{"department": "Security", "admincount": 1},
		Source: "fixture-2", EvidenceRefs: []string{"activity:7"},
	})
	if err != nil || created || updated.ID != alice.ID {
		t.Fatalf("update alice = %+v created=%v err=%v", updated, created, err)
	}
	if updated.Attributes["department"] != "Security" || updated.Attributes["enabled"] != true || updated.Attributes["admincount"] == nil {
		t.Fatalf("attributes merge = %#v", updated.Attributes)
	}
	if updated.Source != "fixture-2" || len(updated.EvidenceRefs) != 2 {
		t.Fatalf("source/evidence merge = %+v", updated)
	}

	// 无 object_id 的实体按 (domain, lower(name)) 去重。
	group, created, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: taskA.ID, Kind: "group", Name: "Domain Admins", Domain: "CORP.LOCAL",
	})
	if err != nil || !created {
		t.Fatalf("create group = %+v created=%v err=%v", group, created, err)
	}
	groupSame, created, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: taskA.ID, Kind: "group", Name: "domain admins", Domain: "corp.local",
	})
	if err != nil || created || groupSame.ID != group.ID {
		t.Fatalf("name dedupe group = %+v created=%v err=%v", groupSame, created, err)
	}

	rel, created, err := d.UpsertIdentityRelation(IdentityRelationInput{
		TaskID: taskA.ID, FromEntityID: alice.ID, ToEntityID: group.ID, Relation: "member_of",
		Attributes: map[string]any{"reason": "primary"},
		Source:     "fixture", EvidenceRefs: []string{"artifact:identity.json"},
	})
	if err != nil || !created {
		t.Fatalf("create relation = %+v created=%v err=%v", rel, created, err)
	}
	relUpdated, created, err := d.UpsertIdentityRelation(IdentityRelationInput{
		TaskID: taskA.ID, FromEntityID: alice.ID, ToEntityID: group.ID, Relation: "member_of",
		Attributes: map[string]any{"via": "group-members"}, Source: "fixture-2",
		EvidenceRefs: []string{"activity:7"},
	})
	if err != nil || created || relUpdated.ID != rel.ID {
		t.Fatalf("update relation = %+v created=%v err=%v", relUpdated, created, err)
	}
	if relUpdated.Attributes["reason"] != "primary" || relUpdated.Attributes["via"] != "group-members" || len(relUpdated.EvidenceRefs) != 2 {
		t.Fatalf("relation merge = %+v", relUpdated)
	}

	// 另一任务使用同一身份键创建独立行，不能互相读取或关联。
	otherAlice, created, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: taskB.ID, Kind: "user", Name: "ALICE", Domain: "corp.local", ObjectID: "S-1-5-21-1000",
	})
	if err != nil || !created || otherAlice.ID == alice.ID {
		t.Fatalf("task B alice = %+v created=%v err=%v", otherAlice, created, err)
	}
	if got, err := d.GetIdentityEntity(taskA.ID, otherAlice.ID); err != nil || got != nil {
		t.Fatalf("cross-task entity read = %+v err=%v", got, err)
	}
	if _, _, err := d.UpsertIdentityRelation(IdentityRelationInput{
		TaskID: taskA.ID, FromEntityID: alice.ID, ToEntityID: otherAlice.ID, Relation: "member_of",
	}); !errors.Is(err, ErrIdentityCrossTask) {
		t.Fatalf("cross-task relation err = %v", err)
	}
	otherGroup, created, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: taskB.ID, Kind: "group", Name: "Domain Admins", Domain: "corp.local",
	})
	if err != nil || !created || otherGroup.ID == group.ID {
		t.Fatalf("task B group = %+v created=%v err=%v", otherGroup, created, err)
	}

	resultA, err := d.QueryIdentity(taskA.ID, IdentityQueryFilter{Kind: "user", Name: "ali"})
	if err != nil || len(resultA.Entities) != 1 || resultA.Entities[0].ID != alice.ID {
		t.Fatalf("query task A = %+v err=%v", resultA, err)
	}
	resultB, err := d.QueryIdentity(taskB.ID, IdentityQueryFilter{Name: "alice"})
	if err != nil || len(resultB.Entities) != 1 || resultB.Entities[0].ID != otherAlice.ID {
		t.Fatalf("query task B isolation = %+v err=%v", resultB, err)
	}
	byRelation, err := d.QueryIdentity(taskA.ID, IdentityQueryFilter{Relation: "member_of"})
	if err != nil || len(byRelation.Entities) != 2 || len(byRelation.Relations) != 1 {
		t.Fatalf("query relation = %+v err=%v", byRelation, err)
	}
	byEntity, err := d.QueryIdentity(taskA.ID, IdentityQueryFilter{EntityID: group.ID})
	if err != nil || byEntity.Entity == nil || byEntity.Entity.ID != group.ID || len(byEntity.Relations) != 1 {
		t.Fatalf("query entity relations = %+v err=%v", byEntity, err)
	}
	limited, err := d.QueryIdentity(taskA.ID, IdentityQueryFilter{Limit: 1})
	if err != nil || len(limited.Entities) != 1 || !limited.Truncated {
		t.Fatalf("query limit truncation = %+v err=%v", limited, err)
	}
	summary := SummarizeIdentityEntity(updated)
	if summary.AttributeKeys == nil || strings.Join(summary.AttributeKeys, ",") != "admincount,department,enabled" {
		t.Fatalf("summary keys = %#v", summary.AttributeKeys)
	}
}

func TestIdentityValidationAndSanitization(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "identity validation")
	other := newLedgerTestTask(t, d, "identity validation other")

	badEntities := []IdentityEntityInput{
		{TaskID: task.ID, Kind: "bogus", Name: "x"},
		{TaskID: task.ID, Kind: "user", Name: "   "},
		{TaskID: task.ID, Kind: "user", Name: strings.Repeat("a", 513)},
		{TaskID: task.ID, Kind: "user", Name: "line\nbreak"},
		{TaskID: task.ID, Kind: "user", Name: "ok", Domain: strings.Repeat("d", 256)},
		{TaskID: task.ID, Kind: "user", Name: "ok", ObjectID: "id\x00value"},
		{TaskID: task.ID, Kind: "user", Name: "ok", Source: "bad\tsource"},
		{TaskID: task.ID, Kind: "user", Name: "ok", Confidence: "guessed"},
		{TaskID: task.ID, Kind: "user", Name: "ok", EvidenceRefs: []string{"not-a-ref"}},
		{TaskID: 0, Kind: "user", Name: "ok"},
	}
	for idx, input := range badEntities {
		if _, _, err := d.UpsertIdentityEntity(input); !errors.Is(err, ErrIdentityInvalid) {
			t.Fatalf("bad entity %d err = %v, want ErrIdentityInvalid", idx, err)
		}
	}
	user, _, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: task.ID, Kind: "user", Name: "nested", Domain: "corp.local", ObjectID: "S-1-5-21-9",
		Attributes: map[string]any{
			"outer": map[string]any{
				"safe": "value", "secret_token": "tok", "nested_password": "p",
			},
			"list": []any{"ok", map[string]any{"aeskey": "k", "visible": true}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	outer, _ := user.Attributes["outer"].(map[string]any)
	if _, exists := outer["secret_token"]; exists || outer["safe"] != "value" {
		t.Fatalf("nested sanitize outer = %#v", outer)
	}
	list, _ := user.Attributes["list"].([]any)
	if len(list) != 2 {
		t.Fatalf("nested list = %#v", list)
	}
	inner, _ := list[1].(map[string]any)
	if _, exists := inner["aeskey"]; exists || inner["visible"] != true {
		t.Fatalf("nested list sanitize = %#v", inner)
	}

	otherUser, _, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: other.ID, Kind: "user", Name: "other", ObjectID: "S-1-5-21-10",
	})
	if err != nil {
		t.Fatal(err)
	}
	badRelations := []IdentityRelationInput{
		{TaskID: task.ID, FromEntityID: user.ID, ToEntityID: otherUser.ID, Relation: "member_of"},
		{TaskID: task.ID, FromEntityID: user.ID, ToEntityID: user.ID, Relation: "member_of"},
		{TaskID: task.ID, FromEntityID: user.ID, ToEntityID: user.ID + 100000, Relation: "member_of"},
	}
	for idx, input := range badRelations {
		if _, _, err := d.UpsertIdentityRelation(input); err == nil {
			t.Fatalf("bad relation %d accepted", idx)
		}
	}
	group, _, err := d.UpsertIdentityEntity(IdentityEntityInput{TaskID: task.ID, Kind: "group", Name: "g"})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "Member Of", "1bad", "has-dash", strings.Repeat("a", 65)} {
		if _, _, err := d.UpsertIdentityRelation(IdentityRelationInput{
			TaskID: task.ID, FromEntityID: user.ID, ToEntityID: group.ID, Relation: token,
		}); !errors.Is(err, ErrIdentityInvalid) {
			t.Fatalf("bad relation token %q err = %v", token, err)
		}
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_identity_entities WHERE task_id=$1`, task.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("unexpected stored entities = %d err=%v", count, err)
	}
}

func TestRestoreIdentityOldArchiveTableMissing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "identity old archive")
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"task_identity_entities", "task_identity_relations"} {
		if err := insertArchiveRows(tx, table, nil); err != nil {
			_ = tx.Rollback()
			t.Fatalf("missing archive table %s: %v", table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	result, err := d.QueryIdentity(task.ID, IdentityQueryFilter{Limit: 10})
	if err != nil || len(result.Entities) != 0 || len(result.Relations) != 0 {
		t.Fatalf("old archive identity restore = %+v err=%v", result, err)
	}
}
