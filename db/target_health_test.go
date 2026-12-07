package db

import (
	"fmt"
	"testing"
)

func TestTargetHealthAggregatesByRepresentativeHost(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "targethealth")
	defer d.DeleteTask(task.ID)
	expID, err := d.CreateExploration("target health", "aggregate")
	if err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(expID)

	domainA := fmt.Sprintf("a-%d.example", task.ID)
	assetA, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: domainA, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	var viaAsset int64
	if err := d.QueryRow(`INSERT INTO assets(type, task_ids, ip, network_zone)
VALUES ('ip', ARRAY[$1]::bigint[], '10.0.0.9', $2) RETURNING id`,
		task.ID, fmt.Sprintf("task:%d:via:%d", task.ID, assetA)).Scan(&viaAsset); err != nil {
		t.Fatal(err)
	}

	intentA1, err := s.AddIntent(map[string]any{"summary": "dry a", "route_id": "5"}, 0, []int64{assetA}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	intentA2, err := s.AddIntent(map[string]any{"summary": "productive a", "route_id": "5"}, 0, []int64{assetA}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	intentVia, err := s.AddIntent(map[string]any{"summary": "via", "route_id": "6"}, 0, []int64{viaAsset}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	intentUnowned, err := s.AddIntent(map[string]any{"summary": "unowned"}, 0, nil, "agent")
	if err != nil {
		t.Fatal(err)
	}
	milestone, err := s.AddNode(KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "objective reached",
		"progress_event": "objective_milestone",
	}, 0, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
VALUES ($1,$2,$3,$4)`, expID, intentA2, milestone, RelYields); err != nil {
		t.Fatal(err)
	}
	for id, work := range map[int64]string{
		intentA1:      "60 seconds",
		intentA2:      "30 seconds",
		intentVia:     "120 seconds",
		intentUnowned: "0 seconds",
	} {
		if _, err := d.Exec(`UPDATE exploration_nodes SET worker_ms = EXTRACT(EPOCH FROM $2::interval)*1000 WHERE id=$1`, id, work); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []int64{intentA1, intentA2, intentVia} {
		if err := s.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetNodeState(intentUnowned, "open"); err != nil {
		t.Fatal(err)
	}

	health, err := s.TargetHealthAll()
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]TargetHealth{}
	for _, h := range health {
		byKey[h.TargetKey] = h
	}
	a := byKey[domainA]
	if a.WorkerSeconds != 90 || a.FinishedIntents != 2 || a.RunsSinceLastProductive != 0 || a.Routes != 1 {
		t.Fatalf("domain group = %+v", a)
	}
	if a.WorkerShare < 0.42 || a.WorkerShare > 0.43 {
		t.Fatalf("domain share = %v", a.WorkerShare)
	}
	via := byKey["10.0.0.9"]
	if via.WorkerSeconds != 120 || via.FinishedIntents != 1 || via.RunsSinceLastProductive != 1 {
		t.Fatalf("via group = %+v", via)
	}
	if a.State != TargetStateActive || via.State != TargetStateActive {
		t.Fatalf("single finished run per group stays active, got domain:%q via:%q", a.State, via.State)
	}
	if _, ok := byKey["unowned"]; !ok {
		t.Fatalf("unowned group missing: %+v", health)
	}
	if len(health) != 3 {
		t.Fatalf("groups = %+v", health)
	}
}

func TestTargetHealthSeparatesFootholdInstances(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "targethealth-instance")
	defer d.DeleteTask(task.ID)
	expID, err := d.CreateExploration("target health instance", "aggregate")
	if err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(expID)
	var ids []int64
	for _, zone := range []string{"task:1:via:fh:1", "task:1:via:fh:2"} {
		var assetID int64
		if err := d.QueryRow(`INSERT INTO assets(type, task_ids, ip, network_zone)
VALUES ('ip', ARRAY[$1]::bigint[], '10.9.9.9', $2) RETURNING id`, task.ID, zone).Scan(&assetID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, assetID)
	}
	for _, assetID := range ids {
		intentID, err := s.AddIntent(map[string]any{"summary": "instance"}, 0, []int64{assetID}, "agent")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetNodeState(intentID, "done"); err != nil {
			t.Fatal(err)
		}
	}
	health, err := s.TargetHealthAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(health) != 2 || health[0].TargetKey != health[1].TargetKey || health[0].InstanceKey == health[1].InstanceKey {
		t.Fatalf("instances not separated: %+v", health)
	}
}

func TestTargetHealthAuthOKCountsAsTargetProgress(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "targethealth-auth")
	defer d.DeleteTask(task.ID)
	expID, err := d.CreateExploration("target health auth", "aggregate")
	if err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(expID)
	first, err := s.AddIntent(map[string]any{"summary": "dry run"}, 0, []int64{assetID}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AddIntent(map[string]any{"summary": "auth ok"}, 0, []int64{assetID}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	fact, err := s.AddNode(KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "authentication confirmed",
		"progress_event": "auth_ok",
	}, 0, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
VALUES ($1,$2,$3,$4)`, expID, second, fact, RelYields); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{first, second} {
		if err := s.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	health, err := s.TargetHealthAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(health) != 1 || health[0].RunsSinceLastProductive != 0 {
		t.Fatalf("auth_ok did not reset target tail: %+v", health)
	}
}

func TestTargetHealthCredentialCountsAsTargetProgress(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "targethealth-cred")
	defer d.DeleteTask(task.ID)
	expID, err := d.CreateExploration("target health credential", "aggregate")
	if err != nil {
		t.Fatal(err)
	}
	s := d.Exploration(expID)
	first, err := s.AddIntent(map[string]any{"summary": "dry run"}, 0, []int64{assetID}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AddIntent(map[string]any{"summary": "credential found"}, 0, []int64{assetID}, "agent")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.AddNode(KindFact, map[string]any{
		"fact_type": FactTypeClaim, "summary": "database credential",
		"progress_event": "credential_obtained",
	}, 0, "confirmed", "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
VALUES ($1,$2,$3,$4)`, expID, second, cred, RelYields); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{first, second} {
		if err := s.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	health, err := s.TargetHealthAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(health) != 1 || health[0].RunsSinceLastProductive != 0 {
		t.Fatalf("credential did not reset target tail: %+v", health)
	}
}
