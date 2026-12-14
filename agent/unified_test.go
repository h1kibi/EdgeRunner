package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestUnifiedEngagementProjection(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("unified projection", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.44.0.8", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCoverageEntry(db.CoverageEntryInput{
		TaskID: task.ID, Surface: "GET /orders?id=2", Hypothesis: "IDOR",
		Status: db.CoverageUntested, ExpectedValue: 4, Cost: 2, Risk: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_exec", Subject: "10.44.0.8",
		Privilege: "user", Status: db.CapabilityRequired, Reason: "尚未取得 SSH 访问",
	}); err != nil {
		t.Fatal(err)
	}
	ts := newLedgerToolSet(t, d, task)
	out := ts.unifiedEngagement(10)
	counts := out["counts"].(map[string]int)
	if counts["targets"] != 1 || counts["hypotheses"] != 1 || counts["capabilities"] != 1 {
		t.Fatalf("counts = %+v", counts)
	}
	targets := out["targets"].([]UnifiedTarget)
	if len(targets) != 1 || targets[0].Value != "10.44.0.8" {
		t.Fatalf("targets = %+v", targets)
	}
	hypotheses := out["hypotheses"].([]UnifiedHypothesis)
	if len(hypotheses) != 1 || hypotheses[0].Status != db.CoverageUntested {
		t.Fatalf("hypotheses = %+v", hypotheses)
	}
	capabilities := out["capabilities"].([]UnifiedCapability)
	if len(capabilities) != 1 || capabilities[0].Capability != "ssh_exec" {
		t.Fatalf("capabilities = %+v", capabilities)
	}
	overview := ts.plannerOverviewData()
	if _, ok := overview["unified"]; !ok {
		t.Fatalf("planner overview missing unified: %#v", overview)
	}
}
