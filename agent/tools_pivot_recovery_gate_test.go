package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPivotOpenBlocksRetiredInstanceNeedingHuman(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot recovery retired gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	defer mgr.Shutdown()

	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.81.0.60", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "retired",
		State: "lost", InstanceEpoch: 21,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_footholds SET last_verified_at=now()-interval '2 hours' WHERE id=$1`, row.ID); err != nil {
		t.Fatal(err)
	}

	res, err := ts.pivotOpen().Call(context.Background(), []byte(`{"name":"retired"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("retired recovery was not refused: %s", res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{`"blocked":true`, `"need_human":true`, `"requires_human_confirmation":true`, "状态为 lost", "未建立隧道"} {
		if !strings.Contains(text, want) {
			t.Fatalf("retired refusal missing %q: %s", want, text)
		}
	}
	if !ts.Writes().HumanNeeded {
		t.Fatal("retired refusal did not mark the run for human handoff")
	}
	if _, ok := mgr.Get("retired"); ok {
		t.Fatal("retired recovery still created a session")
	}
	facts, err := ts.ts.ListNeedHumanFacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 || !strings.Contains(db.ParseFactPayload(facts[0].Payload).Summary, "跳板恢复被拒绝：retired") {
		t.Fatalf("need_human facts = %+v", facts)
	}
}
