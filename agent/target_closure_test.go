package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func closureTestToolSet(t *testing.T, d *db.DB, taskID, expID int64) (*ToolSet, *db.AssetStore, int64) {
	t.Helper()
	store := d.Exploration(expID)
	tsx := NewToolSet(store, "worker")
	tsx.SetTaskID(taskID)
	tsx.SetAssetStore(d.Assets(), d.Companies())
	asset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.1.2.3", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	return tsx, d.Assets(), asset
}

func TestNormalizeClosureTargetHost(t *testing.T) {
	cases := map[string]string{
		"10.0.0.5:8080":       "10.0.0.5",
		"  example.test:443 ": "example.test",
		"example.test":        "example.test",
		"[2001:db8::1]:8443":  "2001:db8::1",
		"2001:db8::1":         "2001:db8::1",
		"[2001:db8::2]":       "2001:db8::2",
	}
	for in, want := range cases {
		if got := normalizeClosureTargetHost(in); got != want {
			t.Fatalf("normalizeClosureTargetHost(%q)=%q want %q", in, got, want)
		}
	}
	if got := assetClosureHost(&db.Asset{IP: "10.0.0.5", Domain: "example.test"}); got != "10.0.0.5" {
		t.Fatalf("asset host preferred %q", got)
	}
	if got := assetClosureHost(&db.Asset{Domain: "example.test", RootDomain: "example.test"}); got != "example.test" {
		t.Fatalf("asset domain host %q", got)
	}
}

func TestTargetClosureBlocksStandardIntentAndReopens(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("target closure intent", "closure gating", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tsx, _, assetID := closureTestToolSet(t, d, task.ID, task.ExplorationID)
	store := tsx.ts
	actID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "target exhausted"})
	if err != nil {
		t.Fatal(err)
	}

	id, _, err := tsx.recordOneFact(context.Background(), factItem{
		Summary: "no viable path remains", FactType: db.FactTypeObservation,
		ProgressEvent: "target_closed", TargetHost: "10.1.2.3:8443",
		SourceActivityIDs: []json.RawMessage{json.RawMessage(itoa64(actID))},
	}, 0)
	if err != nil {
		t.Fatalf("close target event: %v", err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("fact node %d: %v", id, err)
	}
	if payload := db.ParseFactPayload(node.Payload); payload.TargetHost != "10.1.2.3" {
		t.Fatalf("normalized target_host = %q", payload.TargetHost)
	}
	closed, reason, err := store.TargetClosed(task.ID, "10.1.2.3")
	if err != nil || !closed || reason != "no viable path remains" {
		t.Fatalf("closure not stored: closed=%v reason=%q err=%v", closed, reason, err)
	}

	anchors := []json.RawMessage{json.RawMessage(itoa64(assetID))}
	if _, err := tsx.addOneIntent(intentItem{
		Summary: "standard probe of closed target", Effort: db.EffortStandard, AssetIDs: anchors,
	}); err == nil || !strings.Contains(err.Error(), "已标记收口") || !strings.Contains(err.Error(), "target_reopened") {
		t.Fatalf("closed standard intent error = %v", err)
	}
	if _, err := tsx.addOneIntent(intentItem{
		Summary: "probe still allowed", Effort: db.EffortProbe, AssetIDs: anchors,
	}); err != nil {
		t.Fatalf("probe intent rejected on a closed target: %v", err)
	}

	if _, _, err := tsx.recordOneFact(context.Background(), factItem{
		Summary: "new evidence reopens the target", FactType: db.FactTypeObservation,
		ProgressEvent: "target_reopened", TargetHost: "10.1.2.3",
		SourceActivityIDs: []json.RawMessage{json.RawMessage(itoa64(actID))},
	}, 0); err != nil {
		t.Fatalf("reopen target event: %v", err)
	}
	if closed, _, err := store.TargetClosed(task.ID, "10.1.2.3"); err != nil || closed {
		t.Fatalf("target still closed after target_reopened: closed=%v err=%v", closed, err)
	}
	if _, err := tsx.addOneIntent(intentItem{
		Summary: "standard intent after reopen", Effort: db.EffortStandard, AssetIDs: anchors,
	}); err != nil {
		t.Fatalf("reopened target still blocked: %v", err)
	}
}

func TestNormalizeFactTargetHostRequiredAndAssetFallback(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("target closure host", "closure host", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tsx, _, assetID := closureTestToolSet(t, d, task.ID, task.ExplorationID)
	store := tsx.ts
	actID, err := store.AppendActivity(db.Activity{Kind: "tool_result", Tool: "http_request", Summary: "checked"})
	if err != nil {
		t.Fatal(err)
	}
	source := []json.RawMessage{json.RawMessage(itoa64(actID))}

	if _, _, err := tsx.normalizeFactInput(context.Background(), factItem{
		Summary: "close without target", FactType: db.FactTypeObservation,
		ProgressEvent: "target_closed", SourceActivityIDs: source,
	}, 0); err == nil || !strings.Contains(err.Error(), "target_host 不能为空") {
		t.Fatalf("missing target_host error = %v", err)
	}

	id, _, err := tsx.recordOneFact(context.Background(), factItem{
		Summary: "asset fallback close", FactType: db.FactTypeObservation,
		ProgressEvent: "target_closed", AssetIDs: []json.RawMessage{json.RawMessage(itoa64(assetID))},
		SourceActivityIDs: source,
	}, 0)
	if err != nil {
		t.Fatalf("asset fallback close: %v", err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("fact node %d: %v", id, err)
	}
	if payload := db.ParseFactPayload(node.Payload); payload.TargetHost != "10.1.2.3" {
		t.Fatalf("asset fallback target_host = %q", payload.TargetHost)
	}
	if closed, _, err := store.TargetClosed(task.ID, "10.1.2.3"); err != nil || !closed {
		t.Fatalf("asset fallback did not close: closed=%v err=%v", closed, err)
	}
}

func TestTargetClosureMatchesAssetDomainKey(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("target closure domain", "closure domain", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tsx, assets, ipAssetID := closureTestToolSet(t, d, task.ID, task.ExplorationID)
	serviceID, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "http://example.test/", IP: "10.1.2.3", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tsx.ts.CloseTarget(task.ID, "example.test", "domain exhausted"); err != nil {
		t.Fatal(err)
	}
	// 同一主机绑定两个资产：不能靠 IP 资产绕过服务资产域名下的收口。
	_, err = tsx.addOneIntent(intentItem{
		Summary: "standard intent on a closed domain",
		Effort:  db.EffortStandard,
		AssetIDs: []json.RawMessage{
			json.RawMessage(itoa64(ipAssetID)),
			json.RawMessage(itoa64(serviceID)),
		},
	})
	if err == nil || !strings.Contains(err.Error(), "example.test") || !strings.Contains(err.Error(), "已标记收口") {
		t.Fatalf("domain closure did not block the multi-asset intent: %v", err)
	}
}

func TestAddIntentTargetHealthSoftGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("target soft gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tsx, as, assetID := closureTestToolSet(t, d, task.ID, task.ExplorationID)
	store := tsx.ts

	// Two finished runs with no objective-level progress put the target into the
	// soft state (2 <= runs < 4). A new intent without a parent must be refused.
	for range 2 {
		id, err := store.AddIntent(map[string]any{"summary": "dry run", "route_id": "9"}, 5, []int64{assetID}, "agent")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE exploration_nodes SET worker_ms=1000000 WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	health, err := store.TargetHealthAll()
	if err != nil || len(health) != 1 || health[0].State != db.TargetStateSoft {
		t.Fatalf("target health = %+v, %v", health, err)
	}
	if _, err := tsx.addOneIntent(intentItem{Summary: "retry without progress", AssetIDs: rawIDs(assetID)}); err == nil ||
		!strings.Contains(err.Error(), "目标级推进") {
		t.Fatalf("soft target accepted an unanchored retry: %v", err)
	}

	// A parent fact on the same asset is a new hypothesis and lowers priority
	// instead of blocking the intent.
	parent, err := store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeClaim, "summary": "new surface observed",
	}, 5, "confirmed", "worker", []int64{assetID}, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = parent
	id, err := tsx.addOneIntent(intentItem{
		Summary: "validate new surface", AssetIDs: rawIDs(assetID),
		ParentIDs: []json.RawMessage{json.RawMessage(itoa64(parent))},
		Priority:  5,
	})
	if err != nil {
		t.Fatalf("anchored intent on a soft target was rejected: %v", err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil || node.Priority >= 5 {
		t.Fatalf("soft target did not lower priority: %+v, %v", node, err)
	}
	_ = as
}
