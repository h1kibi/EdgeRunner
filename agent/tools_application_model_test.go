package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func modelTestToolSet(t *testing.T, d *db.DB, task *db.Task) *ToolSet {
	t.Helper()
	ts := newLedgerToolSet(t, d, task)
	ts.SetApplicationModelStore(d)
	return ts
}

func TestApplicationModelSetAndList(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("application model tool", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := modelTestToolSet(t, d, task)

	raw, _ := json.Marshal(map[string]any{
		"name": "shop", "platform": "web",
		"roles":   []any{map[string]any{"name": "user", "credential_id": 3}},
		"objects": []any{map[string]any{"name": "order", "id_field": "id", "owner_field": "user_id"}},
		"endpoints": []any{
			map[string]any{"method": "GET", "path": "/orders/{id}", "object": "order"},
		},
	})
	res, err := ts.applicationModelSet().Call(t.Context(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("set failed: %v %s", err, res.Flatten())
	}
	var setOut map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &setOut); err != nil {
		t.Fatal(err)
	}
	if setOut["name"] != "shop" || setOut["roles"] != float64(1) || setOut["objects"] != float64(1) {
		t.Fatalf("set output = %s", res.Flatten())
	}
	listRes, err := ts.applicationModelList().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || listRes.IsError {
		t.Fatalf("list failed: %v %s", err, listRes.Flatten())
	}
	if !strings.Contains(listRes.Flatten(), `"name":"shop"`) || strings.Contains(listRes.Flatten(), "secret") {
		t.Fatalf("list output = %s", listRes.Flatten())
	}

	// Same name refreshes instead of duplicating.
	raw, _ = json.Marshal(map[string]any{"name": "shop", "platform": "api"})
	if res, err := ts.applicationModelSet().Call(t.Context(), raw, nil); err != nil || res.IsError {
		t.Fatalf("second set failed: %v %s", err, res.Flatten())
	}
	models, err := d.ListApplicationModels(task.ID, 10)
	if err != nil || len(models) != 1 || models[0].Platform != "api" {
		t.Fatalf("models = %+v err=%v", models, err)
	}
}

func TestBusinessHypothesesGeneratesPlanCandidates(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("business hypotheses", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := modelTestToolSet(t, d, task)
	if _, err := d.UpsertApplicationModel(db.ApplicationModelInput{
		TaskID: task.ID, Name: "shop",
		Objects: []db.ApplicationObject{{
			Name: "order", IDField: "id", OwnerField: "user_id", TenantField: "tenant_id",
		}},
		States: []db.ApplicationState{{
			Name: "order",
			Transitions: []db.ApplicationTransition{
				{From: "created", To: "paid", Action: "pay"},
			},
		}},
		Invariants: []db.ApplicationInvariant{{
			Name: "积分不可重复累计", Description: "同一订单积分只应增加一次",
		}},
		Endpoints: []db.ApplicationEndpoint{
			{Method: "GET", Path: "/orders/{id}", Object: "order"},
			{Method: "GET", Path: "/export/orders/{id}", Object: "order"},
			{Method: "POST", Path: "/admin/orders/{id}", Object: "order", Role: "admin"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.Marshal(map[string]any{"application_model": "shop", "kind": "all"})
	res, err := ts.businessHypotheses().Call(t.Context(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("hypotheses failed: %v %s", err, res.Flatten())
	}
	var out struct {
		Candidates []BusinessHypothesis `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	groups := map[string]bool{}
	for _, candidate := range out.Candidates {
		groups[candidate.Group] = true
		if len(candidate.EvidenceRequired) == 0 || len(candidate.SuggestedTools) == 0 {
			t.Fatalf("candidate lacks evidence/tools: %+v", candidate)
		}
	}
	for _, want := range []string{"A/B 身份", "入口一致性", "功能权限", "租户A/租户B", "状态机", "竞态/重复计算"} {
		if !groups[want] {
			t.Fatalf("missing candidate group %q in %+v", want, groups)
		}
	}
	if strings.Contains(res.Flatten(), "finding_id") || strings.Contains(res.Flatten(), "secret") {
		t.Fatalf("hypothesis output looks like a finding/secret: %s", res.Flatten())
	}

	raw, _ = json.Marshal(map[string]any{"application_model": "shop", "kind": "identity"})
	identity, err := ts.businessHypotheses().Call(t.Context(), raw, nil)
	if err != nil || identity.IsError {
		t.Fatalf("identity hypotheses failed: %v %s", err, identity.Flatten())
	}
	if strings.Contains(identity.Flatten(), `"kind":"state"`) || strings.Contains(identity.Flatten(), `"kind":"race"`) {
		t.Fatalf("identity filter leaked other kinds: %s", identity.Flatten())
	}

	raw, _ = json.Marshal(map[string]any{"application_model": "shop", "kind": "bfla"})
	bfla, err := ts.businessHypotheses().Call(t.Context(), raw, nil)
	if err != nil || bfla.IsError {
		t.Fatalf("bfla hypotheses failed: %v %s", err, bfla.Flatten())
	}
	if !strings.Contains(bfla.Flatten(), "功能权限") || strings.Contains(bfla.Flatten(), "状态机") {
		t.Fatalf("bfla filter = %s", bfla.Flatten())
	}

	raw, _ = json.Marshal(map[string]any{"application_model": "missing"})
	missing, err := ts.businessHypotheses().Call(t.Context(), raw, nil)
	if err != nil || !missing.IsError {
		t.Fatalf("missing model = err=%v result=%s", err, missing.Flatten())
	}
}

func TestBusinessHypothesesIncompleteModelDoesNotGuess(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("business hypotheses empty", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := modelTestToolSet(t, d, task)
	if _, err := d.UpsertApplicationModel(db.ApplicationModelInput{TaskID: task.ID, Name: "empty"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"application_model": "empty"})
	res, err := ts.businessHypotheses().Call(t.Context(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("empty model failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"candidates":[]`) || !strings.Contains(res.Flatten(), `"note"`) {
		t.Fatalf("empty model guessed candidates: %s", res.Flatten())
	}
}

func TestPlannerOverviewIncludesApplicationModels(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("application model overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := modelTestToolSet(t, d, task)
	if _, err := d.UpsertApplicationModel(db.ApplicationModelInput{
		TaskID: task.ID, Name: "shop",
		Objects: []db.ApplicationObject{{Name: "order", OwnerField: "user_id"}},
	}); err != nil {
		t.Fatal(err)
	}
	out := ts.plannerOverviewData()
	if _, ok := out["application_models"]; !ok {
		t.Fatalf("planner overview missing application_models: %#v", out["application_models"])
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("planner overview = %d bytes, budget = %d", len(raw), plannerOverviewMaxBytes)
	}
}
