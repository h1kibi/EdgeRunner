package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type dimensionFixture struct {
	d     *db.DB
	task  *db.Task
	ts    *ToolSet
	store *db.ExplorationStore
	as    *db.AssetStore
}

func newDimensionFixture(t *testing.T) *dimensionFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("dimension matrix", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	as := d.Assets()
	ts := NewToolSet(store, "planner")
	ts.SetAssetStore(as, as.Companies())
	ts.SetTaskID(task.ID)
	return &dimensionFixture{d: d, task: task, ts: ts, store: store, as: as}
}

func (f *dimensionFixture) addWebAsset(t *testing.T) {
	t.Helper()
	if _, err := f.as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://shop.example.test/", TaskID: f.task.ID}); err != nil {
		t.Fatal(err)
	}
	// insert_assets records the scope alongside the asset; the matrix uses that
	// scope as its denominator, so the fixture must do the same.
	if _, err := f.as.AddAgentScope(f.task.ID, "root_domain", "example.test", "fixture scope", "manual"); err != nil {
		t.Fatal(err)
	}
}

func dimensionMatrix(t *testing.T, ts *ToolSet) map[string]any {
	t.Helper()
	m := ts.dimensionCoverage()
	if m == nil {
		t.Fatal("dimension coverage is nil")
	}
	return m
}

func matrixRow(t *testing.T, matrix map[string]any, dimension string) map[string]any {
	t.Helper()
	rows, ok := matrix["dimensions"].([]map[string]any)
	if !ok {
		t.Fatalf("dimensions=%#v", matrix["dimensions"])
	}
	for _, row := range rows {
		if row["dimension"] == dimension {
			return row
		}
	}
	return nil
}

func matrixStrings(t *testing.T, matrix map[string]any, key string) []string {
	t.Helper()
	list, ok := matrix[key].([]string)
	if !ok {
		t.Fatalf("%s=%#v", key, matrix[key])
	}
	return list
}

func matrixContains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestNormalizeDimension(t *testing.T) {
	cases := map[string]string{
		"":                    DimensionOther,
		"  ":                  DimensionOther,
		"waf":                 DimensionOther,
		"other":               DimensionOther,
		" AUTHZ ":             DimensionAuthz,
		"credential_reuse":    DimensionCredentialReuse,
		"DATA_EXPORT":         DimensionDataExport,
		"injection\r\n":       DimensionInjection,
		"sql-injection-guess": DimensionOther,
	}
	for raw, want := range cases {
		if got := NormalizeDimension(raw); got != want {
			t.Fatalf("NormalizeDimension(%q)=%q want %q", raw, got, want)
		}
	}
}

// 1. Empty graph with a web asset: every web dimension is untested; dimensions
// that need host/network assets do not appear at all.
func TestDimensionCoverageWebAssetApplicability(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	matrix := dimensionMatrix(t, f.ts)

	if matrix["assets"].(int) == 0 {
		t.Fatal("fixture asset was not attached to the task")
	}
	web := []string{DimensionRecon, DimensionAuthz, DimensionInjection, DimensionUpload,
		DimensionSSRF, DimensionRCE, DimensionDataExport, DimensionPayment}
	for _, d := range web {
		row := matrixRow(t, matrix, d)
		if row == nil {
			t.Fatalf("web dimension %q missing: %#v", d, matrix)
		}
		if row["status"] != "untested" {
			t.Fatalf("%s status=%v want untested", d, row["status"])
		}
		if row["applicable_assets"].(int) < 1 {
			t.Fatalf("%s applicable_assets=%v", d, row["applicable_assets"])
		}
	}
	for _, d := range []string{DimensionCredentialReuse, DimensionPrivesc, DimensionLateral} {
		if row := matrixRow(t, matrix, d); row != nil {
			t.Fatalf("host-only dimension %q must not appear for a web-only asset: %#v", d, row)
		}
	}
	if got := len(matrixStrings(t, matrix, "untested")); got != len(web) {
		t.Fatalf("untested=%v want %d web dimensions", matrixStrings(t, matrix, "untested"), len(web))
	}
}

// 2. A done authz intent with no finding and no high-value ProgressEvent is
// zero_yield, not done.
func TestDimensionCoverageZeroYield(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	intentID, err := f.ts.addOneIntent(intentItem{Summary: "probe admin", Dimension: DimensionAuthz})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	matrix := dimensionMatrix(t, f.ts)
	row := matrixRow(t, matrix, DimensionAuthz)
	if row == nil || row["status"] != "zero_yield" {
		t.Fatalf("authz row=%#v want zero_yield", row)
	}
	if !matrixContains(matrixStrings(t, matrix, "zero_yield"), DimensionAuthz) {
		t.Fatalf("zero_yield=%v", matrix["zero_yield"])
	}
}

// 3. A running intent reports running.
func TestDimensionCoverageRunning(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	intentID, err := f.ts.addOneIntent(intentItem{Summary: "sql probe", Dimension: DimensionInjection})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	row := matrixRow(t, dimensionMatrix(t, f.ts), DimensionInjection)
	if row == nil || row["status"] != "running" {
		t.Fatalf("injection row=%#v want running", row)
	}
}

// 4. A finding with a declared dimension reports finding, and the payload keeps
// the same dimension.
func TestDimensionCoverageFinding(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	recorded, err := f.store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: f.task.ID, Severity: "high", VulnClass: "authz",
		Summary: "another user's order is readable", Evidence: "GET /orders/42 returned user 7's data",
		Dimension: DimensionAuthz,
	})
	if err != nil {
		t.Fatal(err)
	}
	matrix := dimensionMatrix(t, f.ts)
	row := matrixRow(t, matrix, DimensionAuthz)
	if row == nil || row["status"] != "finding" || row["findings"] != 1 {
		t.Fatalf("authz row=%#v want finding", row)
	}
	node, err := f.store.GetNode(recorded.NodeID)
	if err != nil || node == nil {
		t.Fatalf("finding node: %v", err)
	}
	var payload struct {
		Dimension string `json:"dimension"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Dimension != DimensionAuthz {
		t.Fatalf("finding payload dimension=%q want authz", payload.Dimension)
	}
	// Missing dimension must still store and default to other, without crediting
	// the finding to a real dimension.
	legacy, err := f.store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: f.task.ID, Severity: "low", VulnClass: "misc",
		Summary: "legacy finding without dimension", Evidence: "observed response",
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyNode, err := f.store.GetNode(legacy.NodeID)
	if err != nil || legacyNode == nil {
		t.Fatalf("legacy finding node: %v", err)
	}
	if got := rawPayloadDimension(legacyNode); got != DimensionOther {
		t.Fatalf("default finding dimension=%q want other", got)
	}
	if row := matrixRow(t, dimensionMatrix(t, f.ts), DimensionAuthz); row["findings"] != 1 {
		t.Fatalf("legacy finding credited to authz: %#v", row)
	}
}

// 4b. A done intent with a high-value ProgressEvent is done, not zero_yield.
func TestDimensionCoverageDoneWithHighValueYield(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	intentID, err := f.ts.addOneIntent(intentItem{Summary: "export data", Dimension: DimensionDataExport})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AddNodeLinked(db.KindFact, map[string]any{
		"fact_type": db.FactTypeClaim, "summary": "exported 200 rows",
		"progress_event": "validated_weakness",
	}, 5, "confirmed", "worker", nil, intentID, db.RelYields); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	row := matrixRow(t, dimensionMatrix(t, f.ts), DimensionDataExport)
	if row == nil || row["status"] != "done" {
		t.Fatalf("data_export row=%#v want done", row)
	}
}

// 5. An unrecognized dimension is normalized to other, counted as unknown, and
// never fabricates coverage.
func TestDimensionCoverageUnknownDimension(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	intentID, err := f.ts.addOneIntent(intentItem{Summary: "mystery lane", Dimension: "waf"})
	if err != nil {
		t.Fatal(err)
	}
	node, err := f.store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("intent node: %v", err)
	}
	if got := rawPayloadDimension(node); got != DimensionOther {
		t.Fatalf("stored dimension=%q want other", got)
	}
	matrix := dimensionMatrix(t, f.ts)
	if matrix["unknown_intents"] != 1 {
		t.Fatalf("unknown_intents=%v want 1", matrix["unknown_intents"])
	}
	if row := matrixRow(t, matrix, DimensionAuthz); row == nil || row["status"] != "untested" {
		t.Fatalf("unknown dimension must not cover authz: %#v", row)
	}
}

// 6. With no assets the matrix has no dimensions and therefore no gaps.
func TestDimensionCoverageNoAssets(t *testing.T) {
	f := newDimensionFixture(t)
	if _, err := f.ts.addOneIntent(intentItem{Summary: "authz probe", Dimension: DimensionAuthz}); err != nil {
		t.Fatal(err)
	}
	matrix := dimensionMatrix(t, f.ts)
	if matrix["assets"] != 0 {
		t.Fatalf("assets=%v want 0", matrix["assets"])
	}
	if rows := matrix["dimensions"].([]map[string]any); len(rows) != 0 {
		t.Fatalf("dimensions=%#v want empty", rows)
	}
	if got := matrixStrings(t, matrix, "untested"); len(got) != 0 {
		t.Fatalf("untested=%#v want empty", got)
	}
	if got := matrixStrings(t, matrix, "zero_yield"); len(got) != 0 {
		t.Fatalf("zero_yield=%#v want empty", got)
	}
}

// 7. Historical intents without a dimension remain readable and count as unknown,
// without backfilling every dimension.
func TestDimensionCoverageHistoricalIntent(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	legacyID, err := f.store.AddNode(db.KindIntent, map[string]any{"summary": "legacy lane"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if node, err := f.store.GetNode(legacyID); err != nil || node == nil || rawPayloadDimension(node) != "" {
		t.Fatalf("legacy intent unreadable: node=%v err=%v", node, err)
	}
	matrix := dimensionMatrix(t, f.ts)
	if matrix["unknown_intents"] != 1 {
		t.Fatalf("unknown_intents=%v want 1", matrix["unknown_intents"])
	}
	for _, row := range matrix["dimensions"].([]map[string]any) {
		if row["status"] != "untested" {
			t.Fatalf("legacy intent credited %v: %#v", row["dimension"], row)
		}
	}
}

// 8. Reading the matrix changes no intent, asset, authorization or task state.
func TestDimensionCoverageReadOnly(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	intentID, err := f.ts.addOneIntent(intentItem{Summary: "probe", Dimension: DimensionAuthz})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	beforeTask, err := f.d.GetTask(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	beforeAssets, err := f.as.QueryByTask(f.task.ID, "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	beforeIntents := allNodesOfKind(f.store, db.KindIntent)

	dimensionMatrix(t, f.ts)
	dimensionMatrix(t, f.ts)

	afterTask, err := f.d.GetTask(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	afterAssets, err := f.as.QueryByTask(f.task.ID, "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	afterIntents := allNodesOfKind(f.store, db.KindIntent)
	if afterTask.Status != beforeTask.Status || afterTask.Paused != beforeTask.Paused {
		t.Fatalf("task state changed: before=%+v after=%+v", beforeTask, afterTask)
	}
	if len(afterAssets) != len(beforeAssets) {
		t.Fatalf("asset count changed: %d -> %d", len(beforeAssets), len(afterAssets))
	}
	if len(afterIntents) != len(beforeIntents) {
		t.Fatalf("intent count changed: %d -> %d", len(beforeIntents), len(afterIntents))
	}
	for i := range beforeIntents {
		if afterIntents[i].ID != beforeIntents[i].ID || afterIntents[i].State != beforeIntents[i].State {
			t.Fatalf("intent %d changed", beforeIntents[i].ID)
		}
	}
}

// 9. The matrix stays within its 4 KiB budget, and the planner overview stays
// within its own projection budget with the matrix included.
func TestDimensionCoverageOutputBounded(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	if _, err := f.as.UpsertIP(db.UpsertIPReq{IP: "10.20.30.40", TaskID: f.task.ID}); err != nil {
		t.Fatal(err)
	}
	// The same literal is used by insert_assets tests; leaving a task-scoped IP
	// row makes their zone-less side-effect lookup nondeterministic.
	t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM assets WHERE type='ip' AND ip='10.20.30.40'`)
	})
	matrix := dimensionMatrix(t, f.ts)
	raw, err := json.Marshal(matrix)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > dimensionCoverageMaxBytes {
		t.Fatalf("matrix is %d bytes, want <= %d", len(raw), dimensionCoverageMaxBytes)
	}
	if _, ok := f.ts.plannerOverviewData()["dimension_coverage"]; !ok {
		t.Fatal("planner overview is missing dimension_coverage")
	}
	if n := overviewJSONSize(f.ts.plannerOverviewData()); n > plannerOverviewMaxBytes {
		t.Fatalf("planner overview is %d bytes, want <= %d", n, plannerOverviewMaxBytes)
	}
}

// Continuations preserve the source dimension when the new intent does not
// specify one.
func TestDimensionCoverageContinuationInheritsDimension(t *testing.T) {
	f := newDimensionFixture(t)
	first, err := f.ts.addOneIntent(intentItem{Summary: "authz lane", Dimension: DimensionAuthz})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetIntentState(first, "done"); err != nil {
		t.Fatal(err)
	}
	second, err := f.ts.addOneIntent(intentItem{Summary: "continue authz", ContinuationOf: rawID(first)})
	if err != nil {
		t.Fatal(err)
	}
	node, err := f.store.GetNode(second)
	if err != nil || node == nil {
		t.Fatalf("continuation node: %v", err)
	}
	if got := rawPayloadDimension(node); got != DimensionAuthz {
		t.Fatalf("continuation dimension=%q want authz", got)
	}
}

func TestDimensionCoverageUsesPerAssetOverrides(t *testing.T) {
	f := newDimensionFixture(t)
	f.addWebAsset(t)
	assets, err := f.as.QueryByTask(f.task.ID, "", 10, 0)
	if err != nil || len(assets) == 0 {
		t.Fatalf("assets=%d err=%v", len(assets), err)
	}
	for _, asset := range assets {
		if err := f.as.ReplaceTaskAssetDimensions(context.Background(), f.task.ID, asset.ID,
			[]string{DimensionRecon}, "manual", "operator"); err != nil {
			t.Fatal(err)
		}
	}
	matrix := dimensionMatrix(t, f.ts)
	if row := matrixRow(t, matrix, DimensionAuthz); row != nil {
		t.Fatalf("authz should be excluded by the explicit override: %+v", row)
	}
	row := matrixRow(t, matrix, DimensionRecon)
	if row == nil || row["applicable_assets"] != len(assets) {
		t.Fatalf("recon row = %+v", row)
	}
}

// The matrix denominator follows the task scope plus direct sources, the same
// basis as graph_overview.coverage. An asset owned only by another task still
// counts when it falls inside this task's scope.
func TestDimensionCoverageUsesScopeDenominator(t *testing.T) {
	f := newDimensionFixture(t)
	other, err := f.d.CreateTask("scope owner", "other task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.DeleteTask(other.ID) })
	if _, err := f.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://scope-only.example.test/", TaskID: other.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AddAgentScope(f.task.ID, "root_domain", "example.test", "test scope", "manual"); err != nil {
		t.Fatal(err)
	}
	coverage, err := f.as.TaskCoverageWithSources(f.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.Denominator == 0 {
		t.Fatal("fixture scope matched no assets")
	}
	matrix := dimensionMatrix(t, f.ts)
	if got, want := matrix["assets"], coverage.Denominator; got != want {
		t.Fatalf("matrix assets=%v want scope denominator=%d", got, want)
	}
	if row := matrixRow(t, matrix, DimensionAuthz); row == nil || row["status"] != "untested" {
		t.Fatalf("authz row = %#v", row)
	}
}
