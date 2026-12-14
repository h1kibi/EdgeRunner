package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func newLedgerToolSet(t *testing.T, d *db.DB, task *db.Task) *ToolSet {
	t.Helper()
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetLedgerStore(d)
	return ts
}

func callLedgerTool(t *testing.T, tool actool.CoreTool, payload any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestLedgerToolsRegistered(t *testing.T) {
	ts := NewToolSet(nil, "")
	worker := make(map[string]bool)
	for _, tool := range ts.WorkerTools() {
		worker[tool.Name()] = true
	}
	for _, name := range []string{"record_coverage", "record_capability", "list_coverage", "list_capabilities", "capability_path"} {
		if !worker[name] {
			t.Fatalf("worker tools missing %s", name)
		}
	}
	planner := make(map[string]bool)
	for _, tool := range ts.PlannerTools() {
		planner[tool.Name()] = true
	}
	for _, name := range []string{"list_coverage", "list_capabilities", "capability_path"} {
		if !planner[name] {
			t.Fatalf("planner tools missing %s", name)
		}
	}
}

func TestCapabilityPathToolReportsReadinessWithoutGuessingTransport(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capability path tool", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newLedgerToolSet(t, d, task)

	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-02", Privilege: "root",
		Status: db.CapabilityHeld, EvidenceRefs: []string{"activity:7"},
		Channel: "pivot:not-open", Preconditions: []string{"credential:9999", "channel:not-open"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "app-02", Status: db.CapabilityRequired,
		Reason: "需要数据库账号", Preconditions: []string{"capability:ssh_shell@app-02"},
	}); err != nil {
		t.Fatal(err)
	}

	res := callLedgerTool(t, ts.capabilityPath(), map[string]any{"subject": "app-02", "include_candidates": true})
	if res.IsError {
		t.Fatalf("capability_path failed: %s", res.Flatten())
	}
	var view db.CapabilityPathView
	if err := json.Unmarshal([]byte(res.Flatten()), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Held) != 1 || len(view.Required) != 1 {
		t.Fatalf("view = %+v", view)
	}
	held := view.Held[0]
	if held.Status != db.CapabilityHeld || held.Readiness != db.CapabilityReadinessUnknown {
		t.Fatalf("held readiness = %+v", held)
	}
	if held.Transport.State != db.CapabilityTransportUnknown {
		t.Fatalf("missing channel inferred a state: %+v", held.Transport)
	}
	if view.Query != "capability_path" || view.CandidateNote == "" {
		t.Fatalf("view missing query/candidate semantics: %+v", view)
	}

	res = callLedgerTool(t, ts.capabilityPath(), map[string]any{"capability": "ssh_shell", "include_candidates": false})
	if res.IsError {
		t.Fatalf("filtered capability_path failed: %s", res.Flatten())
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &view); err != nil {
		t.Fatal(err)
	}
	if view.MatchedTotal != 1 || len(view.Required) != 0 || view.Counts[db.CapabilityRequired] != 1 {
		t.Fatalf("filtered view = %+v", view)
	}

	bare := NewToolSet(nil, "")
	if res := callLedgerTool(t, bare.capabilityPath(), map[string]any{}); !res.IsError {
		t.Fatalf("capability_path without a task context must be rejected: %s", res.Flatten())
	}
}

func TestLedgerQueryFailureIsNotAnEmptyLedger(t *testing.T) {
	block := ledgerQueryFailure("capability_path", errors.New("ledger unavailable"))
	if block["status"] != "query_failed" || block["truncated"] != true || block["query"] != "capability_path" {
		t.Fatalf("query failure block = %#v", block)
	}
	if text, _ := block["error"].(string); text == "" {
		t.Fatalf("query failure lost its reason: %#v", block)
	}
	if counts, _ := block["counts"].(map[string]int); len(counts) != 0 {
		t.Fatalf("query failure invented counts: %#v", block)
	}
}

// The budget pass reduces ledgers to counts. A failed query must keep its
// status and error: an empty counts map with total 0 reads as "nothing
// assessed" and hides the fact that the ledger was never read.
func TestTrimmedProjectionPreservesLedgerQueryFailure(t *testing.T) {
	failure := ledgerQueryFailure("list_coverage", errors.New("coverage store unavailable"))
	out := map[string]any{"coverage_ledger": failure}
	for i := range 200 {
		out[fmt.Sprintf("filler_%d", i)] = strings.Repeat("x", 512)
	}
	trimPlannerOverviewToBudget(out, 2048)

	block, ok := out["coverage_ledger"].(map[string]any)
	if !ok {
		t.Fatalf("trimmed projection lost coverage_ledger: %#v", out["coverage_ledger"])
	}
	if block["status"] != "query_failed" || block["query"] != "list_coverage" {
		t.Fatalf("trimmed failure block = %#v", block)
	}
	if reason, _ := block["error"].(string); !strings.Contains(reason, "coverage store unavailable") {
		t.Fatalf("trimmed failure lost its reason: %#v", block)
	}
	if _, fabricated := block["total"]; fabricated {
		t.Fatalf("failed query was reduced to an empty ledger with a total: %#v", block)
	}
	if _, fabricated := block["counts"]; fabricated {
		t.Fatalf("failed query was given counts: %#v", block)
	}
}

// failingLedgerStore implements only the two list queries used by the unified
// planner projection; the embedded interface leaves no false success values.
type failingLedgerStore struct{ LedgerStore }

func (failingLedgerStore) ListCoverageEntries(int64, int) ([]db.CoverageEntry, error) {
	return nil, errors.New("coverage ledger unavailable")
}

func (failingLedgerStore) ListCapabilityEntries(int64, int) ([]db.CapabilityEntry, error) {
	return nil, errors.New("capability ledger unavailable")
}

func (failingLedgerStore) SummarizeCoverage(int64) (db.CoverageSummary, error) {
	return db.CoverageSummary{}, errors.New("coverage summary unavailable")
}

func (failingLedgerStore) SummarizeCapabilities(int64) (db.CapabilitySummary, error) {
	return db.CapabilitySummary{}, errors.New("capability summary unavailable")
}

func TestUnifiedProjectionNamesFailedQueries(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	ts.SetTaskID(1)
	ts.SetLedgerStore(failingLedgerStore{})
	out := ts.unifiedEngagement(10)
	if out["counts_partial"] != true {
		t.Fatalf("failed queries were reported as complete counts: %#v", out)
	}
	failures, ok := out["query_failed"].(map[string]string)
	if !ok || !strings.Contains(failures["hypotheses"], "coverage ledger unavailable") ||
		!strings.Contains(failures["capabilities"], "capability ledger unavailable") {
		t.Fatalf("unified projection lost query failures: %#v", out["query_failed"])
	}
}

func TestUnifiedProjectionReportsWindowTotals(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("unified window", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	for i := range 3 {
		if _, err := d.UpsertCoverageEntry(db.CoverageEntryInput{
			TaskID: task.ID, Surface: fmt.Sprintf("surface-%d", i), Hypothesis: "h",
			Status: db.CoverageUntested, ExpectedValue: 1, Cost: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
			TaskID: task.ID, Capability: fmt.Sprintf("cap-%d", i), Subject: "s",
			Status: db.CapabilityHeld, TrustZone: "task:direct",
			EvidenceRefs: []string{fmt.Sprintf("activity:%d", i+1)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	ts := newLedgerToolSet(t, d, task)
	out := ts.unifiedEngagement(2)
	totals, _ := out["totals"].(map[string]int)
	returned, _ := out["returned"].(map[string]int)
	if totals["hypotheses"] != 3 || totals["capabilities"] != 2 {
		t.Fatalf("unified totals = %#v", totals)
	}
	if returned["hypotheses"] != 2 || returned["capabilities"] != 2 {
		t.Fatalf("unified returned = %#v", returned)
	}
	if out["truncated"] != true {
		t.Fatalf("unified window did not report truncation: %#v", out)
	}
}

func TestRecordCoverageValidatesEvidenceAndUpserts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage tool", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newLedgerToolSet(t, d, task)
	tool := ts.recordCoverage()

	for _, payload := range []map[string]any{
		{"surface": "https://app.example/a", "hypothesis": "IDOR", "status": "verified"},
		{"surface": "https://app.example/b", "hypothesis": "SQLi", "status": "tested_negative"},
		{"surface": "https://app.example/c", "hypothesis": "SSRF", "status": "ruled_out"},
		{"surface": "https://app.example/d", "hypothesis": "captcha", "status": "needs_human"},
		{"surface": "https://app.example/e", "hypothesis": "authz", "status": "tested_negative", "reason": "只有推断，没有命令或产物"},
		{"surface": "https://app.example/f", "hypothesis": "authz", "status": "ruled_out", "discovery_artifact": map[string]any{"command": "ffuf", "scope": "partial"}},
	} {
		res := callLedgerTool(t, tool, payload)
		if !res.IsError {
			t.Fatalf("payload accepted without closure evidence: %+v -> %s", payload, res.Flatten())
		}
	}

	res := callLedgerTool(t, tool, map[string]any{
		"surface": "https://app.example/a", "hypothesis": "IDOR",
		"status": "tested_negative", "reason": "统一 403，与匿名响应一致",
		"discovery_artifact": map[string]any{
			"command":     "ffuf -u https://app.example/FUZZ -w words.txt",
			"scope":       "GET /api/orders 的 42 个对象编号",
			"exit_code":   0,
			"duration_ms": 1200,
			"artifact":    "shared/evidence/ffuf-orders.json",
		},
	})
	if res.IsError {
		t.Fatalf("valid tested_negative rejected: %s", res.Flatten())
	}
	var first struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &first); err != nil || first.ID <= 0 {
		t.Fatalf("record result = %s err=%v", res.Flatten(), err)
	}
	// Same surface+hypothesis must refresh rather than duplicate.
	res = callLedgerTool(t, tool, map[string]any{
		"surface": "https://app.example/a", "hypothesis": "IDOR",
		"status": "ruled_out", "reason": "共享权限，非越权",
		"evidence_refs": []string{"activity:9"},
	})
	if res.IsError {
		t.Fatalf("valid ruled_out rejected: %s", res.Flatten())
	}
	var second struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &second); err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("upsert created a new coverage row: %d -> %d", first.ID, second.ID)
	}

	read := callLedgerTool(t, ts.listCoverage(), map[string]any{"limit": 10})
	if read.IsError {
		t.Fatalf("list_coverage failed: %s", read.Flatten())
	}
	var out struct {
		Summary db.CoverageSummary `json:"summary"`
		Entries []db.CoverageEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(read.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 1 || out.Entries[0].ID != first.ID || out.Entries[0].Status != db.CoverageRuledOut {
		t.Fatalf("entries = %+v", out.Entries)
	}
	if out.Summary.Counts[db.CoverageRuledOut] != 1 || out.Summary.Total != 1 {
		t.Fatalf("summary = %+v", out.Summary)
	}
}

func TestRecordCapabilityValidatesEvidenceAndUpserts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capability tool", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newLedgerToolSet(t, d, task)
	tool := ts.recordCapability()

	for _, payload := range []map[string]any{
		{"capability": "ssh_shell", "subject": "app-01", "status": "held"},
		{"capability": "domain_user", "subject": "bob", "status": "closed"},
	} {
		res := callLedgerTool(t, tool, payload)
		if !res.IsError {
			t.Fatalf("payload accepted without evidence/reason: %+v -> %s", payload, res.Flatten())
		}
	}

	res := callLedgerTool(t, tool, map[string]any{
		"capability": "db_read", "subject": "10.0.0.8:5432", "status": "required",
	})
	if res.IsError {
		t.Fatalf("required capability rejected: %s", res.Flatten())
	}
	var required struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &required); err != nil || required.ID <= 0 {
		t.Fatalf("required result = %s err=%v", res.Flatten(), err)
	}

	res = callLedgerTool(t, tool, map[string]any{
		"capability": "ssh_shell", "subject": "app-01", "status": "held",
		"privilege": "root", "trust_zone": "task:direct",
		"evidence_refs": []string{"credential:3", "activity:41"},
	})
	if res.IsError {
		t.Fatalf("held capability rejected: %s", res.Flatten())
	}
	var held struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &held); err != nil || held.ID <= 0 {
		t.Fatalf("held result = %s err=%v", res.Flatten(), err)
	}
	// Same unique key refreshes.
	res = callLedgerTool(t, tool, map[string]any{
		"capability": "ssh_shell", "subject": "app-01", "status": "held",
		"privilege": "root", "trust_zone": "task:direct",
		"evidence_refs": []string{"activity:55"},
	})
	var again struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &again); err != nil {
		t.Fatal(err)
	}
	if again.ID != held.ID {
		t.Fatalf("upsert created a new capability row: %d -> %d", held.ID, again.ID)
	}

	read := callLedgerTool(t, ts.listCapabilities(), map[string]any{"limit": 10})
	if read.IsError {
		t.Fatalf("list_capabilities failed: %s", read.Flatten())
	}
	var out struct {
		Summary db.CapabilitySummary `json:"summary"`
		Entries []db.CapabilityEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(read.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Entries) != 2 {
		t.Fatalf("entries = %+v", out.Entries)
	}
	if out.Summary.Counts[db.CapabilityHeld] != 1 || out.Summary.Counts[db.CapabilityRequired] != 1 {
		t.Fatalf("summary = %+v", out.Summary)
	}
	if len(out.Summary.Held) != 1 || out.Summary.Held[0].ID != held.ID || out.Summary.Held[0].Privilege != "root" {
		t.Fatalf("held list = %+v", out.Summary.Held)
	}
}

func TestPlannerOverviewIncludesLedgerSummaries(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("ledger overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newLedgerToolSet(t, d, task)

	for _, in := range []db.CoverageEntryInput{
		{TaskID: task.ID, Surface: "https://app.example/low", Hypothesis: "xss", Status: db.CoverageUntested, ExpectedValue: 3, Cost: 1},
		{TaskID: task.ID, Surface: "https://app.example/high", Hypothesis: "idor", Status: db.CoverageUntested, ExpectedValue: 5, Cost: 2},
		{TaskID: task.ID, Surface: "https://app.example/done", Hypothesis: "", Status: db.CoverageTestedNegative, EvidenceRefs: []string{"activity:1"}},
	} {
		if _, err := d.UpsertCoverageEntry(in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01", Status: db.CapabilityHeld,
		Privilege: "root", TrustZone: "task:direct", EvidenceRefs: []string{"credential:3"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.0.0.8:5432", Status: db.CapabilityRequired,
	}); err != nil {
		t.Fatal(err)
	}

	out := ts.plannerOverviewData()
	cov, ok := out["coverage_ledger"].(map[string]any)
	if !ok {
		t.Fatalf("coverage_ledger missing: %#v", out["coverage_ledger"])
	}
	if n := overviewJSONSize(cov); n > 4096 {
		t.Fatalf("coverage_ledger=%d bytes, want <=4096", n)
	}
	counts, _ := cov["counts"].(map[string]int)
	if counts[db.CoverageUntested] != 2 || counts[db.CoverageTestedNegative] != 1 {
		t.Fatalf("coverage counts = %#v", cov["counts"])
	}
	gaps, _ := cov["open_gaps"].([]map[string]any)
	if len(gaps) != 2 || gaps[0]["surface"] != "https://app.example/high" {
		t.Fatalf("coverage gaps = %#v", cov["open_gaps"])
	}

	capBlock, ok := out["capability_ledger"].(map[string]any)
	if !ok {
		t.Fatalf("capability_ledger missing: %#v", out["capability_ledger"])
	}
	if n := overviewJSONSize(capBlock); n > 4096 {
		t.Fatalf("capability_ledger=%d bytes, want <=4096", n)
	}
	capCounts, _ := capBlock["counts"].(map[string]int)
	if capCounts[db.CapabilityHeld] != 1 || capCounts[db.CapabilityRequired] != 1 {
		t.Fatalf("capability counts = %#v", capBlock["counts"])
	}
	held, _ := capBlock["held"].([]map[string]any)
	if len(held) != 1 || held[0]["capability"] != "ssh_shell" {
		t.Fatalf("held = %#v", capBlock["held"])
	}
	if capBlock["query"] != "capability_path" || capBlock["truncated"] != false {
		t.Fatalf("capability block query/truncation = %#v", capBlock)
	}
	if held[0]["channel"] != db.CapabilityChannelUnknown {
		t.Fatalf("unrecorded channel projected as %#v", held[0]["channel"])
	}

	// More held rows than the projection window must set the truncation flag and
	// keep the total, instead of looking like a complete list.
	many, err := d.CreateTask("ledger overview many", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(many.ID)
	for i := range 12 {
		if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
			TaskID: many.ID, Capability: fmt.Sprintf("cap_%d", i), Subject: "host",
			Status: db.CapabilityHeld, EvidenceRefs: []string{"activity:1"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	truncatedOut := newLedgerToolSet(t, d, many).plannerOverviewData()
	truncatedBlock, _ := truncatedOut["capability_ledger"].(map[string]any)
	truncatedHeld, _ := truncatedBlock["held"].([]map[string]any)
	returned, _ := truncatedBlock["returned"].(map[string]int)
	if truncatedBlock["truncated"] != true || len(truncatedHeld) != 10 || returned["held"] != 10 {
		t.Fatalf("truncated capability block = %#v", truncatedBlock)
	}
	if total, _ := truncatedBlock["total"].(int); total != 12 {
		t.Fatalf("truncated block total = %#v", truncatedBlock["total"])
	}

	empty, err := d.CreateTask("ledger overview empty", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(empty.ID)
	emptyTS := newLedgerToolSet(t, d, empty)
	emptyOut := emptyTS.plannerOverviewData()
	emptyCov, _ := emptyOut["coverage_ledger"].(map[string]any)
	if emptyCov == nil {
		t.Fatal("empty task has no coverage_ledger block")
	}
	emptyCounts, _ := emptyCov["counts"].(map[string]int)
	if emptyCounts[db.CoverageUntested] != 0 || fmt.Sprint(emptyCov["open_gaps"]) != "[]" {
		t.Fatalf("empty coverage block = %#v", emptyCov)
	}
	emptyCap, _ := emptyOut["capability_ledger"].(map[string]any)
	if emptyCap == nil || fmt.Sprint(emptyCap["held"]) != "[]" {
		t.Fatalf("empty capability block = %#v", emptyCap)
	}
}

// 超预算裁剪时覆盖与能力账本必须保留状态计数、未知状态和查询入口，只丢弃明细列表。
func TestPlannerOverviewKeepsLedgerCountsWhenOverBudget(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("ledger budget pressure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source)
VALUES($1, 'root_domain', 'app.example', 'manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)

	routeSummary := strings.Repeat("多前置条件路线目标与阻塞原因", 10)
	for range 26 {
		id, _, err := store.AddIntentWithEdges(map[string]any{"summary": routeSummary, "effort": "standard"}, 5, nil, "planner", 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}

	const untested = 12
	for i := range untested {
		if _, err := d.UpsertCoverageEntry(db.CoverageEntryInput{
			TaskID: task.ID, Surface: fmt.Sprintf("https://app.example/tenant/%d/orders/export?range=all", i),
			Hypothesis: strings.Repeat("对象归属未经负对照验证", 4),
			Status:     db.CoverageUntested, ExpectedValue: 5, Cost: 2,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpsertCoverageEntry(db.CoverageEntryInput{
		TaskID: task.ID, Surface: "https://app.example/admin/audit", Hypothesis: "越权读取审计日志",
		Status: db.CoverageNeedsHuman, Reason: "需要人工提供审计员会话",
	}); err != nil {
		t.Fatal(err)
	}
	const held = 10
	for i := range held {
		if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
			TaskID: task.ID, Capability: fmt.Sprintf("ssh_shell_%d", i),
			Subject: fmt.Sprintf("10.4.0.%d", i+10), Status: db.CapabilityHeld,
			Privilege: "root", TrustZone: "task:direct", EvidenceRefs: []string{fmt.Sprintf("credential:%d", i+1)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.4.0.20:5432", Status: db.CapabilityRequired,
	}); err != nil {
		t.Fatal(err)
	}

	ts := newLedgerToolSet(t, d, task)
	out := ts.plannerOverviewData()
	if size := overviewJSONSize(out); size > plannerOverviewMaxBytes {
		t.Fatalf("planner overview = %d bytes, budget = %d", size, plannerOverviewMaxBytes)
	}
	projection, ok := out["projection"].(map[string]any)
	if !ok || projection["truncated"] != true || projection["query"] == "" {
		t.Fatalf("projection marker = %#v", out["projection"])
	}
	if scope, _ := out["scope"].([]map[string]any); len(scope) == 0 {
		t.Fatalf("authorization scope was dropped from the trimmed projection: %#v", out["scope"])
	}

	cov, ok := out["coverage_ledger"].(map[string]any)
	if !ok {
		t.Fatalf("trimmed projection lost coverage_ledger: %#v", out["coverage_ledger"])
	}
	covCounts, _ := cov["counts"].(map[string]int)
	if covCounts[db.CoverageUntested] != untested || covCounts[db.CoverageNeedsHuman] != 1 || covCounts[db.CoverageTesting] != 0 {
		t.Fatalf("coverage counts lost in trimmed projection: %#v", cov["counts"])
	}
	if cov["truncated"] != true || cov["query"] != "list_coverage" {
		t.Fatalf("coverage truncation marker = %#v", cov)
	}
	if gaps, _ := cov["open_gaps"].([]map[string]any); len(gaps) != 0 {
		t.Fatalf("coverage detail survived the truncation: %#v", gaps)
	}
	if omitted, _ := cov["omitted"].(map[string]int); omitted["open_gaps"] == 0 {
		t.Fatalf("coverage omitted counts missing: %#v", cov["omitted"])
	}

	caps, ok := out["capability_ledger"].(map[string]any)
	if !ok {
		t.Fatalf("trimmed projection lost capability_ledger: %#v", out["capability_ledger"])
	}
	capCounts, _ := caps["counts"].(map[string]int)
	if capCounts[db.CapabilityHeld] != held || capCounts[db.CapabilityRequired] != 1 {
		t.Fatalf("capability counts lost in trimmed projection: %#v", caps["counts"])
	}
	if caps["truncated"] != true || caps["query"] != "capability_path" {
		t.Fatalf("capability truncation marker = %#v", caps)
	}
	if heldList, _ := caps["held"].([]map[string]any); len(heldList) != 0 {
		t.Fatalf("capability detail survived the truncation: %#v", heldList)
	}

	degraded, _ := projection["degraded"].([]string)
	if !containsString(degraded, "coverage_ledger") || !containsString(degraded, "capability_ledger") {
		t.Fatalf("projection marker did not name the degraded ledgers: %#v", projection["degraded"])
	}
}

// compact 账本块内部裁剪时必须保留截断标志、返回条数和查询入口。
func TestCompactLedgerBlocksFlagInternalTrimming(t *testing.T) {
	filler := strings.Repeat("需要审核的覆盖面和假设", 12)
	gaps := make([]db.CoverageEntry, 0, 40)
	recent := make([]db.CoverageEntry, 0, 40)
	for i := range 40 {
		entry := db.CoverageEntry{
			ID: int64(i + 1), Surface: filler, Hypothesis: filler,
			Status: db.CoverageUntested, Reason: filler,
		}
		gaps = append(gaps, entry)
		recent = append(recent, entry)
	}
	coverage := compactCoverageLedger(db.CoverageSummary{
		Counts: map[string]int{db.CoverageUntested: 40}, Total: 40, Gaps: gaps, Recent: recent,
	})
	if overviewJSONSize(coverage) > 4096 {
		t.Fatalf("coverage block = %d bytes, want <=4096", overviewJSONSize(coverage))
	}
	if coverage["truncated"] != true || coverage["query"] != "list_coverage" {
		t.Fatalf("coverage truncation marker = %#v", coverage)
	}
	returned, _ := coverage["returned"].(map[string]int)
	if returned["open_gaps"] >= 40 {
		t.Fatalf("coverage returned counts = %#v", coverage["returned"])
	}
	if kept, _ := coverage["open_gaps"].([]map[string]any); len(kept) != returned["open_gaps"] {
		t.Fatalf("coverage open_gaps=%d returned=%d", len(kept), returned["open_gaps"])
	}

	held := make([]db.CapabilityEntry, 0, 40)
	for i := range 40 {
		held = append(held, db.CapabilityEntry{
			ID: int64(i + 1), Capability: filler, Subject: filler,
			TrustZone: filler, Privilege: "root", Status: db.CapabilityHeld,
		})
	}
	capability := compactCapabilityLedger(db.CapabilitySummary{
		Counts: map[string]int{db.CapabilityHeld: 40}, Total: 40, Held: held,
	})
	if overviewJSONSize(capability) > 4096 {
		t.Fatalf("capability block = %d bytes, want <=4096", overviewJSONSize(capability))
	}
	if capability["truncated"] != true || capability["query"] != "capability_path" {
		t.Fatalf("capability truncation marker = %#v", capability)
	}
	capReturned, _ := capability["returned"].(map[string]int)
	if capReturned["held"] >= 40 {
		t.Fatalf("capability returned counts = %#v", capability["returned"])
	}
	if kept, _ := capability["held"].([]map[string]any); len(kept) != capReturned["held"] {
		t.Fatalf("capability held=%d returned=%d", len(kept), capReturned["held"])
	}

	small := compactCoverageLedger(db.CoverageSummary{
		Counts: map[string]int{db.CoverageUntested: 1}, Total: 1, Gaps: gaps[:1],
	})
	if small["truncated"] != false || small["query"] != "list_coverage" {
		t.Fatalf("untrimmed coverage marker = %#v", small)
	}

	// The summary query itself returns a window. Counts must reveal that the
	// returned gaps are not the whole backlog even when no byte trimming happened.
	window := compactCoverageLedger(db.CoverageSummary{
		Counts: map[string]int{db.CoverageUntested: 12, db.CoverageNeedsHuman: 1},
		Total:  13, Gaps: gaps[:10], Recent: recent[:5],
	})
	if window["truncated"] != true || window["gaps_total"] != 13 {
		t.Fatalf("coverage window marker = %#v", window)
	}
	windowReturned, _ := window["returned"].(map[string]int)
	windowKept, _ := window["open_gaps"].([]map[string]any)
	if windowReturned["open_gaps"] > 10 || windowReturned["open_gaps"] != len(windowKept) ||
		windowReturned["open_gaps"] >= 13 {
		t.Fatalf("coverage window returned = %#v kept=%d", window["returned"], len(windowKept))
	}
}
