package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func newFollowupToolSet(t *testing.T, d *db.DB, task *db.Task, worker string) *ToolSet {
	t.Helper()
	ts := NewToolSet(d.Exploration(task.ExplorationID), worker)
	ts.SetTaskID(task.ID)
	return ts
}

type followupReport struct {
	FindingID int64                   `json:"finding_id,string"`
	NodeID    int64                   `json:"finding_node_id,string"`
	Followup  *FindingFollowupReceipt `json:"followup"`
}

func reportConfirmedFinding(t *testing.T, ts *ToolSet, body string) followupReport {
	t.Helper()
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("report_finding call: %v", err)
	}
	text := res.Flatten()
	if res.IsError || !strings.HasPrefix(text, "finding recorded: ") {
		t.Fatalf("report_finding rejected: %s", text)
	}
	lines := strings.SplitN(text, "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("unexpected receipt: %s", text)
	}
	var out followupReport
	if err := json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatalf("decode receipt: %v\n%s", err, lines[1])
	}
	return out
}

func followupRows(t *testing.T, d *db.DB, findingID int64) []db.FindingFollowup {
	t.Helper()
	rows, err := d.FindingFollowups(findingID)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestFollowupMapsVulnClasses(t *testing.T) {
	cases := []struct {
		class, summary, kind, effort string
	}{
		{"SQL注入", "union select", "data-export", db.EffortStandard},
		{"XXE", "external entity", "data-export", db.EffortStandard},
		{"IDOR", "read another user's order", "data-export", db.EffortStandard},
		{"SSRF", "fetch metadata", "intranet", db.EffortProbe},
		{"RCE", "command execution", "credential-reuse", db.EffortStandard},
		{"文件上传", "webshell", "credential-reuse", db.EffortStandard},
		{"弱口令", "admin/admin", "lateral", db.EffortStandard},
		{"支付逻辑", "negative amount", "state-impact", db.EffortStandard},
		{"未知类别", "strange bug", "impact-proof", db.EffortStandard},
	}
	for _, tc := range cases {
		kind, _, effort := followupKindFor(tc.class, tc.summary)
		if kind != tc.kind || effort != tc.effort {
			t.Fatalf("%s -> (%s,%s), want (%s,%s)", tc.class, kind, effort, tc.kind, tc.effort)
		}
	}
}

func TestConfirmedHighFindingCreatesFollowupWithFindingParent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup parent", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"union select returned user rows","evidence":"sqlmap output showed 12 rows with email fields","evidence_refs":["oast:1"]}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupQueued || out.Followup.Kind != "data-export" {
		t.Fatalf("followup = %+v", out.Followup)
	}
	if out.Followup.IntentID <= 0 {
		t.Fatalf("no intent id: %+v", out.Followup)
	}
	rows := followupRows(t, d, out.FindingID)
	if len(rows) != 1 || rows[0].IntentID != out.Followup.IntentID || rows[0].State != db.FindingFollowupQueued {
		t.Fatalf("rows = %+v", rows)
	}
	node, err := d.Exploration(task.ExplorationID).GetNode(out.Followup.IntentID)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		t.Fatalf("intent node = %+v, %v", node, err)
	}
	payload := map[string]any{}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if got, _ := payload["chain_parent_finding_id"].(float64); int64(got) != out.FindingID {
		t.Fatalf("chain_parent_finding_id = %v, want %d", payload["chain_parent_finding_id"], out.FindingID)
	}
	if payload["chain_kind"] != "data-export" {
		t.Fatalf("chain payload = %+v", payload)
	}
	var edge bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE src_id=$1 AND rel='derived_from' AND dst_id=$2)`,
		out.NodeID, out.Followup.IntentID).Scan(&edge); err != nil {
		t.Fatal(err)
	}
	if !edge {
		t.Fatalf("intent %d is not derived_from finding node %d", out.Followup.IntentID, out.NodeID)
	}
}

func TestFollowupIsIdempotentForSameFindingAndKind(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup idempotent", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"critical","summary":"rows disclosed","evidence":"12 rows with emails","evidence_refs":["oast:2"]}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupQueued {
		t.Fatalf("first followup = %+v", out.Followup)
	}
	input := db.RecordFindingInput{TaskID: task.ID, Severity: "critical", VulnClass: "SQL Injection", Summary: "rows disclosed", RouteID: 0}
	recorded := &db.RecordedFinding{FindingID: out.FindingID, NodeID: out.NodeID}
	again := ts.addressFindingFollowup(t.Context(), input, recorded, TriageConfirmed, "L2")
	if again.State != "skipped" || !strings.Contains(again.Reason, "已有同类别续跳记录") {
		t.Fatalf("second followup = %+v", again)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
}

func TestFollowupSkipsLowAndMediumSeverity(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup severity", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	for _, severity := range []string{"low", "medium"} {
		out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"`+severity+`","summary":"rows disclosed","evidence":"12 rows with emails","evidence_refs":["oast:3"]}`)
		if out.Followup == nil || out.Followup.State != "skipped" {
			t.Fatalf("%s followup = %+v", severity, out.Followup)
		}
		if rows := followupRows(t, d, out.FindingID); len(rows) != 0 {
			t.Fatalf("%s wrote %d rows", severity, len(rows))
		}
	}
}

func TestFollowupRequiresConfirmedTriage(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup triage", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"text says 12 rows and emails were returned"}`)
	if out.Followup == nil || out.Followup.State != "skipped" || !strings.Contains(out.Followup.Reason, "verifying") {
		t.Fatalf("verifying followup = %+v", out.Followup)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 0 {
		t.Fatalf("verifying finding wrote %d rows", len(rows))
	}
}

func TestImpactProofSkipsWhenImpactAlreadyL2(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup impact", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"Unknown","severity":"high","summary":"exported 12 records with email fields","evidence":"response returned 12 records with email and phone fields","evidence_refs":["oast:11"]}`)
	if out.Followup == nil || out.Followup.Kind != "impact-proof" || out.Followup.State != "skipped" {
		t.Fatalf("impact followup = %+v", out.Followup)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 0 {
		t.Fatalf("L2 finding wrote %d rows", len(rows))
	}
}

func TestFollowupSkipsPausedAndTerminalTask(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup task state", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:4"]}`)
	if out.Followup == nil || out.Followup.State != "skipped" || !strings.Contains(out.Followup.Reason, "暂停") {
		t.Fatalf("paused followup = %+v", out.Followup)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 0 {
		t.Fatalf("paused task wrote %d rows", len(rows))
	}
	if err := d.SetPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	out = reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:5"]}`)
	if out.Followup == nil || out.Followup.State != "skipped" || !strings.Contains(out.Followup.Reason, "已结束") {
		t.Fatalf("terminal followup = %+v", out.Followup)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 0 {
		t.Fatalf("terminal task wrote %d rows", len(rows))
	}
}

func TestFollowupDefersWhenOpenIntentCapIsFull(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup cap", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	if _, _, err := store.AddIntentWithEdges(map[string]any{"summary": "occupy open slot"}, 5, nil, "fixture", 0, nil); err != nil {
		t.Fatal(err)
	}
	ts := newFollowupToolSet(t, d, task, "worker")
	ts.openIntentCap = 1
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SSRF","severity":"high","summary":"metadata reachable","evidence":"callback from 169.254.169.254","evidence_refs":["oast:6"]}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupDeferred || out.Followup.IntentID != 0 {
		t.Fatalf("followup = %+v", out.Followup)
	}
	if !strings.Contains(out.Followup.Reason, "上限") {
		t.Fatalf("reason = %q", out.Followup.Reason)
	}
	open, err := store.CountOpenIntents()
	if err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Fatalf("open intents = %d, want 1 (no new intent)", open)
	}
	rows := followupRows(t, d, out.FindingID)
	if len(rows) != 1 || rows[0].State != db.FindingFollowupDeferred {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestFollowupDefersAfterThreeRouteContinuations(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup route limit", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	routeIntentID, routeID, err := store.AddIntentWithEdges(map[string]any{"summary": "route root"}, 5, nil, "fixture", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := newFollowupToolSet(t, d, task, "worker")
	for i := range 3 {
		body := `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:7"],"intent_id":` + jsonInt(routeIntentID) + `}`
		out := reportConfirmedFinding(t, ts, body)
		if out.Followup == nil || out.Followup.State != db.FindingFollowupQueued {
			t.Fatalf("round %d followup = %+v", i, out.Followup)
		}
		if i == 0 {
			node, err := store.GetNode(out.Followup.IntentID)
			if err != nil || node == nil {
				t.Fatal(err)
			}
			if got := db.ParseIntentRoute(node).RouteID; got != routeID {
				t.Fatalf("followup route = %d, want %d", got, routeID)
			}
		}
	}
	var before int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:8"],"intent_id":`+jsonInt(routeIntentID)+`}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupDeferred {
		t.Fatalf("fourth followup = %+v", out.Followup)
	}
	if !strings.Contains(out.Followup.Reason, "同路线自动续跑达到上限") {
		t.Fatalf("reason = %q", out.Followup.Reason)
	}
	var after int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExplorationID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("fourth followup created an intent: %d -> %d", before, after)
	}
}

func TestFollowupRespectsExistingPendingRecord(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup existing", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := newFollowupToolSet(t, d, task, "worker")
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:9"]}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupQueued {
		t.Fatalf("followup = %+v", out.Followup)
	}
	// A queued record already exists for this (finding, kind); a human/planner
	// attempt must not add a second intent.
	second := ts.addressFindingFollowup(t.Context(), db.RecordFindingInput{TaskID: task.ID, Severity: "high", VulnClass: "SQL Injection", Summary: "rows disclosed"},
		&db.RecordedFinding{FindingID: out.FindingID, NodeID: out.NodeID}, TriageConfirmed, "L2")
	if second.State != "skipped" {
		t.Fatalf("second = %+v", second)
	}
	if rows := followupRows(t, d, out.FindingID); len(rows) != 1 {
		t.Fatalf("rows = %d", len(rows))
	}
}

func TestFollowupIntentCreationFailureIsRecorded(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("followup failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	first, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "followup-a.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "followup-b.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ts := newFollowupToolSet(t, d, task, "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	out := reportConfirmedFinding(t, ts, `{"vulnclass":"SQL Injection","severity":"high","summary":"rows disclosed","evidence":"12 rows","evidence_refs":["oast:10"],"asset_ids":[`+jsonInt(first)+`,`+jsonInt(second)+`]}`)
	if out.Followup == nil || out.Followup.State != db.FindingFollowupFailed {
		t.Fatalf("followup = %+v", out.Followup)
	}
	rows := followupRows(t, d, out.FindingID)
	if len(rows) != 1 || rows[0].State != db.FindingFollowupFailed || rows[0].Reason == "" {
		t.Fatalf("rows = %+v", rows)
	}
	if !strings.Contains(rows[0].Reason, "单个目标") {
		t.Fatalf("reason = %q", rows[0].Reason)
	}
	if f, err := d.GetFinding(out.FindingID); err != nil || f == nil {
		t.Fatalf("finding was not kept: %+v %v", f, err)
	}
}

func jsonInt(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
