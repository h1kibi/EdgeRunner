package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
)

type reproductionTrafficReader struct {
	owners map[string]int64
}

func (r reproductionTrafficReader) ExchangeTaskID(id string) (int64, error) {
	owner, ok := r.owners[id]
	if !ok {
		return 0, errors.New("traffic exchange not found")
	}
	return owner, nil
}

func (reproductionTrafficReader) ReadEvidence(context.Context, []string, func(traffic.EvidenceExchange) error) error {
	return errors.New("unused")
}

func callReportFinding(t *testing.T, ts *ToolSet, body string) (db.RecordedFinding, map[string]any) {
	t.Helper()
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("report_finding failed: %s", res.Flatten())
	}
	lines := strings.SplitN(res.Flatten(), "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("unexpected report shape: %s", res.Flatten())
	}
	var recorded db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &recorded); err != nil {
		t.Fatal(err)
	}
	node, err := ts.ts.GetNode(recorded.NodeID)
	if err != nil || node == nil {
		t.Fatalf("node %d: %+v err=%v", recorded.NodeID, node, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	return recorded, payload
}

func TestReportFindingPersistsStructuredReproduction(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	source, err := d.CreateTask("reproduction source", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(source.ID)
	task, err := d.CreateTaskWithOptions("reproduction owner", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{source.ID}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	ts.SetTrafficEvidenceReader(reproductionTrafficReader{owners: map[string]int64{
		"own-exchange":    task.ID,
		"source-exchange": source.ID,
		"other-exchange":  source.ID + 100000,
	}})

	recorded, payload := callReportFinding(t, ts, `{
		"vulnclass":"IDOR","severity":"high",
		"summary":"订单接口可用 user_id 读取他人订单",
		"evidence":"GET /api/orders?user_id=2 返回了另一用户的订单记录，包含订单编号、金额与收货人信息，可重复复现。",
		"reproduction":{
			"entry_point":"GET /api/orders?user_id=2",
			"prerequisites":["已登录普通用户身份 A","目标服务可访问"],
			"steps":[
				{"request":"GET /api/orders?user_id=2 HTTP/1.1\r\nCookie: session=A","response":"HTTP/1.1 200 OK\r\n\r\n[{\"id\":2,\"owner\":\"B\"}]","expected":"返回另一用户的订单","proves":"L3 越权读取","evidence_refs":["traffic:own-exchange"],"traffic_id":"own-exchange"},
				{"request":"GET /api/orders?user_id=3 HTTP/1.1\r\nCookie: session=B","response":"HTTP/1.1 200 OK\r\n\r\n[{\"id\":3,\"owner\":\"C\"}]","expected":"返回第三用户的订单","proves":"重复越权","evidence_refs":["activity:1"],"traffic_id":"other-exchange"},
				{"request":"GET /api/orders?user_id=4 HTTP/1.1","response":"HTTP/1.1 200 OK","expected":"延续读取","proves":"来源任务流量","traffic_id":"source-exchange"},
				{"request":"GET /api/orders?user_id=5 HTTP/1.1","expected":"仅通过 evidence_refs 绑定报文","proves":"自动绑定真实 exchange","evidence_refs":["traffic:own-exchange"]},
				{}
			],
			"provenance":"由 report_finding 上报者提供",
			"evil":"must not persist"
		}
	}`)

	finding, err := d.GetFinding(recorded.FindingID)
	if err != nil || finding == nil {
		t.Fatalf("finding %d: %+v err=%v", recorded.FindingID, finding, err)
	}
	if finding.Reproduction.EntryPoint != "GET /api/orders?user_id=2" || len(finding.Reproduction.Steps) != 4 {
		t.Fatalf("stored reproduction = %+v", finding.Reproduction)
	}
	if finding.Reproduction.Status() != db.ReproductionComplete {
		t.Fatalf("status = %q", finding.Reproduction.Status())
	}
	if got := finding.Reproduction.Steps[0].Response; !strings.Contains(got, `"owner":"B"`) {
		t.Fatalf("step 1 response = %q", got)
	}
	if got := finding.Reproduction.Steps[1].Response; !strings.Contains(got, `"owner":"C"`) {
		t.Fatalf("step 2 response = %q", got)
	}
	if got := finding.Reproduction.Steps[0].EvidenceStatus; got != db.ReproductionEvidenceVerified {
		t.Fatalf("own traffic status = %q", got)
	}
	if got := finding.Reproduction.Steps[1].EvidenceStatus; got != db.ReproductionEvidenceUnverified {
		t.Fatalf("foreign traffic status = %q", got)
	}
	if got := finding.Reproduction.Steps[2].EvidenceStatus; got != db.ReproductionEvidenceVerified {
		t.Fatalf("source-task traffic status = %q", got)
	}
	if got := finding.Reproduction.Steps[1].TrafficID; got != "other-exchange" {
		t.Fatalf("unresolved traffic id was not preserved: %q", got)
	}
	if got := finding.Reproduction.Steps[3].TrafficID; got != "own-exchange" {
		t.Fatalf("evidence_refs traffic id = %q", got)
	}
	if got := finding.Reproduction.Steps[3].EvidenceStatus; got != db.ReproductionEvidenceVerified {
		t.Fatalf("evidence_refs traffic status = %q", got)
	}

	if payload["reproduction_status"] != db.ReproductionComplete {
		t.Fatalf("payload reproduction_status = %v", payload["reproduction_status"])
	}
	stored, err := json.Marshal(payload["reproduction"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "evil") {
		t.Fatalf("unknown field persisted: %s", stored)
	}
	var payloadReproduction db.Reproduction
	if err := json.Unmarshal(stored, &payloadReproduction); err != nil {
		t.Fatal(err)
	}
	if payloadReproduction.EntryPoint != finding.Reproduction.EntryPoint || len(payloadReproduction.Steps) != len(finding.Reproduction.Steps) {
		t.Fatalf("payload and findings row disagree: payload=%+v row=%+v", payloadReproduction, finding.Reproduction)
	}
}

func TestReportFindingWithoutStepsIgnoresUnrelatedActivity(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("incomplete reproduction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	for _, activity := range []db.Activity{
		{Worker: "worker", Kind: "tool_use", Tool: "http_request", ToolUseID: "health-check", Summary: "GET /health"},
		{Worker: "worker", Kind: "tool_result", Tool: "http_request", ToolUseID: "health-check", Summary: "HTTP200 OK"},
	} {
		if _, err := ts.ts.AppendActivity(activity); err != nil {
			t.Fatal(err)
		}
	}

	recorded, payload := callReportFinding(t, ts, `{
		"vulnclass":"RCE","severity":"critical",
		"summary":"管理端命令执行",
		"evidence":"POST /admin/exec 返回 uid=0(root) 与命令完整输出，可重复执行，证明远程命令执行。"
	}`)
	finding, err := d.GetFinding(recorded.FindingID)
	if err != nil || finding == nil {
		t.Fatalf("finding %d: %+v err=%v", recorded.FindingID, finding, err)
	}
	if finding.Reproduction.Status() != db.ReproductionIncomplete || len(finding.Reproduction.Steps) != 0 {
		t.Fatalf("reproduction = %+v", finding.Reproduction)
	}
	if payload["reproduction_status"] != db.ReproductionIncomplete {
		t.Fatalf("payload reproduction_status = %v", payload["reproduction_status"])
	}
}

func TestReportFindingRequiresReproductionForRealEngagement(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("real engagement reproduction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetEngagement(TaskEngagement{Type: db.EngagementSRC, RequireReproduction: true})
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"IDOR","severity":"high","summary":"user A reads user B order","evidence":"GET /api/orders/2 returned order B with email and phone"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "可复现步骤") {
		t.Fatalf("real engagement accepted high finding without reproduction: %s", res.Flatten())
	}
}

func TestReportFindingRequiresReproductionForBenchmark(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("benchmark reproduction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetEngagement(TaskEngagement{Type: db.EngagementBenchmark, RequireReproduction: true})
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"RCE","severity":"critical","summary":"flag path","evidence":"命令执行返回 uid=0，flag 已读取"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "可复现步骤") {
		t.Fatalf("benchmark accepted critical finding without reproduction: %s", res.Flatten())
	}
}

func TestReportFindingRejectsInvalidReproduction(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("invalid reproduction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)

	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "missing entry",
			body: `{"vulnclass":"TEST","severity":"high","summary":"fixture","evidence":"fixture output proves the finding","reproduction":{"steps":[{"request":"GET / HTTP/1.1"}]}}`,
			want: "entry_point",
		},
		{
			name: "invalid evidence ref",
			body: `{"vulnclass":"TEST","severity":"high","summary":"fixture","evidence":"fixture output proves the finding","reproduction":{"entry_point":"GET /","steps":[{"request":"GET /","evidence_refs":["not-a-ref"]}]}}`,
			want: "evidence_refs",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ts.addFinding().Call(t.Context(), json.RawMessage(tc.body), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
				t.Fatalf("invalid reproduction accepted: %s", res.Flatten())
			}
		})
	}
}
