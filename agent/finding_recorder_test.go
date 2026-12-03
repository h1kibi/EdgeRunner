package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

type failingFindingRecorder struct{}

func (failingFindingRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("fixture persistence failed")
}

func TestReportFindingOptionalTrafficWithoutCapture(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("TCP evidence", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	for _, refs := range []string{"", `,"traffic_refs":[]`, `,"traffic_refs":null`} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"TCP","severity":"low","summary":"verified TCP fixture","evidence":"command output proves the finding"`+refs+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("optional traffic rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil || len(out.Traffic.Bindings) != 0 || f.Evidence != "command output proves the finding" {
			t.Fatalf("lost non-HTTP evidence: %+v %v", f, err)
		}
	}
	if notices != 3 {
		t.Fatalf("successful reports notified %d times", notices)
	}
}

func TestReportFindingAtomicContract(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report contract", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"
	notices := 0
	ts.notifyFinding = func(int64, string) { notices++ }
	call := func(body string) string {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ts.SetFindingRecorder(failingFindingRecorder{})
	if got := call(`{"vulnclass":"TEST","summary":"fail","severity":"low","evidence":"fixture output","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "persistence failed") {
		t.Fatal(got)
	}
	if notices != 0 || ts.writes.Findings != 0 {
		t.Fatal("notified before commit")
	}
	ts.SetFindingRecorder(nil)
	got := call(`{"vulnclass":"TEST","summary":"legacy report","severity":"low","evidence":"fixture output"}`)
	lines := strings.SplitN(got, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(got)
	}
	var out db.RecordedFinding
	if err = json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatal(err)
	}
	if lines[0] != fmt.Sprintf("finding recorded: %d", out.NodeID) || out.FindingID <= 0 || notices != 1 {
		t.Fatal(got)
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != out.NodeID {
		t.Fatalf("wrong finding/node mapping: %+v %v", f, err)
	}
	if got = call(`{"vulnclass":"TEST","summary":"no storage","severity":"low","evidence":"fixture output","traffic_refs":[{"traffic_id":"x"}]}`); !strings.Contains(got, "未登记") {
		t.Fatal(got)
	}
	if notices != 1 {
		t.Fatal("failed tool triggered reporter")
	}
}

// 缺省 name 时从摘要合成标题；不存在的 asset_id 在写库前就被拒绝，避免外键
// 异常吞掉整条漏洞；list_findings 透出自动分诊的真实状态。
func TestReportFindingDerivesTitleAndListsTriageState(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("finding title", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "worker")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "worker"

	res := callWrite(t, ts.addFinding(), `{"vulnclass":"TEST","severity":"high","summary":"登录接口存在 SQL 注入可读取管理员凭据","evidence":"sqlmap 证明 id 参数可注入，返回了数据库版本与当前用户"}`)
	if res.IsError {
		t.Fatalf("report without name rejected: %s", res.Flatten())
	}
	lines := strings.SplitN(res.Flatten(), "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("unexpected report shape: %s", res.Flatten())
	}
	var recorded db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &recorded); err != nil {
		t.Fatal(err)
	}
	finding, err := d.GetFinding(recorded.FindingID)
	if err != nil || finding == nil {
		t.Fatalf("finding %d: %+v err=%v", recorded.FindingID, finding, err)
	}
	if !strings.Contains(finding.Name, "SQL 注入") || !strings.Contains(finding.Name, "管理员凭据") {
		t.Fatalf("derived title=%q, want it synthesized from the summary", finding.Name)
	}

	listRes := callWrite(t, ts.listFindings(), `{}`)
	var listed []map[string]any
	if err := json.Unmarshal([]byte(listRes.Flatten()), &listed); err != nil {
		t.Fatalf("list_findings output: %v %s", err, listRes.Flatten())
	}
	found := false
	for _, item := range listed {
		if fmt.Sprint(item["finding_id"]) != strconv.FormatInt(recorded.FindingID, 10) {
			continue
		}
		found = true
		if state, _ := item["triage_state"].(string); state != TriageVerifying {
			t.Fatalf("list_findings triage_state=%q want %q", state, TriageVerifying)
		}
	}
	if !found {
		t.Fatalf("finding %d missing from list_findings: %s", recorded.FindingID, listRes.Flatten())
	}

	as := d.Assets()
	ts.SetAssetStore(as, d.Companies())
	bad := callWrite(t, ts.addFinding(), `{"vulnclass":"TEST","severity":"low","summary":"unknown asset report","evidence":"fixture output","asset_ids":[987654321]}`)
	if !bad.IsError || !strings.Contains(bad.Flatten(), "不存在于资产表") {
		t.Fatalf("unknown asset_id accepted: %s", bad.Flatten())
	}
}

func TestReportFindingCorrectsAssetIDsToEvidenceHost(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("asset correction", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	entryID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "203.0.113.10", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	targetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.0.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{entryID, targetID}) })

	body := fmt.Sprintf(`{"vulnclass":"信息泄露","severity":"high","summary":"独立主机配置接口泄露口令","evidence":"curl http://10.0.0.5/api/config -> HTTP/1.1 200 OK\r\ndb_pass=Pr0d_S3cr3t_9981_Key user=backup","asset_ids":[%d]}`, entryID)
	res := callWrite(t, ts.addFinding(), body)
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
	var meta struct {
		CorrectedAssetIDs []int64 `json:"corrected_asset_ids"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &meta); err != nil {
		t.Fatal(err)
	}
	if len(meta.CorrectedAssetIDs) != 1 || meta.CorrectedAssetIDs[0] != targetID {
		t.Fatalf("corrected_asset_ids = %v, want [%d]", meta.CorrectedAssetIDs, targetID)
	}
	anchors, err := ts.ts.NodeAssets([]int64{recorded.NodeID})
	if err != nil {
		t.Fatal(err)
	}
	ids := anchors[recorded.NodeID]
	if len(ids) != 1 || ids[0] != targetID {
		t.Fatalf("stored asset_ids = %v, want [%d]", ids, targetID)
	}
}
