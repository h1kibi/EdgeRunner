package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func callEvidenceCheck(t *testing.T, ts *ToolSet, input string) impactAssessment {
	t.Helper()
	res := callWrite(t, ts.evidenceCheck(), input)
	if res.IsError {
		t.Fatalf("evidence_check rejected: %s", res.Flatten())
	}
	var out impactAssessment
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode evidence_check: %v\n%s", err, res.Flatten())
	}
	return out
}

func TestEvidenceCheckVersionOnlyIsL0(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	out := callEvidenceCheck(t, ts, `{"summary":"Apache 2.4.49 detected","evidence":"banner: Apache/2.4.49; public CVE match only"}`)
	if out.ImpactLevel != "L0" {
		t.Fatalf("impact_level = %s, want L0", out.ImpactLevel)
	}
	if out.SrcReady {
		t.Fatal("version-only evidence must not be source-ready")
	}
	joined := strings.Join(out.Missing, "；")
	if !strings.Contains(joined, "影响") || !strings.Contains(joined, "数据量") {
		t.Fatalf("missing entries = %v, want impact and data amount", out.Missing)
	}
}

func TestEvidenceCheckDualIdentityWithRecordsIsL3(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	out := callEvidenceCheck(t, ts, `{
		"summary":"订单接口越权读取",
		"evidence":"身份 A 返回 10 条订单记录，字段包含 email、phone、address；身份 B 访问同一接口返回 403",
		"identity_a":"user-a",
		"identity_b":"user-b",
		"record_count":10,
		"evidence_refs":["traffic:12"]
	}`)
	if out.ImpactLevel != "L3" {
		t.Fatalf("impact_level = %s, want L3 (%+v)", out.ImpactLevel, out)
	}
	if !out.SrcReady {
		t.Fatal("L3 evidence should be source-ready")
	}
	if len(out.Suggestions) == 0 {
		t.Fatal("L3 assessment should still name the L4 gap as a suggestion")
	}
}

func TestEvidenceCheckWriteAndReadbackIsL4(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	out := callEvidenceCheck(t, ts, `{
		"summary":"对自建测试对象写入配置",
		"evidence":"写入自建对象的 name 字段后重新读取，返回写入值",
		"write_test":true,
		"readback":true,
		"evidence_refs":["artifact:write.txt"]
	}`)
	if out.ImpactLevel != "L4" {
		t.Fatalf("impact_level = %s, want L4 (%+v)", out.ImpactLevel, out)
	}
	if !out.SrcReady {
		t.Fatal("L4 evidence should be source-ready")
	}
}

func TestEvidenceCheckWriteWithoutReadbackNamesGap(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	out := callEvidenceCheck(t, ts, `{"summary":"写入测试","evidence":"提交了写入请求","write_test":true}`)
	if out.ImpactLevel == "L4" {
		t.Fatalf("write without readback must not be L4: %+v", out)
	}
	if !strings.Contains(strings.Join(out.Missing, "；"), "回读") {
		t.Fatalf("missing readback gap: %v", out.Missing)
	}
}

func TestReportFindingReceiptCarriesImpactSelfCheck(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("impact receipt", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)

	res := callWrite(t, ts.addFinding(), `{"vulnclass":"信息泄露","severity":"high","summary":"接口读取用户数据","evidence":"请求返回 10 条用户记录，字段包含 email 与 phone"}`)
	if res.IsError {
		t.Fatalf("report_finding failed: %s", res.Flatten())
	}
	lines := strings.SplitN(res.Flatten(), "\n", 2)
	if len(lines) != 2 {
		t.Fatalf("unexpected receipt shape: %s", res.Flatten())
	}
	var receipt struct {
		ImpactLevel string   `json:"impact_level"`
		Score       int      `json:"score"`
		SrcReady    bool     `json:"src_ready"`
		Missing     []string `json:"missing"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.ImpactLevel != "L2" || !receipt.SrcReady || receipt.Score <= 0 {
		t.Fatalf("receipt impact = %s score=%d src_ready=%v, want L2 positive", receipt.ImpactLevel, receipt.Score, receipt.SrcReady)
	}
	var recorded db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &recorded); err != nil {
		t.Fatal(err)
	}
	if recorded.FindingID <= 0 || recorded.NodeID <= 0 {
		t.Fatalf("existing receipt fields lost: %+v", recorded)
	}
}
