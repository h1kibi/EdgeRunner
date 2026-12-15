package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func findingCaseTestTask(t *testing.T, s *Server, label string) (int64, string, int64) {
	t.Helper()
	task, err := s.m.CreateTask(label, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM finding_case_reports WHERE task_id=$1`, taskID)
		_, _ = s.m.pg.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
		_, _ = s.m.pg.Exec(`DELETE FROM finding_cases WHERE task_id=$1`, taskID)
		_, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	return taskID, task.ID, task.ExpID
}

func recordCaseFinding(t *testing.T, s *Server, taskID, expID int64, vulnClass, entryPoint, summary, evidence string) *db.RecordedFinding {
	t.Helper()
	rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: expID, Worker: "test",
		VulnClass: vulnClass, Name: summary, Severity: db.SeverityHigh, Summary: summary,
		Evidence: evidence,
		Reproduction: &db.Reproduction{
			EntryPoint: entryPoint,
			Steps:      []db.ReproductionStep{{Request: entryPoint, Expected: "other"}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("record finding: %v", err)
	}
	return rec
}

func toolResultJSON(t *testing.T, raw string, out any) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		t.Fatalf("decode tool result %q: %v", raw, err)
	}
}

func TestFindingCaseToolsSeedBindingsAndHealth(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	names := []string{"get_finding_case", "search_finding_duplicates", "merge_finding_records", "update_finding_case_report", "complete_finding_case_review"}
	for _, name := range names {
		row, err := pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("tool %s not seeded: %+v err=%v", name, row, err)
		}
		if !row.Enabled || !contains(row.Agents, "planner") || !contains(row.Agents, "reporter") {
			t.Fatalf("tool %s defaults = enabled=%v agents=%v", name, row.Enabled, row.Agents)
		}
	}
	hostTools, _ := s.hostTools()
	for _, name := range names {
		workflowTool(t, hostTools, name)
	}
	health := request("GET", "/api/tools/health", "")
	if health.Code != http.StatusOK {
		t.Fatalf("tool health status=%d body=%s", health.Code, health.Body)
	}
	var report struct {
		MissingRuntime  []string `json:"missing_runtime"`
		UnseededRuntime []string `json:"unseeded_runtime"`
	}
	if err := json.Unmarshal(health.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if contains(report.MissingRuntime, name) || contains(report.UnseededRuntime, name) {
			t.Fatalf("tool health reported %s: %+v", name, report)
		}
	}

	old, err := pg.GetTool("get_finding_case")
	if err != nil || old == nil {
		t.Fatal("missing get_finding_case", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
		_ = pg.RemoveAgentFromTool("custom-case-agent", old.Key)
	})
	if err := pg.AddAgentToToolBinding("custom-case-agent", []string{"get_finding_case"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.RemoveAgentFromTool("planner", "get_finding_case"); err != nil {
		t.Fatal(err)
	}
	if err := pg.RemoveAgentFromTool("reporter", "get_finding_case"); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("finding_case_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedFindingCaseTools()
	row, err := pg.GetTool("get_finding_case")
	if err != nil || row == nil {
		t.Fatal(err)
	}
	if !contains(row.Agents, "planner") || !contains(row.Agents, "reporter") || !contains(row.Agents, "custom-case-agent") {
		t.Fatalf("seed did not add defaults or preserve custom binding: %v", row.Agents)
	}
	// Re-running startup with the migration flag set must not undo an explicit unlink.
	if err := pg.RemoveAgentFromTool("planner", "get_finding_case"); err != nil {
		t.Fatal(err)
	}
	if err := pg.RemoveAgentFromTool("reporter", "get_finding_case"); err != nil {
		t.Fatal(err)
	}
	s.seedFindingCaseTools()
	row, _ = pg.GetTool("get_finding_case")
	if contains(row.Agents, "planner") || contains(row.Agents, "reporter") || !contains(row.Agents, "custom-case-agent") {
		t.Fatalf("seed overwrote explicit unbinding: %v", row.Agents)
	}
}

func TestFindingCaseHTTPReportReviewAndMembershipBody(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	taskID, _, expID := findingCaseTestTask(t, s, "case HTTP")
	a := recordCaseFinding(t, s, taskID, expID, "IDOR", "GET /api/orders?user_id=2", "order A", "evidence A")
	b := recordCaseFinding(t, s, taskID, expID, "IDOR", "GET /api/orders?user_id=2", "order B", "evidence B")
	if a.CaseID == 0 || a.CaseID != b.CaseID {
		t.Fatalf("not grouped: a=%d b=%d", a.CaseID, b.CaseID)
	}
	caseID := a.CaseID

	detailResp := request("GET", fmt.Sprintf("/api/finding-cases/%d", caseID), "")
	if detailResp.Code != http.StatusOK {
		t.Fatalf("case detail status=%d body=%s", detailResp.Code, detailResp.Body)
	}
	var detail db.FindingCase
	if err := json.Unmarshal(detailResp.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.ID != caseID || len(detail.Findings) < 2 || detail.Report != nil {
		t.Fatalf("case detail = %+v", detail)
	}
	put := func(body string) *httptest.ResponseRecorder {
		return request("PUT", fmt.Sprintf("/api/finding-cases/%d/report", caseID), body)
	}
	resp := put(fmt.Sprintf(`{"expected_version":0,"report":"## 统一报告 v1","status":"draft","operator":"alice","reason":"初稿"}`))
	if resp.Code != http.StatusOK {
		t.Fatalf("put report status=%d body=%s", resp.Code, resp.Body)
	}
	var report db.FindingCaseReport
	if err := json.Unmarshal(resp.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != 1 || report.Status != db.FindingCaseReportDraft || report.Report != "## 统一报告 v1" ||
		report.Operator != "alice" || report.Reason != "初稿" {
		t.Fatalf("report v1 = %+v", report)
	}
	if alias := request("GET", fmt.Sprintf("/api/finding-cases/%d", caseID), ""); alias.Code != http.StatusOK {
		t.Fatalf("case detail status=%d body=%s", alias.Code, alias.Body)
	} else {
		var caseReported db.FindingCase
		if err := json.Unmarshal(alias.Body.Bytes(), &caseReported); err != nil || caseReported.Report == nil || caseReported.Report.Version != 1 {
			t.Fatalf("case detail report = %+v err=%v", caseReported, err)
		}
	}
	if stale := put(`{"expected_version":0,"report":"stale"}`); stale.Code != http.StatusConflict {
		t.Fatalf("stale status=%d body=%s", stale.Code, stale.Body)
	}
	if missing := put(`{"report":"no version"}`); missing.Code != http.StatusBadRequest {
		t.Fatalf("missing expected_version status=%d body=%s", missing.Code, missing.Body)
	}
	if invalid := put(`{"expected_version":1,"status":"accepted"}`); invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid status status=%d body=%s", invalid.Code, invalid.Body)
	}
	resp = put(`{"expected_version":1,"report":"## 统一报告 v2","status":"in_review","operator":"bob","reason":"复核"}`)
	if resp.Code != http.StatusOK {
		t.Fatalf("put v2 status=%d body=%s", resp.Code, resp.Body)
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != 2 || report.Status != db.FindingCaseReportInReview || report.Report != "## 统一报告 v2" {
		t.Fatalf("report v2 = %+v", report)
	}
	review := request("POST", fmt.Sprintf("/api/finding-cases/%d/review", caseID),
		`{"status":"completed","conclusion":"确认同一根因","operator":"carol","reason":"复核通过"}`)
	if review.Code != http.StatusOK {
		t.Fatalf("review status=%d body=%s", review.Code, review.Body)
	}
	if err := json.Unmarshal(review.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != 3 || report.Status != db.FindingCaseReportCompleted || report.Conclusion != "确认同一根因" {
		t.Fatalf("review report = %+v", report)
	}
	for _, id := range []int64{a.FindingID, b.FindingID} {
		row, err := s.m.pg.GetFinding(id)
		if err != nil || row == nil {
			t.Fatal(err)
		}
		if row.Report != "" || row.Status != "pending" || row.Evidence == "" {
			t.Fatalf("case report/review touched finding %d: %+v", id, row)
		}
	}
	otherTaskID, otherTask, _ := findingCaseTestTask(t, s, "case context other")
	_ = otherTaskID
	if isolated := request("GET", fmt.Sprintf("/api/finding-cases/%d?context_task=%s", caseID, otherTask), ""); isolated.Code != http.StatusNotFound {
		t.Fatalf("context isolation status=%d body=%s", isolated.Code, isolated.Body)
	}
	if notFound := request("GET", "/api/finding-cases/999999999", ""); notFound.Code != http.StatusNotFound {
		t.Fatalf("missing case status=%d body=%s", notFound.Code, notFound.Body)
	}
	if notFound := request("PUT", "/api/finding-cases/999999999/report", `{"expected_version":0,"report":"x"}`); notFound.Code != http.StatusNotFound {
		t.Fatalf("missing case report status=%d body=%s", notFound.Code, notFound.Body)
	}
	// DELETE accepts an optional audit body; POST add clears the block.
	del := request("DELETE", fmt.Sprintf("/api/exploration/findings/cases/%d/members/%d", caseID, b.FindingID),
		`{"operator":"tester","reason":"人工拆分"}`)
	if del.Code != http.StatusOK {
		t.Fatalf("delete with body status=%d body=%s", del.Code, del.Body)
	}
	detached, _ := s.m.pg.GetFinding(b.FindingID)
	if detached == nil || detached.CaseID != nil || !detached.CaseMergeBlocked {
		t.Fatalf("delete did not block finding: %+v", detached)
	}
	add := request("POST", fmt.Sprintf("/api/exploration/findings/cases/%d/members", caseID),
		fmt.Sprintf(`{"finding_id":%d,"operator":"tester","reason":"重新确认"}`, b.FindingID))
	if add.Code != http.StatusOK {
		t.Fatalf("add member status=%d body=%s", add.Code, add.Body)
	}
	rejoined, _ := s.m.pg.GetFinding(b.FindingID)
	if rejoined == nil || rejoined.CaseID == nil || *rejoined.CaseID != caseID || rejoined.CaseMergeBlocked {
		t.Fatalf("add did not restore membership/clear block: %+v", rejoined)
	}
	// Compatibility: DELETE with no body still works and defaults operator console.
	if delAgain := request("DELETE", fmt.Sprintf("/api/exploration/findings/cases/%d/members/%d", caseID, b.FindingID), ""); delAgain.Code != http.StatusOK {
		t.Fatalf("delete without body status=%d body=%s", delAgain.Code, delAgain.Body)
	}
	var operator string
	if err := s.m.pg.QueryRow(`SELECT worker FROM activity WHERE exploration_id=$1 AND kind='finding_case' ORDER BY id DESC LIMIT 1`,
		expID).Scan(&operator); err != nil || operator != "console" {
		t.Fatalf("default operator audit = %q err=%v", operator, err)
	}
}

func TestFindingCaseToolsTaskScopedAndPreserveFindings(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	taskA, _, expA := findingCaseTestTask(t, s, "case tools A")
	taskB, _, expB := findingCaseTestTask(t, s, "case tools B")
	a1 := recordCaseFinding(t, s, taskA, expA, "IDOR", "GET /api/orders?user_id=2", "order A1", "evidence A1")
	a2 := recordCaseFinding(t, s, taskA, expA, "IDOR", "GET /api/orders?user_id=2", "order A2", "evidence A2 SECRET_EVIDENCE_MARKER")
	a3 := recordCaseFinding(t, s, taskA, expA, "XSS", "GET /login", "reflected xss", "evidence A3")
	a4 := recordCaseFinding(t, s, taskA, expA, "IDOR", "GET /api/orders?user_id=2", "order A4", "evidence A4")
	b1 := recordCaseFinding(t, s, taskB, expB, "IDOR", "GET /api/orders?user_id=2", "foreign order", "evidence B1")
	if a1.CaseID == 0 || a1.CaseID != a2.CaseID {
		t.Fatalf("not grouped: a1=%d a2=%d", a1.CaseID, a2.CaseID)
	}
	caseID := a1.CaseID
	if _, err := s.m.pg.Exec(`UPDATE findings SET report='A2 original report', status='confirmed' WHERE id=$1`, a2.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET case_id=NULL, case_merge_blocked=false WHERE id=$1`, a2.FindingID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.RemoveFindingFromCase(a4.FindingID, "human", "人工移出"); err != nil {
		t.Fatal(err)
	}
	tools := s.findingCaseTools()
	getCase := workflowTool(t, tools, "get_finding_case")
	search := workflowTool(t, tools, "search_finding_duplicates")
	merge := workflowTool(t, tools, "merge_finding_records")
	updateReport := workflowTool(t, tools, "update_finding_case_report")
	completeReview := workflowTool(t, tools, "complete_finding_case_review")
	ctxA := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskA})
	ctxB := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskB})
	ctxNone := context.Background()

	detail := workflowCall(t, ctxA, getCase, map[string]any{"case_id": caseID}, false)
	var detailOut struct {
		CaseID       int64 `json:"case_id"`
		MemberCount  int   `json:"member_count"`
		ReportExists bool  `json:"report_exists"`
		Members      []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"members"`
	}
	toolResultJSON(t, detail, &detailOut)
	if detailOut.CaseID != caseID || detailOut.MemberCount < 1 || detailOut.ReportExists || len(detailOut.Members) == 0 {
		t.Fatalf("get_finding_case = %s", detail)
	}
	workflowCall(t, ctxB, getCase, map[string]any{"case_id": caseID}, true)
	workflowCall(t, ctxNone, getCase, map[string]any{"case_id": caseID}, true)

	searchResult := workflowCall(t, ctxA, search, map[string]any{"finding_id": a1.FindingID, "limit": 10}, false)
	var searchOut struct {
		Exact []struct {
			FindingID        int64  `json:"finding_id"`
			Match            string `json:"match"`
			CaseMergeBlocked bool   `json:"case_merge_blocked"`
		} `json:"exact"`
		Candidates []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"candidates"`
		TotalExact int `json:"total_exact"`
	}
	toolResultJSON(t, searchResult, &searchOut)
	foundA2, foundA4 := false, false
	for _, item := range searchOut.Exact {
		if item.FindingID == a2.FindingID && item.Match == "root_cause_exact" {
			foundA2 = true
		}
		if item.FindingID == a4.FindingID && item.CaseMergeBlocked {
			foundA4 = true
		}
	}
	if !foundA2 || !foundA4 || searchOut.TotalExact < 2 {
		t.Fatalf("duplicate search exact = %s", searchResult)
	}
	workflowCall(t, ctxB, search, map[string]any{"finding_id": a1.FindingID}, true)
	filterResult := workflowCall(t, ctxA, search, map[string]any{
		"vulnclass": "IDOR", "entry_point": "GET /api/orders?user_id=2", "limit": 10,
	}, false)
	var filterOut struct {
		Exact []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"exact"`
	}
	toolResultJSON(t, filterResult, &filterOut)
	foundA1 := false
	for _, item := range filterOut.Exact {
		if item.FindingID == a1.FindingID {
			foundA1 = true
		}
	}
	if !foundA1 {
		t.Fatalf("filter duplicate search missed a1: %s", filterResult)
	}

	mergeResult := workflowCall(t, ctxA, merge, map[string]any{
		"finding_ids": []int64{a2.FindingID}, "case_id": caseID,
		"operator": "planner", "reason": "相同入口与根因",
	}, false)
	var merged struct {
		CaseID     int64   `json:"case_id"`
		FindingIDs []int64 `json:"finding_ids"`
		Moved      int     `json:"moved"`
	}
	toolResultJSON(t, mergeResult, &merged)
	if merged.CaseID != caseID || merged.Moved != 1 || len(merged.FindingIDs) != 1 || merged.FindingIDs[0] != a2.FindingID {
		t.Fatalf("merge result = %s", mergeResult)
	}
	a2After, err := s.m.pg.GetFinding(a2.FindingID)
	if err != nil || a2After == nil || a2After.CaseID == nil || *a2After.CaseID != caseID ||
		a2After.Report != "A2 original report" || a2After.Status != "confirmed" ||
		!strings.Contains(a2After.Evidence, "SECRET_EVIDENCE_MARKER") {
		t.Fatalf("merge changed finding or lost evidence: %+v err=%v", a2After, err)
	}
	blocked := workflowCall(t, ctxA, merge, map[string]any{
		"finding_ids": []int64{a4.FindingID}, "case_id": caseID,
	}, true)
	if !strings.Contains(blocked, "阻止自动归并") && !strings.Contains(blocked, "人工移出") {
		t.Fatalf("blocked merge error = %s", blocked)
	}
	unrelated := workflowCall(t, ctxA, merge, map[string]any{
		"finding_ids": []int64{a3.FindingID}, "case_id": caseID,
	}, true)
	if !strings.Contains(unrelated, "根因证据") {
		t.Fatalf("unrelated merge error = %s", unrelated)
	}
	foreign := workflowCall(t, ctxA, merge, map[string]any{
		"finding_ids": []int64{b1.FindingID}, "case_id": caseID,
	}, true)
	if !strings.Contains(foreign, "不属于") && !strings.Contains(foreign, "跨任务") {
		t.Fatalf("cross-task merge error = %s", foreign)
	}
	a3After, _ := s.m.pg.GetFinding(a3.FindingID)
	if a3After == nil || a3After.CaseID == nil || *a3After.CaseID == caseID {
		t.Fatalf("rejected merge moved unrelated finding: %+v", a3After)
	}

	report1 := workflowCall(t, ctxA, updateReport, map[string]any{
		"case_id": caseID, "expected_version": 0, "report": "## 统一报告 v1",
		"status": "draft", "operator": "planner", "reason": "首次生成",
	}, false)
	var report db.FindingCaseReport
	toolResultJSON(t, report1, &report)
	if report.Version != 1 || report.Status != db.FindingCaseReportDraft || report.Report != "## 统一报告 v1" {
		t.Fatalf("report v1 = %s", report1)
	}
	conflict := workflowCall(t, ctxA, updateReport, map[string]any{
		"case_id": caseID, "expected_version": 0, "report": "stale",
	}, true)
	if !strings.Contains(conflict, "版本冲突") || !strings.Contains(conflict, "当前版本 1") {
		t.Fatalf("version conflict error = %s", conflict)
	}
	workflowCall(t, ctxB, updateReport, map[string]any{
		"case_id": caseID, "expected_version": 1, "report": "cross task",
	}, true)
	report2 := workflowCall(t, ctxA, updateReport, map[string]any{
		"case_id": caseID, "expected_version": 1, "report": "## 统一报告 v2",
		"status": "completed", "operator": "reporter", "reason": "复核更新",
	}, false)
	if err := json.Unmarshal([]byte(report2), &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != 2 || report.Status != db.FindingCaseReportCompleted || report.Report != "## 统一报告 v2" {
		t.Fatalf("report v2 = %s", report2)
	}
	review := workflowCall(t, ctxA, completeReview, map[string]any{
		"case_id": caseID, "status": "completed", "conclusion": "复核结论摘要",
		"operator": "reporter", "reason": "人工复核",
	}, false)
	var reviewReport db.FindingCaseReport
	toolResultJSON(t, review, &reviewReport)
	if reviewReport.Version != 3 || reviewReport.Status != db.FindingCaseReportCompleted ||
		reviewReport.Conclusion != "复核结论摘要" || reviewReport.Report != "## 统一报告 v2" {
		t.Fatalf("review result = %s", review)
	}
	workflowCall(t, ctxB, completeReview, map[string]any{"case_id": caseID, "status": "completed"}, true)
	a2Final, _ := s.m.pg.GetFinding(a2.FindingID)
	if a2Final == nil || a2Final.Status != "confirmed" || a2Final.Report != "A2 original report" ||
		!strings.Contains(a2Final.Evidence, "SECRET_EVIDENCE_MARKER") {
		t.Fatalf("review/report changed original finding: %+v", a2Final)
	}

	rows, err := s.m.pg.Query(`SELECT summary, COALESCE(metadata::text,'') FROM activity
WHERE exploration_id=$1 AND kind='finding_case' ORDER BY id`, expA)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	auditCount := 0
	actions := map[string]bool{}
	for rows.Next() {
		var summary, meta string
		if err := rows.Scan(&summary, &meta); err != nil {
			t.Fatal(err)
		}
		auditCount++
		if strings.Contains(summary, "SECRET_EVIDENCE_MARKER") || strings.Contains(meta, "SECRET_EVIDENCE_MARKER") {
			t.Fatalf("audit leaked evidence: %s / %s", summary, meta)
		}
		for _, action := range []string{"remove", "merge", "report_update", "review"} {
			if strings.Contains(meta, `"action": "`+action+`"`) {
				actions[action] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if auditCount < 4 || !actions["remove"] || !actions["merge"] || !actions["report_update"] || !actions["review"] {
		t.Fatalf("audit rows=%d actions=%v", auditCount, actions)
	}
}
