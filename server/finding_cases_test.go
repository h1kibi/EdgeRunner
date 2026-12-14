package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingCaseViewReturnsBoundedItems(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	w := request("GET", "/api/exploration/findings/case-view?limit=1&member_limit=1", "")
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var got struct {
		Groups     []caseGroupView `json:"groups"`
		GroupTotal int             `json:"group_total"`
		Total      int             `json:"total"`
		Page       int             `json:"page"`
		PageSize   int             `json:"page_size"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total < 1 || len(got.Groups) != 1 || got.Groups[0].Count != 1 ||
		len(got.Groups[0].Items) != 1 || got.PageSize != 1 || got.Page != 1 {
		t.Fatalf("case view = %+v", got)
	}
	if got.GroupTotal < 1 {
		t.Fatalf("group_total=%d", got.GroupTotal)
	}
}

func TestFindingCasesGroupAndDetachWithoutDeletingEvidence(t *testing.T) {
	s, first, request := trafficEvidenceServer(t)
	firstRow, err := s.m.pg.GetFinding(first.FindingID)
	if err != nil || firstRow == nil || firstRow.TaskID == nil {
		t.Fatalf("first finding task: %+v err=%v", firstRow, err)
	}
	taskID := *firstRow.TaskID
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		t.Fatalf("task: %+v err=%v", task, err)
	}
	mk := func(summary string) *db.RecordedFinding {
		rec, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
			TaskID: taskID, ExplorationID: task.ExplorationID,
			VulnClass: "IDOR", Name: "order read", Severity: "high", Summary: summary,
			Reproduction: &db.Reproduction{EntryPoint: "GET /api/orders?user_id=2", Steps: []db.ReproductionStep{{Request: "GET /api/orders?user_id=2", Expected: "other order"}}},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	// The fixture's first finding has no reproduction; make two same-root findings.
	a := mk("普通用户读取他人订单 A")
	b := mk("普通用户读取他人订单 B")
	if a.CaseID == 0 || a.CaseID != b.CaseID {
		t.Fatalf("same root cause not grouped: a=%d b=%d", a.CaseID, b.CaseID)
	}
	w := request("GET", fmt.Sprintf("/api/exploration/findings/cases?task=%d", taskID), "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var got struct {
		Items []db.FindingCase `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range got.Items {
		if c.ID == a.CaseID && len(c.Findings) >= 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("case members missing: %+v", got.Items)
	}
	memberPage := request("GET", fmt.Sprintf("/api/exploration/findings?case_id=%d&page=1&limit=1", a.CaseID), "")
	if memberPage.Code != 200 {
		t.Fatal(memberPage.Code, memberPage.Body)
	}
	var page struct {
		Items []FindingDTO `json:"items"`
		Total int          `json:"total"`
	}
	if err := json.Unmarshal(memberPage.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total < 2 || len(page.Items) != 1 {
		t.Fatalf("case member page = total %d items %d", page.Total, len(page.Items))
	}
	invalid := request("GET", "/api/exploration/findings?case_id=not-a-number&limit=1", "")
	if invalid.Code != 400 {
		t.Fatalf("invalid case filter status = %d", invalid.Code)
	}
	if w := request("DELETE", fmt.Sprintf("/api/exploration/findings/cases/%d/members/%d", a.CaseID, b.FindingID), ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	after, err := s.m.pg.GetFinding(b.FindingID)
	if err != nil || after == nil || after.CaseID != nil {
		t.Fatalf("finding/evidence lost or still attached: %+v err=%v", after, err)
	}
	if after.Summary == "" {
		t.Fatal("summary/evidence was cleared by detach")
	}
}
