package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// listFindingCases returns root-cause groups for one task. Members keep their
// own evidence and reproduction; this endpoint is read-only aggregation.
func (s *Server) listFindingCases(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task 必须为正整数")
		return
	}
	cases, err := s.m.pg.ListFindingCases(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": cases})
}

// getFindingCase returns one root-cause case with its members and the current
// unified report summary. context_task, when provided, must be allowed to read
// findings owned by the case's task.
func (s *Server) getFindingCase(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathInt(r, "id")
	if !ok || caseID <= 0 {
		writeErr(w, 400, "case id 无效")
		return
	}
	c, err := s.m.pg.GetFindingCase(caseID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "根因组不存在")
		return
	}
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		taskID := c.TaskID
		if _, _, allowed := findingProvenanceInTask(contextTask, &taskID); !allowed {
			writeErr(w, 404, "finding case not available in task context")
			return
		}
	}
	writeJSON(w, 200, c)
}

func (s *Server) addFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	caseID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || caseID <= 0 {
		writeErr(w, 400, "case id 无效")
		return
	}
	var body struct {
		FindingID json.Number `json:"finding_id"`
		Operator  string      `json:"operator"`
		Reason    string      `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON")
		return
	}
	findingID, err := body.FindingID.Int64()
	if err != nil || findingID <= 0 {
		writeErr(w, 400, "finding_id 必须为正整数")
		return
	}
	operator := strings.TrimSpace(body.Operator)
	if operator == "" {
		operator = "console"
	}
	if err := s.m.pg.AddFindingToCase(caseID, findingID, operator, body.Reason); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"case_id": caseID, "finding_id": findingID,
		"operator": operator, "case_merge_blocked": false,
	})
}

// removeFindingCaseMember detaches the finding from the case. The finding row,
// traffic bindings, snapshots and reproduction are deliberately untouched.
// Body is optional: {operator, reason} defaults to console/empty.
func (s *Server) removeFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconv.ParseInt(r.PathValue("findingID"), 10, 64)
	if err != nil || findingID <= 0 {
		writeErr(w, 400, "finding id 无效")
		return
	}
	var body struct {
		Operator string `json:"operator"`
		Reason   string `json:"reason"`
	}
	if _, err := decodeOptionalCaseJSON(w, r, &body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON")
		return
	}
	operator := strings.TrimSpace(body.Operator)
	if operator == "" {
		operator = "console"
	}
	if err := s.m.pg.RemoveFindingFromCase(findingID, operator, body.Reason); err != nil {
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			writeErr(w, 404, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{
		"finding_id": findingID, "detached": true,
		"operator": operator, "case_merge_blocked": true,
	})
}

func decodeOptionalCaseJSON(w http.ResponseWriter, r *http.Request, v any) (bool, error) {
	if r.Body == nil {
		return false, nil
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// updateFindingCaseReport writes the unified case report with optimistic version
// checking. A stale expected_version returns 409 and leaves the report unchanged.
func (s *Server) updateFindingCaseReport(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathInt(r, "id")
	if !ok || caseID <= 0 {
		writeErr(w, 400, "case id 无效")
		return
	}
	var body struct {
		ExpectedVersion *int64  `json:"expected_version"`
		Report          *string `json:"report"`
		Status          string  `json:"status"`
		Conclusion      *string `json:"conclusion"`
		Operator        string  `json:"operator"`
		Reason          string  `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON")
		return
	}
	if body.ExpectedVersion == nil || *body.ExpectedVersion < 0 {
		writeErr(w, 400, "expected_version 必填且不能为负数")
		return
	}
	body.Status = strings.TrimSpace(body.Status)
	if body.Status != "" && !db.ValidFindingCaseReportStatus(body.Status) {
		writeErr(w, 400, "status 只能是 draft、in_review 或 completed")
		return
	}
	if body.Report == nil && body.Status == "" && body.Conclusion == nil {
		writeErr(w, 400, "至少提供 report、status 或 conclusion")
		return
	}
	operator := strings.TrimSpace(body.Operator)
	if operator == "" {
		operator = "console"
	}
	updated, err := s.m.pg.UpdateFindingCaseReport(caseID, db.FindingCaseReportUpdate{
		ExpectedVersion: *body.ExpectedVersion,
		Report:          body.Report,
		Status:          body.Status,
		Conclusion:      body.Conclusion,
		Operator:        operator,
		Reason:          strings.TrimSpace(body.Reason),
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingCaseNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrFindingCaseReportConflict):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, updated)
}

// completeFindingCaseReview records the case review status and conclusion summary
// without changing any member finding status, report or evidence.
func (s *Server) completeFindingCaseReview(w http.ResponseWriter, r *http.Request) {
	caseID, ok := pathInt(r, "id")
	if !ok || caseID <= 0 {
		writeErr(w, 400, "case id 无效")
		return
	}
	var body struct {
		Status        string `json:"status"`
		Conclusion    string `json:"conclusion"`
		ReviewSummary string `json:"review_summary"`
		Operator      string `json:"operator"`
		Reason        string `json:"reason"`
	}
	if _, err := decodeOptionalCaseJSON(w, r, &body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON")
		return
	}
	status := strings.TrimSpace(body.Status)
	if status == "" {
		status = db.FindingCaseReportCompleted
	}
	if !db.ValidFindingCaseReportStatus(status) {
		writeErr(w, 400, "status 只能是 draft、in_review 或 completed")
		return
	}
	conclusion := strings.TrimSpace(body.Conclusion)
	if conclusion == "" {
		conclusion = strings.TrimSpace(body.ReviewSummary)
	}
	operator := strings.TrimSpace(body.Operator)
	if operator == "" {
		operator = "console"
	}
	updated, err := s.m.pg.UpdateFindingCaseReview(caseID, db.FindingCaseReviewUpdate{
		Status:     status,
		Conclusion: conclusion,
		Operator:   operator,
		Reason:     strings.TrimSpace(body.Reason),
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrFindingCaseNotFound):
			writeErr(w, 404, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, updated)
}
