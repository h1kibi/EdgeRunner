package server

import (
	"encoding/json"
	"net/http"
	"strconv"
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

func (s *Server) addFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	caseID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || caseID <= 0 {
		writeErr(w, 400, "case id 无效")
		return
	}
	var body struct {
		FindingID json.Number `json:"finding_id"`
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
	if err := s.m.pg.AddFindingToCase(caseID, findingID); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"case_id": caseID, "finding_id": findingID})
}

// removeFindingCaseMember detaches the finding from the case. The finding row,
// traffic bindings, snapshots and reproduction are deliberately untouched.
func (s *Server) removeFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconv.ParseInt(r.PathValue("findingID"), 10, 64)
	if err != nil || findingID <= 0 {
		writeErr(w, 400, "finding id 无效")
		return
	}
	if err := s.m.pg.RemoveFindingFromCase(findingID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"finding_id": findingID, "detached": true})
}
