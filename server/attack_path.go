package server

import (
	"net/http"
	"strconv"
)

// attackPath returns the task-scoped control-plane graph. Unknown tasks yield
// an empty graph; malformed task ids are rejected before touching the database.
func (s *Server) attackPath(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.URL.Query().Get("task"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "task 必须为正整数")
		return
	}
	graph, err := s.m.pg.AttackPath(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, graph)
}
