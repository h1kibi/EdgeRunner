package server

import (
	"errors"
	"net/http"
	"strconv"
)

const maxAuthorizedCIDRsBody = 64 << 10

func (s *Server) taskAuthorizedCIDRs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cidrs, err := s.m.PG().ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]string, 0, len(cidrs))
	for _, network := range cidrs {
		out = append(out, network.String())
	}
	writeJSON(w, http.StatusOK, map[string]any{"cidrs": out})
}

func (s *Server) setTaskAuthorizedCIDRs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthorizedCIDRsBody)
	var request struct {
		CIDRs []string `json:"cidrs"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if err := s.m.PG().SetTaskAuthorizedCIDRs(taskID, request.CIDRs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.m.refreshTaskPivotPolicy(taskID)
	cidrs, err := s.m.PG().ListTaskAuthorizedCIDRs(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]string, 0, len(cidrs))
	for _, network := range cidrs {
		out = append(out, network.String())
	}
	writeJSON(w, http.StatusOK, map[string]any{"cidrs": out})
}
