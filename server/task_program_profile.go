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

const maxProgramProfileBody = 64 << 10

type taskProgramProfileResponse struct {
	ProgramProfile db.ProgramProfile                `json:"program_profile"`
	Enforcement    map[string]db.ProgramEnforcement `json:"enforcement"`
	ReadOnly       bool                             `json:"read_only"`
	ReadOnlyReason string                           `json:"read_only_reason,omitempty"`
	LastChange     *db.TaskPolicyChange             `json:"last_change"`
}

func (s *Server) taskProgramProfile(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	change, err := s.m.PG().LatestTaskPolicyChange(taskID, "program_profile")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	snap := t.lifecycleSnapshot()
	writeJSON(w, http.StatusOK, taskProgramProfileResponse{
		ProgramProfile: snap.ProgramProfile,
		Enforcement:    snap.ProgramProfile.Enforcement(),
		ReadOnly:       snap.ReadOnly,
		ReadOnlyReason: snap.ReadOnlyReason,
		LastChange:     change,
	})
}

func (s *Server) setTaskProgramProfile(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxProgramProfileBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	var request struct {
		Profile  *db.ProgramProfile `json:"profile"`
		Operator string             `json:"operator"`
		Reason   string             `json:"reason"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.Profile == nil {
		writeErr(w, http.StatusBadRequest, "缺少 profile")
		return
	}
	if strings.TrimSpace(request.Reason) == "" {
		writeErr(w, http.StatusBadRequest, "变更任务执行策略必须填写 reason")
		return
	}
	task, err := s.m.UpdateTaskProgramProfile(t.ID, *request.Profile, auditOperator(r, request.Operator), request.Reason)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	change, err := s.m.PG().LatestTaskPolicyChange(taskID, "program_profile")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	snap := task.lifecycleSnapshot()
	writeJSON(w, http.StatusOK, taskProgramProfileResponse{
		ProgramProfile: snap.ProgramProfile,
		Enforcement:    snap.ProgramProfile.Enforcement(),
		ReadOnly:       snap.ReadOnly,
		ReadOnlyReason: snap.ReadOnlyReason,
		LastChange:     change,
	})
}
