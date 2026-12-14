package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	maxChannelBody     = 64 << 10
	maxPolicyChangeLog = 200
)

type taskChannelSummaryDTO struct {
	Total                int `json:"total"`
	Active               int `json:"active"`
	Verified             int `json:"verified"`
	CapabilityUnverified int `json:"capability_unverified"`
	Expired              int `json:"expired"`
	Closed               int `json:"closed"`
	CleanupRequired      int `json:"cleanup_required"`
	Cleaned              int `json:"cleaned"`
}

type taskChannelsResponse struct {
	Summary taskChannelSummaryDTO `json:"summary"`
	Items   []db.TaskChannel      `json:"items"`
	Total   int                   `json:"total"`
}

type taskCleanupResponse struct {
	Cleanup           []taskCleanupItem `json:"cleanup"`
	CleanupIncomplete bool              `json:"cleanup_incomplete"`
	CleanupError      string            `json:"cleanup_error,omitempty"`
}

// taskCleanup returns the current cleanup inventory for a task. The emergency
// stop response is otherwise the only place that carries this list, so a page
// reload would lose both the checklist and its incomplete warning.
func (s *Server) taskCleanup(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var local []taskCleanupItem
	if t.lifecycleSnapshot().EmergencyStopped {
		local = s.localCleanupSnapshot(t)
	}
	items, err := s.taskCleanupInventory(t)
	items = mergeCleanupInventory(local, items)
	if items == nil {
		items = []taskCleanupItem{}
	}
	out := taskCleanupResponse{Cleanup: items}
	if err != nil {
		out.CleanupIncomplete = true
		out.CleanupError = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

func taskChannelSummaryDTOFrom(summary db.TaskChannelSummary) taskChannelSummaryDTO {
	return taskChannelSummaryDTO{
		Total: summary.Total, Active: summary.Active, Verified: summary.Verified,
		CapabilityUnverified: summary.CapabilityUnverified, Expired: summary.Expired,
		Closed: summary.Closed, CleanupRequired: summary.CleanupRequired, Cleaned: summary.Cleaned,
	}
}

// taskChannels lists the task's cleanup inventory. Cleanup-required rows are
// target-side resources the operator must confirm gone; a local pivot/closed
// listener does not become "cleaned" automatically.
func (s *Server) taskChannels(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	limit, offset, err := channelPageParams(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	summary, err := s.m.PG().SummarizeTaskChannels(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	items, err := s.m.PG().ListTaskChannelsPage(taskID, limit, offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, taskChannelsResponse{
		Summary: taskChannelSummaryDTOFrom(summary),
		Items:   items,
		Total:   summary.Total,
	})
}

func channelPageParams(r *http.Request) (int, int, error) {
	limit, offset := 100, 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 {
			return 0, 0, errors.New("limit 必须是正整数")
		}
		limit = value
	}
	if limit > 500 {
		limit = 500
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			return 0, 0, errors.New("offset 必须是非负整数")
		}
		offset = value
	}
	return limit, offset, nil
}

type taskChannelWriteRequest struct {
	Kind                 string   `json:"kind"`
	Name                 string   `json:"name"`
	State                string   `json:"state"`
	Location             string   `json:"location"`
	ExpiresAt            string   `json:"expires_at"`
	Capabilities         []string `json:"capabilities"`
	CleanupRequired      bool     `json:"cleanup_required"`
	CleanupNote          string   `json:"cleanup_note"`
	Owner                string   `json:"owner"`
	CleanupBlockedReason string   `json:"cleanup_blocked_reason"`
	Operator             string   `json:"operator"`
	Reason               string   `json:"reason"`
}

func (s *Server) upsertTaskChannel(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	body, err := readChannelBody(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req taskChannelWriteRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeErr(w, http.StatusBadRequest, "变更清理台账必须填写 reason")
		return
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		state = "active"
	}
	var expires *time.Time
	if raw := strings.TrimSpace(req.ExpiresAt); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "expires_at 必须使用 RFC3339")
			return
		}
		expires = &parsed
	}
	channel, change, err := s.m.PG().UpsertTaskChannelWithAudit(db.TaskChannel{
		TaskID: taskID, Kind: req.Kind, Name: req.Name, State: state,
		Location: req.Location, ExpiresAt: expires, Capabilities: req.Capabilities,
		CleanupRequired: req.CleanupRequired, CleanupNote: req.CleanupNote,
		Owner: req.Owner, CleanupBlockedReason: req.CleanupBlockedReason,
	}, auditOperator(r, req.Operator), req.Reason)
	if errors.Is(err, db.ErrTaskChannelExists) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": channel, "change": change})
}

type taskChannelStateRequest struct {
	Kind                 string `json:"kind"`
	Name                 string `json:"name"`
	State                string `json:"state"`
	Note                 string `json:"note"`
	Owner                string `json:"owner"`
	CleanupBlockedReason string `json:"cleanup_blocked_reason"`
	Operator             string `json:"operator"`
	Reason               string `json:"reason"`
}

func (s *Server) setTaskChannelState(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	body, err := readChannelBody(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req taskChannelStateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeErr(w, http.StatusBadRequest, "变更清理台账必须填写 reason")
		return
	}
	channel, change, err := s.m.PG().SetTaskChannelCleanupWithAudit(taskID, req.Kind, req.Name, req.State, req.Note,
		req.Owner, req.CleanupBlockedReason, auditOperator(r, req.Operator), req.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "清理台账条目不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channel": channel, "change": change})
}

func readChannelBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxChannelBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, errors.New("请求正文过大")
		}
		return nil, err
	}
	return body, nil
}

// taskPolicyChanges exposes the audit trail written by policy edits, emergency
// stop and cleanup confirmations. The endpoint is read-only; every mutation
// still goes through its own reason-required handler.
func (s *Server) taskPolicyChanges(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 || value > maxPolicyChangeLog {
			writeErr(w, http.StatusBadRequest, "limit 必须在 1 到 200 之间")
			return
		}
		limit = value
	}
	changes, err := s.m.PG().ListTaskPolicyChanges(taskID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes})
}
