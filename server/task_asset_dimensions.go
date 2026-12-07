package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type taskAssetDimensionsRequest struct {
	Dimensions  []string `json:"dimensions"`
	Source      string   `json:"source"`
	EvidenceRef string   `json:"evidence_ref"`
}

// updateTaskAssetDimensions replaces the explicit applicability set for one task
// asset. An empty list clears the override and falls back to asset classes.
func (s *Server) updateTaskAssetDimensions(w http.ResponseWriter, r *http.Request) {
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	assetID, ok := pathInt(r, "assetID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad asset id")
		return
	}
	taskID, err := parseTaskID(task.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 id 无效")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, cyberspaceMaxBodyBytes)
	var req taskAssetDimensionsRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	known := make(map[string]bool, len(agent.DimensionNames))
	for _, dimension := range agent.DimensionNames {
		known[dimension] = true
	}
	dimensions := make([]string, 0, len(req.Dimensions))
	for _, dimension := range req.Dimensions {
		dimension = strings.ToLower(strings.TrimSpace(dimension))
		if !known[dimension] {
			writeErr(w, http.StatusBadRequest, "未知的测试维度："+dimension)
			return
		}
		dimensions = append(dimensions, dimension)
	}
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "manual"
	}
	if source != "manual" && source != "verified" && source != "service" {
		writeErr(w, http.StatusBadRequest, "source 必须是 manual、verified 或 service")
		return
	}
	if err := s.m.Assets().ReplaceTaskAssetDimensions(r.Context(), taskID, assetID, dimensions, source, req.EvidenceRef); err != nil {
		switch {
		case errors.Is(err, db.ErrTaskAssetAssetNotFound):
			writeErr(w, http.StatusNotFound, "asset is not associated with this task")
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	task.Notify()
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":    taskID,
		"asset_id":   assetID,
		"dimensions": dimensions,
		"source":     source,
	})
}
