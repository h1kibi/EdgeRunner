package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const maxObservationReviewClearBody = 32 << 10

type observationReviewClearRequest struct {
	IDs    []int64 `json:"ids"`
	Reason string  `json:"reason"`
}

// clearObservationReviews removes review markers after an operator re-checks the
// observations. It is the explicit counterpart to the automatic marking paths;
// without it a needs_review node could never return to proof/anchor use.
func (s *Server) clearObservationReviews(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxObservationReviewClearBody))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req observationReviewClearRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求正文不是合法 JSON")
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids 不能为空")
		return
	}
	if len(req.IDs) > 500 {
		writeErr(w, http.StatusBadRequest, "一次最多清理 500 条复核标记")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeErr(w, http.StatusBadRequest, "清理复核标记必须填写原因")
		return
	}
	operator := auditOperator(r, "")
	cleared, err := t.Store.ClearNeedsReview(req.IDs, reason, operator)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	detail, err := json.Marshal(req.IDs)
	if err == nil {
		if _, appendErr := t.Store.AppendActivity(db.Activity{
			Worker: operator, Kind: "observation_review_cleared",
			Summary: reason, Detail: string(detail),
		}); appendErr != nil {
			log.Printf("[observation-review] task=%s activity write failed operator=%s cleared=%d: %v",
				t.ID, operator, cleared, appendErr)
		}
	}
	log.Printf("[observation-review] task=%s operator=%s cleared=%d reason=%s", t.ID, operator, cleared, reason)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": cleared, "ids": req.IDs})
}
