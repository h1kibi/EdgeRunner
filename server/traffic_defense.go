package server

import (
	"context"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

// trafficDefenseHook bridges the recording proxy to the task WAF/pace tracker.
// It covers requests made by Bash curl and other clients that do not go through
// http_request's own defense wrapper. http_request marks its requests as managed
// so the same request is not observed twice.
type trafficDefenseHook struct {
	m     *Manager
	proxy string
}

func (h *trafficDefenseHook) BeforeRequest(ctx context.Context, taskID, intentID int64, req *http.Request) func() {
	if h == nil || h.m == nil || h.m.serviceDefenses == nil || req == nil || req.URL == nil || taskID <= 0 {
		return func() {}
	}
	cfg := agent.HTTPRequestConfig{
		TaskID:   taskID,
		IntentID: intentID,
		Proxy:    traffic.ProxyURLWithTag(h.proxy, taskID, intentID),
	}
	defense, _ := h.m.serviceDefenses.Preflight(ctx, cfg, req.URL, "", "", false)
	return h.m.serviceDefenses.Acquire(ctx, taskID, agent.ServiceTargetKey(req.URL), defense)
}

func (h *trafficDefenseHook) AfterResponse(ctx context.Context, taskID, intentID int64, req *http.Request, status int, header http.Header, body []byte) {
	if h == nil || h.m == nil || h.m.serviceDefenses == nil || req == nil || req.URL == nil || taskID <= 0 {
		return
	}
	h.m.serviceDefenses.ObserveResponse(ctx, taskID, intentID, req.URL, status, header, body)
}

func (h *trafficDefenseHook) RequestFailed(ctx context.Context, taskID, intentID int64, req *http.Request, err error) {
	if h == nil || h.m == nil || h.m.serviceDefenses == nil || req == nil || req.URL == nil || taskID <= 0 {
		return
	}
	h.m.serviceDefenses.ObserveError(ctx, taskID, intentID, req.URL, err)
}
