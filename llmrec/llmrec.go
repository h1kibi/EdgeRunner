// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type taskIDContextKey struct{}
type workerContextKey struct{}

// ErrStreamIdle identifies a cancellation caused by the stream idle watchdog.
// The task runtime wraps it in context.CancelCause so this recorder attributes
// the attempt to the idle guard even when the provider only returns
// context.Canceled or stops iterating without an error.
var ErrStreamIdle = errors.New("stream idle")

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner     llm.Provider
	pg        *db.DB
	usageSink func(*db.LLMUsage) error
	model     string // model name (from config, not in CompletionRequest)
	prof      string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort 是配置级思考参数(思考开关 / 思考强度)。它们在
	// norma 的 buildBody() 里从 provider 配置注入真正的 HTTP body,不出现在
	// CompletionRequest 上,故 Recorder 需在此单独带一份,序列化时写进录制。
	thinkingType    string
	reasoningEffort string
	enabled         func() bool // reports whether recording is currently on; nil = always record
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool) *Recorder {
	recorder := &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
	if pg != nil {
		recorder.usageSink = pg.InsertLLMUsage
	}
	return recorder
}

// parseSession extracts task id and worker role from session strings like
// "exp1-worker-i3" → ("1", "worker") or "exp2-planner" → ("2", "planner").
func parseSession(s string) (taskID, worker string) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	return taskID, worker
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the norma
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		taskID = parsedID
	}

	// Privacy scrub happens before anything leaves the process and is independent
	// of the recording toggle. A failure records the same lightweight metering row
	// as any other pre-provider failure, but no body: the refused request is
	// exactly the one whose raw content must not be persisted.
	redactedReq, redactErr := redactRequest(req)
	if redactErr != nil {
		return func(yield func(llm.StreamEvent, error) bool) {
			r.recordUsage(taskID, expID, worker, llm.Usage{}, int(time.Since(start).Milliseconds()), nil, nil, nil, 0, llmErrorCode(redactErr), "error")
			yield(llm.StreamEvent{}, redactErr)
		}
	}
	req = redactedReq

	// Attach a Capture so the HTTP transport can report the response-header
	// arrival for the always-on gateway-queue metric. Body capture (request
	// serialization plus wire teeing) stays gated by the recording toggle: the
	// normalized view below cannot reconstruct those bytes (tool schemas are
	// dropped, tool_use blocks never reach this layer, and the SSE framing is
	// already decoded). See capture.go.
	reqBody := ""
	var capt *Capture
	ctx, capt = newCapture(ctx, recordBodies)
	if recordBodies {
		reqBody = r.serializeRequest(req)
	}

	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			textBuf           strings.Builder
			thinkingBuf       strings.Builder
			usage             llm.Usage
			stopReason        string
			firstStreamEvent  time.Time
			firstContentEvent time.Time
			waitStarted       time.Time
			maxIdle           time.Duration
		)

		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			cause := context.Cause(ctx)
			idle := errors.Is(cause, ErrStreamIdle)
			if idle {
				err = cause
			} else if err == nil {
				err = ctx.Err()
			}
			status := "ok"
			if err != nil {
				status = "error"
			}
			now := time.Now()
			// The final wait has no subsequent event to close the interval.
			if idle && !waitStarted.IsZero() {
				maxIdle = max(maxIdle, now.Sub(waitStarted))
			}
			latencyMs := int(now.Sub(start).Milliseconds())
			var firstContentMs *int
			if !firstContentEvent.IsZero() {
				ms := int(firstContentEvent.Sub(start).Milliseconds())
				firstContentMs = &ms
			}
			var firstEventMs *int
			if !firstStreamEvent.IsZero() {
				ms := int(firstStreamEvent.Sub(start).Milliseconds())
				firstEventMs = &ms
			}
			var gatewayQueueMs *int
			if headerAt := capt.FirstHeaderAt(); !headerAt.IsZero() {
				ms := int(headerAt.Sub(start).Milliseconds())
				gatewayQueueMs = &ms
			}
			// Lightweight metering row — always written.
			r.recordUsage(taskID, expID, worker, usage, latencyMs, gatewayQueueMs, firstEventMs, firstContentMs, int(maxIdle.Milliseconds()), llmErrorCode(err), status)
			// Heavy trace row — only when body recording is on.
			if recordBodies {
				r.record(req, session, taskID, worker, reqBody, capt, start, textBuf.String(), thinkingBuf.String(), usage, stopReason, err)
			}
		}
		defer finish(nil)

		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				finish(err)
				yield(ev, err)
				return
			}
			now := time.Now()
			if !waitStarted.IsZero() {
				maxIdle = max(maxIdle, now.Sub(waitStarted))
			}
			if firstStreamEvent.IsZero() {
				firstStreamEvent = now
			}
			if firstContentEvent.IsZero() && isContentStreamEvent(ev.Type) {
				firstContentEvent = now
			}
			// Always track usage (cheap); accumulate text/thinking only for bodies.
			// Anthropic (and the other providers) split token usage across events:
			// message_start carries ONLY the input side (input + cache), message_delta
			// ONLY the output. They must be FOLDED with Add — overwriting on delta
			// would zero out the input already counted at start (mirrors the SDK's own
			// llm.Accumulator; see norma/llm/accumulate.go).
			switch ev.Type {
			case llm.SETextDelta:
				if recordBodies {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if recordBodies {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
				}
				usage.Add(ev.Usage)
			}
			if !yield(ev, nil) {
				return
			}
			waitStarted = time.Now()
		}
	}
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}

	redactedReq, redactErr := redactRequest(req)
	if redactErr != nil {
		r.recordUsage(taskID, expID, worker, llm.Usage{}, int(time.Since(start).Milliseconds()), nil, nil, nil, 0, llmErrorCode(redactErr), "error")
		return llm.Message{}, "", llm.Usage{}, redactErr
	}
	req = redactedReq

	reqBody := ""
	var capt *Capture
	ctx, capt = newCapture(ctx, recordBodies)
	if recordBodies {
		reqBody = r.serializeRequest(req)
	}

	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	status := "ok"
	if err != nil {
		status = "error"
	}
	latencyMs := int(time.Since(start).Milliseconds())
	var gatewayQueueMs *int
	if headerAt := capt.FirstHeaderAt(); !headerAt.IsZero() {
		ms := int(headerAt.Sub(start).Milliseconds())
		gatewayQueueMs = &ms
	}
	r.recordUsage(taskID, expID, worker, usage, latencyMs, gatewayQueueMs, nil, nil, 0, llmErrorCode(err), status)
	if recordBodies {
		r.record(req, session, taskID, worker, reqBody, capt, start, msg.Text(), thinkingText(msg), usage, stopReason, err)
	}
	return msg, stopReason, usage, err
}

// isContentStreamEvent 判断事件是否开始产生模型内容，而非只携带用量或停止元数据。
func isContentStreamEvent(event llm.StreamEventType) bool {
	switch event {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolUseStart, llm.SEToolInputJSON, llm.SEToolUseSignature:
		return true
	default:
		return false
	}
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// llmErrorCode classifies a provider/transport failure into a stable, secret-free
// code. It is deliberately conservative: an unrecognized error is "error", not
// the raw provider message.
func llmErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrStreamIdle) {
		return "stream_idle"
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{"400", "401", "403", "404", "408", "409", "413", "422", "429", "500", "502", "503", "504"} {
		if strings.Contains(s, "status "+code) {
			return "http_" + code
		}
	}
	switch {
	case strings.Contains(s, "overloaded"):
		return "provider_overloaded"
	case strings.Contains(s, "rate limit") || strings.Contains(s, "too many requests"):
		return "rate_limit"
	case strings.Contains(s, "context length") || strings.Contains(s, "context_length") || strings.Contains(s, "too long"):
		return "context_length"
	case strings.Contains(s, "stream idle"):
		return "stream_idle"
	case strings.Contains(s, "deadline exceeded") || strings.Contains(s, "timeout"):
		return "timeout"
	case strings.Contains(s, "connection reset") || strings.Contains(s, "unexpected eof") || strings.Contains(s, "broken pipe"):
		return "transport"
	default:
		return "error"
	}
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering.
func (r *Recorder) recordUsage(taskID string, expID int64, worker string, usage llm.Usage, latencyMs int, gatewayQueueMs, firstEventMs, firstContentMs *int, maxIdleMs int, errorCode, status string) {
	if r.usageSink == nil {
		return
	}
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	err := r.usageSink(&db.LLMUsage{
		TaskID:         taskID,
		ExplorationID:  expID,
		Worker:         worker,
		Model:          r.model,
		ProfileName:    r.prof,
		LatencyMs:      latencyMs,
		GatewayQueueMs: gatewayQueueMs,
		FirstEventMs:   firstEventMs,
		FirstContentMs: firstContentMs,
		MaxIdleMs:      maxIdleMs,
		ErrorCode:      errorCode,
		InputTokens:    usage.InputTokens,
		OutputTokens:   usage.OutputTokens,
		CacheRead:      usage.CacheReadTokens,
		CacheWrite:     usage.CacheWriteTokens,
		Status:         status,
	})
	if err != nil {
		log.Printf("[llmusage] insert: %v", err)
	}
}

// record persists one LLM call to PostgreSQL before the provider stream returns.
// Keeping the write inside the owning task operation means task deletion can
// drain calls and then remove records without a late async insert recreating one.
func (r *Recorder) record(req llm.CompletionRequest, session, taskID, worker, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	latency := int(time.Since(start).Milliseconds())
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}

	// Build response body JSON.
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	respBody, _ := json.Marshal(resp)

	// Diagnostic bodies follow the same secret policy as the outbound request and
	// historical activities. RedactSecrets returns the input unchanged when no
	// redactor is registered or no secret is present.
	reqBody = intercept.RedactSecrets(reqBody)
	respBodyText := intercept.RedactSecrets(string(respBody))
	rawRequest := intercept.RedactSecrets(capt.RawRequest())
	rawResponse := intercept.RedactSecrets(capt.RawResponse())

	model := ""
	if len(req.System) > 0 {
		// model is not in CompletionRequest; use the configured model name
	}
	model = r.model

	rec := &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  reqBody,
		ResponseBody: respBodyText,
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out).
		RawRequest:  rawRequest,
		RawResponse: rawResponse,
	}

	if err := r.pg.InsertLLMRecord(rec); err != nil {
		log.Printf("[llmrec] insert: %v", err)
	}
}

// serializeRequest builds a JSON representation of the completion request.
func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system":     req.System,
		"messages":   req.Messages,
		"max_tokens": req.MaxTokens,
	}
	// 记录本次调用实际发出的思考参数。type 采用「有效值」：每请求覆盖 req.Thinking
	// 优先于配置级 thinkingType(与 norma buildBody 的判定一致，如 compaction 摘要会
	// 强制 disabled)；effort 无每请求覆盖，直接取配置值。两者皆空则不写 thinking 字段。
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}
