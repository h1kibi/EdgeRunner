package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := intercept.RedactSecrets(strings.TrimSpace(tbuf.String()))
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(resultActivity(sum, detail, false, lastUsage))
				return finalText, reason, ctx.Err()
			}
			message := intercept.RedactSecrets(err.Error())
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: firstLine("执行出错: "+message, 400), Detail: message}, lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input))
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := intercept.RedactSecrets(blocksText(ev.ToolResult.Content))
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			activity := db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out}
			if ev.ToolResult.IsError {
				if meta, err := json.Marshal(map[string]any{"error_kind": classifyToolError(out)}); err == nil {
					activity.Metadata = meta
				}
			}
			rec(activity)
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				rec(resultActivity(sum, detail, ev.Terminal.Err != nil, &u))
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

// resultActivity redacts the complete terminal text before the preview is
// truncated. Summary and detail usually share one source string, which is
// scrubbed once in that case.
func resultActivity(summary, detail string, isError bool, usage *llm.Usage) db.Activity {
	same := summary == detail
	detail = intercept.RedactSecrets(detail)
	if same {
		summary = detail
	} else {
		summary = intercept.RedactSecrets(summary)
	}
	return activityWithUsage(db.Activity{
		Kind: "result", IsError: isError,
		Summary: firstLine(summary, 400), Detail: detail,
	}, usage)
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// policyDenialMarkers are the one-line refusals that mean EdgeRunner stopped the
// call, so the target was never reached. They are matched case-insensitively
// against the whole rendered result:
//   - "artex 平台管控" — guard.systemBlockMessage, the prefix of every PreToolUse
//     block (intercept rules, read-only mode, ProgramProfile allowlist/approval,
//     business-health pause, emergency stop, cancellation);
//   - "出站检查" — the egress guard's refusal as every tool prefixes it
//     ("出站检查拒绝：…", "目标未通过出站检查…");
//   - "programprofile", "只读模式", "业务健康存在未复核异常", "未配置审批通道",
//     "紧急停止" — the same gates stated in the reason text, and "ProgramProfile"
//     as older summaries recorded it.
//
// "业务健康" alone is deliberately not a marker: business_health reports its own
// ledger failures, and those are tool errors, not policy refusals.
var policyDenialMarkers = []string{
	"平台管控",
	"出站检查",
	"programprofile",
	"只读模式",
	"业务健康存在未复核异常",
	"未配置审批通道",
	"紧急停止",
}

// classifyToolError assigns one vocabulary kind (db.ToolError*) to a failed tool
// result so the health endpoint can separate target denial, missing permission,
// reachability, parameter mistakes, platform refusals and tool defects instead
// of treating every error as target resistance.
//
// Branch order: a platform refusal first (that call never reached the target, so
// no status or body evidence can override it), then the structured HTTP status
// when the result carries http_request's own "HTTP <code>" line, then text
// fallback. The status wins over body text so a page whose body merely mentions
// "403" or "timeout" is not reclassified; a status not listed there is unknown
// rather than body-derived. The caller (captureRunSession) only receives the
// rendered tool result, not a status field, and the brief forbids changing tool
// return shapes to expose one, so the status line is the structured source.
func classifyToolError(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	for _, marker := range policyDenialMarkers {
		if strings.Contains(lower, marker) {
			return db.ToolErrorPolicyDenied
		}
	}
	if code := toolResultHTTPStatus(text); code != 0 {
		switch {
		case code == 401:
			return db.ToolErrorAuthRejected
		case code == 403:
			return db.ToolErrorPermissionDenied
		case code == 404:
			return db.ToolErrorNotFound
		case code == 429:
			return db.ToolErrorTargetDenied
		case code >= 500 && code <= 599:
			return db.ToolErrorDefect
		default:
			return db.ToolErrorUnknown
		}
	}
	switch {
	case lower == "":
		return db.ToolErrorUnknown
	case strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "timed out"):
		return db.ToolErrorTimeout
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "i/o timeout"):
		return db.ToolErrorTransport
	case strings.Contains(lower, "invalid json") || strings.Contains(lower, "参数不是合法") ||
		strings.Contains(lower, "不是合法 json") ||
		strings.Contains(lower, "bad json") || strings.Contains(lower, "缺少必填") ||
		strings.Contains(lower, "invalid argument") || strings.Contains(lower, "必须为"):
		return db.ToolErrorParameter
	case strings.Contains(lower, "404") || strings.Contains(lower, "not found"):
		return db.ToolErrorNotFound
	case strings.Contains(lower, "401") || strings.Contains(lower, "unauthorized"):
		return db.ToolErrorAuthRejected
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "forbidden") ||
		strings.Contains(lower, "403"):
		return db.ToolErrorPermissionDenied
	case strings.Contains(lower, "429") || strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "rate limit"):
		return db.ToolErrorTargetDenied
	case strings.Contains(lower, "panic") || strings.Contains(lower, "nil pointer") ||
		strings.Contains(lower, "工具缺陷") || strings.Contains(lower, "tool defect") ||
		strings.Contains(lower, "internal error"):
		return db.ToolErrorDefect
	default:
		return db.ToolErrorUnknown
	}
}

// toolResultHTTPStatus reads the status line http_request writes as its first
// line ("HTTP <code> <text>"). A result without that line has no structured
// status and gets text classification instead.
func toolResultHTTPStatus(text string) int {
	line, _, _ := strings.Cut(text, "\n")
	line = strings.TrimSpace(line)
	const prefix = "HTTP "
	if !strings.HasPrefix(line, prefix) || len(line) < len(prefix)+3 {
		return 0
	}
	code, err := strconv.Atoi(line[len(prefix) : len(prefix)+3])
	if err != nil || code < 100 || code > 599 {
		return 0
	}
	return code
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
