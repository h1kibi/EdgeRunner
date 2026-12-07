package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Full chain against a real PG: Recorder → norma provider → capturing transport
// → llm_records. The unit tests cover each hop; this proves the raw bodies
// actually survive all the way into the row an operator opens when debugging.
func TestRecorderPersistsRawWireBodies(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	pg := m.PG()
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_raw","usage":{"input_tokens":5,"output_tokens":1}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"probing"}}`,
		``,
		// A tool_use block: the normalized response body drops these entirely, so
		// its presence in raw_response is the whole point of the feature.
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_raw","name":"bash"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"id\"}"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := agent.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "claude-raw-test"}
	inner, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	const session = "exp999999-rawtest"
	rec := llmrec.Wrap(inner, pg, cfg.Model, "raw-test-profile", "", "", func() bool { return true })

	// Clean up whatever this test writes, whether or not it passes. Must be a
	// defer registered after `defer m.Close()` (LIFO puts it first) — a
	// t.Cleanup would run after the manager already closed the pool.
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_records WHERE session_id = $1`, session); err != nil {
			t.Logf("cleanup: %v", err)
		}
	}()

	ctx := transcript.WithSessionID(context.Background(), session)
	for _, err := range rec.Stream(ctx, llm.CompletionRequest{
		System:   []string{"system prompt"},
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentBlock{{Type: "text", Text: "go"}}}},
		Tools: []llm.ToolSchema{{
			Name:        "bash",
			Description: "run a shell command",
			InputSchema: map[string]any{"type": "object"},
		}},
		MaxTokens: 512,
	}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}

	var id int64
	if err := pg.QueryRow(`SELECT id FROM llm_records WHERE session_id=$1 ORDER BY id DESC LIMIT 1`, session).Scan(&id); err != nil {
		t.Fatalf("no record written: %v", err)
	}
	got, err := pg.GetLLMRecord(id)
	if err != nil {
		t.Fatalf("GetLLMRecord: %v", err)
	}

	if got.RawResponse != sse {
		t.Errorf("raw_response is not the wire bytes:\n got: %q\nwant: %q", got.RawResponse, sse)
	}
	// The tool call is absent from the normalized body but present in the raw one
	// — the specific gap this feature closes.
	if strings.Contains(got.ResponseBody, "toolu_raw") {
		t.Error("normalized body unexpectedly contains the tool_use block; test no longer proves the gap")
	}
	if !strings.Contains(got.RawResponse, "toolu_raw") {
		t.Error("raw_response lost the tool_use block")
	}

	var body map[string]any
	if err := json.Unmarshal([]byte(got.RawRequest), &body); err != nil {
		t.Fatalf("raw_request is not valid JSON: %v\n%s", err, got.RawRequest)
	}
	if body["model"] != "claude-raw-test" {
		t.Errorf("raw_request model=%v", body["model"])
	}
	tools, _ := body["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("raw_request tools=%v", body["tools"])
	}
	if tool, _ := tools[0].(map[string]any); tool["input_schema"] == nil {
		t.Errorf("raw_request lost the tool schema: %v", tool)
	}
	// The normalized request keeps tool names only, so the schema is unique to raw.
	if strings.Contains(got.RequestBody, "input_schema") {
		t.Error("normalized request unexpectedly carries schemas; test no longer proves the gap")
	}
}

// A streamed response that echoes a registered secret must be scrubbed before
// it reaches llm_records, in both the normalized body and the raw SSE capture,
// while ordinary response text survives.
func TestLLMRecordResponseRedactsRegisteredSecret(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	pg := m.PG()
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	const (
		secret  = "LLM-RECORD-CANARY-7c2"
		marker  = "ORDINARY-LLM-MARKER"
		session = "exp990005-redactrecord"
		taskID  = "990005"
	)
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	t.Cleanup(func() { intercept.RegisterSecretRedactor(nil) })

	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":2,"output_tokens":1}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"echo ` + secret + ` ` + marker + `"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := agent.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "synthetic-key", Model: "claude-record-redact"}
	inner, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	rec := llmrec.Wrap(inner, pg, cfg.Model, "record-redact-profile", "", "", func() bool { return true })
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_records WHERE session_id = $1`, session); err != nil {
			t.Logf("cleanup llm_records: %v", err)
		}
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1 AND model = $2`, taskID, cfg.Model); err != nil {
			t.Logf("cleanup llm_usage: %v", err)
		}
	}()

	ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), session), taskID)
	for _, err := range rec.Stream(ctx, llm.CompletionRequest{
		System:    []string{"record response redaction"},
		Messages:  []llm.Message{llm.UserText("go")},
		MaxTokens: 64,
	}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}

	var id int64
	if err := pg.QueryRow(`SELECT id FROM llm_records WHERE session_id=$1 ORDER BY id DESC LIMIT 1`, session).Scan(&id); err != nil {
		t.Fatalf("no record written: %v", err)
	}
	got, err := pg.GetLLMRecord(id)
	if err != nil {
		t.Fatalf("GetLLMRecord: %v", err)
	}
	for name, body := range map[string]string{
		"response_body": got.ResponseBody,
		"raw_response":  got.RawResponse,
	} {
		if strings.Contains(body, secret) {
			t.Fatalf("%s contains the registered secret", name)
		}
		if !strings.Contains(body, "[REDACTED]") {
			t.Fatalf("%s has no redaction marker", name)
		}
		if !strings.Contains(body, marker) {
			t.Fatalf("%s lost ordinary response text", name)
		}
	}
}

// Synthetic secret whose decoded form contains JSON-escaped characters. A raw
// byte scan of the wire body cannot find this string; only a redactor that works
// on decoded JSON values can remove it.
const redactionCanary = "synth\"sec\\ret\nkey-9f3"

const redactionSSE = `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":3,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}

event: message_stop
data: {"type":"message_stop"}

`

const redactionCompleteBody = `{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":1}}`

type redactionRequestLog struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (l *redactionRequestLog) add(body []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bodies = append(l.bodies, append([]byte(nil), body...))
}

func (l *redactionRequestLog) snapshot() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]byte, len(l.bodies))
	copy(out, l.bodies)
	return out
}

// newRedactionServer answers both wire modes from the "stream" flag in the
// request body, so Stream and Complete can share one fixture and one request.
func newRedactionServer(t *testing.T, log *redactionRequestLog) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		log.add(body)
		var probe struct {
			Stream bool `json:"stream"`
		}
		if err := json.Unmarshal(body, &probe); err != nil {
			t.Errorf("request body is not JSON: %v", err)
			return
		}
		if probe.Stream {
			w.Header().Set("content-type", "text/event-stream")
			_, _ = io.WriteString(w, redactionSSE)
			return
		}
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, redactionCompleteBody)
	}))
}

// redactionRequest replays one assistant tool_use turn. The secret appears in
// host system text, inside a tool_result's nested text, and inside the replayed
// tool_use JSON arguments; the last one also carries an integer above 2^53 that
// redaction must not round or stringify.
func redactionRequest(t *testing.T) llm.CompletionRequest {
	t.Helper()
	input, err := json.Marshal(map[string]any{
		"command": "echo " + redactionCanary,
		"big":     int64(9007199254740993),
	})
	if err != nil {
		t.Fatalf("marshal tool input: %v", err)
	}
	return llm.CompletionRequest{
		System: []string{
			"static system text stays",
			"operator note: " + redactionCanary + " end",
		},
		Messages: []llm.Message{
			llm.UserText("run the replayed call"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "toolu_replay_1",
				Name:  "bash",
				Input: input,
			}}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{{
				Type:      llm.BlockToolResult,
				ToolUseID: "toolu_replay_1",
				Content: []llm.ContentBlock{
					llm.TextBlock("VISIBLE-TOOL-OUTPUT " + redactionCanary + " tail"),
					llm.TextBlock(`{"text":"synth\"sec\\ret\nkey-9f3","count":9007199254740993}`),
				},
			}}},
		},
		Tools: []llm.ToolSchema{{
			Name:        "bash",
			Description: "run a shell command",
			InputSchema: map[string]any{"type": "object"},
		}},
		MaxTokens: 256,
	}
}

type redactionWireBlock struct {
	Type      string               `json:"type"`
	ID        string               `json:"id"`
	ToolUseID string               `json:"tool_use_id"`
	Text      string               `json:"text"`
	Input     map[string]any       `json:"input"`
	Content   []redactionWireBlock `json:"content"`
}

type redactionWireMessage struct {
	Role    string               `json:"role"`
	Content []redactionWireBlock `json:"content"`
}

type redactionWireRequest struct {
	System []struct {
		Text string `json:"text"`
	} `json:"system"`
	Messages []redactionWireMessage `json:"messages"`
}

func assertRedactedWireRequest(t *testing.T, body []byte) {
	t.Helper()
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("raw request is not JSON: %v", err)
	}

	sawRedaction := false
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if strings.Contains(x, redactionCanary) {
				t.Error("registered secret reached the provider")
			}
			if strings.Contains(x, "[REDACTED]") {
				sawRedaction = true
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(doc)
	if !sawRedaction {
		t.Error("request contains no [REDACTED] marker")
	}

	var wire redactionWireRequest
	dec = json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&wire); err != nil {
		t.Fatalf("decode wire request: %v", err)
	}

	var system strings.Builder
	for _, seg := range wire.System {
		system.WriteString(seg.Text)
	}
	if !strings.Contains(system.String(), "static system text stays") {
		t.Errorf("ordinary system text was altered: %q", system.String())
	}
	if !strings.Contains(system.String(), "[REDACTED]") {
		t.Error("system text was not redacted")
	}

	var toolUseID, toolResultID, command string
	var resultText strings.Builder
	var structured struct {
		Text  string      `json:"text"`
		Count json.Number `json:"count"`
	}
	for _, msg := range wire.Messages {
		for _, block := range msg.Content {
			switch block.Type {
			case "tool_use":
				toolUseID = block.ID
				if s, ok := block.Input["command"].(string); ok {
					command = s
				}
				big, ok := block.Input["big"].(json.Number)
				if !ok || big != json.Number("9007199254740993") {
					t.Errorf("tool_use large integer was not preserved: %v", block.Input["big"])
				}
			case "tool_result":
				toolResultID = block.ToolUseID
				for _, nested := range block.Content {
					if nested.Type != "text" {
						continue
					}
					if strings.HasPrefix(nested.Text, "{") {
						if err := json.Unmarshal([]byte(nested.Text), &structured); err != nil {
							t.Error("structured tool result lost valid JSON")
						}
					} else {
						resultText.WriteString(nested.Text)
					}
				}
			}
		}
	}
	if toolUseID != "toolu_replay_1" {
		t.Errorf("tool_use id was altered: %q", toolUseID)
	}
	if toolResultID != toolUseID {
		t.Errorf("tool result lost its tool_use association: result=%q use=%q", toolResultID, toolUseID)
	}
	if !strings.Contains(command, "[REDACTED]") {
		t.Error("tool_use JSON arguments were not redacted")
	}
	if !strings.Contains(resultText.String(), "VISIBLE-TOOL-OUTPUT") {
		t.Error("ordinary tool_result text was altered")
	}
	if !strings.Contains(resultText.String(), "[REDACTED]") {
		t.Error("nested tool_result text was not redacted")
	}
	if structured.Text != "[REDACTED]" || structured.Count != "9007199254740993" {
		t.Error("structured result did not mask the secret while preserving the integer")
	}
}

// The outbound privacy scrub is independent of the diagnostic recording toggle:
// with body recording off there is no Capture to patch, so redaction must have
// happened in the request path itself. Both provider entry points are covered
// with the same request, and the caller's request must survive untouched.
func TestLLMRequestRedactsRegisteredSecretsWithoutRecording(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	pg := m.PG()
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, redactionCanary, "[REDACTED]")
	})
	t.Cleanup(func() { intercept.RegisterSecretRedactor(nil) })

	log := &redactionRequestLog{}
	srv := newRedactionServer(t, log)
	defer srv.Close()

	cfg := agent.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "synthetic-key", Model: "claude-redact-test"}
	inner, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	const session = "exp990001-redacttest"
	rec := llmrec.Wrap(inner, pg, cfg.Model, "redact-test-profile", "", "", func() bool { return false })
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_records WHERE session_id = $1`, session); err != nil {
			t.Logf("cleanup llm_records: %v", err)
		}
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1 AND model = $2`, "990001", cfg.Model); err != nil {
			t.Logf("cleanup llm_usage: %v", err)
		}
	}()

	req := redactionRequest(t)
	before, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal original request: %v", err)
	}
	ctx := transcript.WithSessionID(context.Background(), session)

	t.Run("stream", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		for _, err := range rec.Stream(ctx, req) {
			if err != nil {
				t.Fatalf("stream: %v", err)
			}
		}
		bodies := log.snapshot()
		if len(bodies) != beforeCount+1 {
			t.Fatalf("provider received %d requests, want 1", len(bodies)-beforeCount)
		}
		assertRedactedWireRequest(t, bodies[len(bodies)-1])

		after, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request after stream: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Error("stream mutated the caller's request")
		}
	})

	t.Run("complete", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		if _, _, _, err := rec.Complete(ctx, req); err != nil {
			t.Fatalf("complete: %v", err)
		}
		bodies := log.snapshot()
		if len(bodies) != beforeCount+1 {
			t.Fatalf("provider received %d requests, want 1", len(bodies)-beforeCount)
		}
		assertRedactedWireRequest(t, bodies[len(bodies)-1])

		after, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal request after complete: %v", err)
		}
		if !bytes.Equal(before, after) {
			t.Error("complete mutated the caller's request")
		}
	})

	var records int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_records WHERE session_id = $1`, session).Scan(&records); err != nil {
		t.Fatalf("count llm_records: %v", err)
	}
	if records != 0 {
		t.Errorf("diagnostic recording wrote %d rows; the privacy path was not tested with recording off", records)
	}
}

// newRedactionRefusalRecorder wires a recorder whose provider points at the
// capturing loopback server, so a refusal test can assert that nothing reached
// the wire. It owns the manager, redactor registration, server and row cleanup.
func newRedactionRefusalRecorder(t *testing.T, model, session, taskID string) (*llmrec.Recorder, *redactionRequestLog) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pg := m.PG()
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, redactionCanary, "[REDACTED]")
	})
	t.Cleanup(func() { intercept.RegisterSecretRedactor(nil) })

	log := &redactionRequestLog{}
	srv := newRedactionServer(t, log)
	t.Cleanup(srv.Close)

	cfg := agent.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "synthetic-key", Model: model}
	inner, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(`DELETE FROM llm_records WHERE session_id = $1`, session); err != nil {
			t.Logf("cleanup llm_records: %v", err)
		}
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1 AND model = $2`, taskID, model); err != nil {
			t.Logf("cleanup llm_usage: %v", err)
		}
	})
	return llmrec.Wrap(inner, pg, cfg.Model, "redact-test-profile", "", "", func() bool { return false }), log
}

// A signed thinking block cannot be rewritten without invalidating its
// signature, so a registered secret inside it must abort the call before any
// request leaves the process.
func TestLLMRequestBlocksSignedThinkingContainingSecret(t *testing.T) {
	const session = "exp990002-redacttest"
	rec, log := newRedactionRefusalRecorder(t, "claude-redact-thinking", session, "990002")

	req := llm.CompletionRequest{
		System:   []string{"signed history safety"},
		Thinking: "enabled",
		Messages: []llm.Message{
			llm.UserText("start"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				{Type: llm.BlockThinking, Thinking: "prior chain " + redactionCanary, Signature: "sig-prior-chain"},
				llm.TextBlock("answer"),
			}},
		},
		MaxTokens: 128,
	}
	before, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal original request: %v", err)
	}
	ctx := transcript.WithSessionID(context.Background(), session)

	t.Run("stream", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		var callErr error
		for _, err := range rec.Stream(ctx, req) {
			if err != nil {
				callErr = err
				break
			}
		}
		if callErr == nil {
			t.Fatal("stream accepted signed thinking that contains a registered secret")
		}
		if got := len(log.snapshot()); got != beforeCount {
			t.Errorf("provider received %d request(s) despite the blocked call", got-beforeCount)
		}
	})

	t.Run("complete", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		if _, _, _, err := rec.Complete(ctx, req); err == nil {
			t.Fatal("complete accepted signed thinking that contains a registered secret")
		}
		if got := len(log.snapshot()); got != beforeCount {
			t.Errorf("provider received %d request(s) despite the blocked call", got-beforeCount)
		}
	})

	after, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request after calls: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Error("blocked calls mutated the caller's request")
	}
}

// Gemini signs the tool arguments of a replayed call. Rewriting those arguments
// invalidates the signature, so a registered secret inside them must abort the
// call instead of producing a modified, unsigned replay.
func TestLLMRequestBlocksSignedToolArgumentsContainingSecret(t *testing.T) {
	const session = "exp990003-redacttest"
	rec, log := newRedactionRefusalRecorder(t, "claude-redact-tool-signature", session, "990003")

	input, err := json.Marshal(map[string]string{"command": "echo " + redactionCanary})
	if err != nil {
		t.Fatalf("marshal tool input: %v", err)
	}
	req := llm.CompletionRequest{
		System: []string{"signed tool replay safety"},
		Messages: []llm.Message{
			llm.UserText("start"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type:             llm.BlockToolUse,
				ID:               "toolu_signed_argument",
				Name:             "bash",
				Input:            input,
				ThoughtSignature: "sig-tool-call",
			}}},
		},
		MaxTokens: 128,
	}
	before, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal original request: %v", err)
	}
	ctx := transcript.WithSessionID(context.Background(), session)

	t.Run("stream", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		var callErr error
		for _, err := range rec.Stream(ctx, req) {
			if err != nil {
				callErr = err
				break
			}
		}
		if callErr == nil {
			t.Fatal("stream accepted signed tool arguments that contain a registered secret")
		}
		if got := len(log.snapshot()); got != beforeCount {
			t.Errorf("provider received %d request(s) despite the blocked call", got-beforeCount)
		}
	})

	t.Run("complete", func(t *testing.T) {
		beforeCount := len(log.snapshot())
		if _, _, _, err := rec.Complete(ctx, req); err == nil {
			t.Fatal("complete accepted signed tool arguments that contain a registered secret")
		}
		if got := len(log.snapshot()); got != beforeCount {
			t.Errorf("provider received %d request(s) despite the blocked call", got-beforeCount)
		}
	})

	after, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request after calls: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Error("blocked calls mutated the caller's request")
	}
}

// Object keys are parameter and schema names. They cannot be rewritten without
// renaming the field, so a registered secret in a historical tool input key or a
// tool schema key must refuse the request rather than send or rename it.
func TestLLMRequestBlocksSecretInToolInputAndSchemaKeys(t *testing.T) {
	const session = "exp990004-redacttest"
	rec, log := newRedactionRefusalRecorder(t, "claude-redact-json-key", session, "990004")

	input, err := json.Marshal(map[string]any{redactionCanary: "value"})
	if err != nil {
		t.Fatalf("marshal tool input: %v", err)
	}
	cases := []struct {
		name string
		req  llm.CompletionRequest
	}{
		{
			name: "tool_input",
			req: llm.CompletionRequest{
				System: []string{"historical tool argument safety"},
				Messages: []llm.Message{
					llm.UserText("start"),
					{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
						Type:  llm.BlockToolUse,
						ID:    "toolu_secret_key",
						Name:  "bash",
						Input: input,
					}}},
				},
				MaxTokens: 128,
			},
		},
		{
			name: "schema",
			req: llm.CompletionRequest{
				System:   []string{"tool schema safety"},
				Messages: []llm.Message{llm.UserText("start")},
				Tools: []llm.ToolSchema{{
					Name:        "bash",
					Description: "run a shell command",
					InputSchema: map[string]any{
						"type": "object",
						"properties": map[string]any{
							redactionCanary: map[string]any{"type": "string"},
						},
					},
				}},
				MaxTokens: 128,
			},
		},
	}
	ctx := transcript.WithSessionID(context.Background(), session)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeCount := len(log.snapshot())
			var callErr error
			for _, err := range rec.Stream(ctx, tc.req) {
				if err != nil {
					callErr = err
					break
				}
			}
			if callErr == nil {
				t.Fatal("stream accepted a registered secret in a JSON key")
			}
			if got := len(log.snapshot()); got != beforeCount {
				t.Errorf("provider received %d request(s) despite the blocked call", got-beforeCount)
			}
		})
	}
}

// Gateway queue is measured at the transport (request start → first response
// header), TTFT at the first decoded content event. The handler delays headers
// and then delays the first delta, so the two measurements must differ and
// follow that order. Body recording is off: both metrics belong to the
// always-on usage ledger, not the debug trace.
func TestRecorderRecordsGatewayQueueAndTTFTFromRealHTTP(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	pg := m.PG()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm_usage: %v", err)
	}

	const (
		headerDelay  = 140 * time.Millisecond
		contentDelay = 170 * time.Millisecond
		session      = "exp990777-gateway-timing"
		taskID       = "990777"
	)
	start := `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":4,"output_tokens":1}}}

`
	rest := `event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"late"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(headerDelay)
		w.Header().Set("content-type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		if flusher == nil {
			t.Error("test server does not support flushing")
			return
		}
		_, _ = io.WriteString(w, start)
		flusher.Flush()
		time.Sleep(contentDelay)
		_, _ = io.WriteString(w, rest)
		flusher.Flush()
	}))
	defer srv.Close()

	cfg := agent.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "k", Model: "claude-gateway-timing"}
	inner, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	rec := llmrec.Wrap(inner, pg, cfg.Model, "gateway-timing-profile", "", "", func() bool { return false })
	defer func() {
		if _, err := pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1 AND model = $2`, taskID, cfg.Model); err != nil {
			t.Logf("cleanup llm_usage: %v", err)
		}
	}()
	ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), session), taskID)
	for _, err := range rec.Stream(ctx, llm.CompletionRequest{
		System:    []string{"gateway timing"},
		Messages:  []llm.Message{llm.UserText("go")},
		MaxTokens: 64,
	}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}

	var gateway, firstContent, firstEvent, latency sql.NullInt64
	if err := pg.QueryRow(`SELECT gateway_queue_ms, first_content_ms, first_event_ms, latency_ms
FROM llm_usage WHERE task_id=$1 AND model=$2 ORDER BY id DESC LIMIT 1`, taskID, cfg.Model).
		Scan(&gateway, &firstContent, &firstEvent, &latency); err != nil {
		t.Fatalf("read llm_usage: %v", err)
	}
	if !gateway.Valid || !firstContent.Valid || !firstEvent.Valid || !latency.Valid {
		t.Fatalf("timing columns not persisted: gateway=%+v first_content=%+v first_event=%+v latency=%+v", gateway, firstContent, firstEvent, latency)
	}
	if gateway.Int64 < int64(headerDelay.Milliseconds())-20 {
		t.Fatalf("gateway_queue_ms=%d did not observe the %s header delay", gateway.Int64, headerDelay)
	}
	if firstContent.Int64 < gateway.Int64+int64(contentDelay.Milliseconds())-20 {
		t.Fatalf("first_content_ms=%d does not follow gateway_queue_ms=%d by the %s content delay", firstContent.Int64, gateway.Int64, contentDelay)
	}
	if firstEvent.Int64 < gateway.Int64 || firstEvent.Int64 > firstContent.Int64 {
		t.Fatalf("first_event_ms=%d outside [gateway_queue_ms=%d, first_content_ms=%d]", firstEvent.Int64, gateway.Int64, firstContent.Int64)
	}
	if latency.Int64 < firstContent.Int64 {
		t.Fatalf("latency_ms=%d precedes first_content_ms=%d", latency.Int64, firstContent.Int64)
	}
}
