package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
)

func TestRedactAuditInputUsesRegisteredRedactor(t *testing.T) {
	secret := "341b658c-e848-43c1-a1cf-f6d4017d1786"
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	defer intercept.RegisterSecretRedactor(nil)

	in := json.RawMessage(`{"command":"curl -H 'X-Auth-Token: ` + secret + `' http://target/","timeout_sec":10}`)
	out := string(intercept.RedactAuditInput("Bash", in))
	if strings.Contains(out, secret) {
		t.Fatalf("secret survived scrubbing: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %s", out)
	}
}

func TestCaptureRunRedactsRegisteredSecretFromFinalText(t *testing.T) {
	const secret = "EdgeRunner-SYNTHETIC-FINAL-7d1c4a09"
	const finalText = "analysis complete for 10.0.0.5; token " + secret + " recorded"
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	defer intercept.RegisterSecretRedactor(nil)

	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 5}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: finalText}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 3}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}}

	var activities []db.Activity
	text, _, err := captureRun(context.Background(), agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
		activities = append(activities, a)
	})
	if err != nil {
		t.Fatalf("captureRun error=%v", err)
	}
	if !strings.Contains(text, "analysis complete") {
		t.Fatalf("non-sensitive final text lost: %q", text)
	}
	assertActivitiesHideSecret(t, activities, secret)
	assertResultActivityHas(t, activities, "[REDACTED]")
	assertResultActivityHas(t, activities, "analysis complete")
}

func TestCaptureRunRedactsRegisteredSecretFromProviderError(t *testing.T) {
	const secret = "EdgeRunner-SYNTHETIC-ERROR-2b8e71"
	wantErr := errors.New("provider rejected request with credential " + secret)
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	defer intercept.RegisterSecretRedactor(nil)

	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 5}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
			return
		}
		yield(llm.StreamEvent{}, wantErr)
	}}

	var activities []db.Activity
	_, _, err := captureRun(context.Background(), agentcore.Options{Provider: provider, MaxTurns: 1}, "test", func(a db.Activity) {
		activities = append(activities, a)
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("captureRun error=%v, want %v", err, wantErr)
	}
	assertActivitiesHideSecret(t, activities, secret)
	assertResultActivityHas(t, activities, "provider rejected request")
}

func TestRedactAuditInputMasksEscapedSecret(t *testing.T) {
	const secret = "synth\"secret\\line\nnext\ttail"
	const marker = "[REDACTED]"
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, marker)
	})
	defer intercept.RegisterSecretRedactor(nil)

	raw, err := json.Marshal(map[string]any{
		"note":   "before " + secret + " after",
		"target": "host.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := intercept.RedactAuditInput("Bash", raw)
	if !json.Valid(out) {
		t.Fatalf("scrubbed input is not valid JSON: %s", out)
	}

	dec := json.NewDecoder(strings.NewReader(string(out)))
	dec.UseNumber()
	var decoded map[string]any
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("decode scrubbed input: %v; raw=%s", err, out)
	}
	note, _ := decoded["note"].(string)
	if strings.Contains(note, secret) {
		t.Fatalf("secret survived scrubbing after decode: %q", note)
	}
	if !strings.Contains(note, marker) {
		t.Fatalf("redaction marker missing after decode: %q", note)
	}
	if decoded["target"] != "host.example" {
		t.Fatalf("ordinary field changed: %v", decoded["target"])
	}
}

func TestRedactAuditInputPreservesJSONNumber(t *testing.T) {
	const secret = "EdgeRunner-SYNTHETIC-NUMBER-6a3f90"
	const number = "9007199254740993"
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	defer intercept.RegisterSecretRedactor(nil)

	raw, err := json.Marshal(map[string]any{
		"command": "echo " + secret,
		"count":   json.Number(number),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := intercept.RedactAuditInput("Bash", raw)

	dec := json.NewDecoder(strings.NewReader(string(out)))
	dec.UseNumber()
	var decoded map[string]any
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("decode scrubbed input: %v; raw=%s", err, out)
	}
	got, ok := decoded["count"].(json.Number)
	if !ok {
		t.Fatalf("count is not a JSON number: %T %v", decoded["count"], decoded["count"])
	}
	if got.String() != number {
		t.Fatalf("JSON number precision lost: got %s, want %s", got.String(), number)
	}
}

func TestRedactAuditInputDiscardsMalformedJSON(t *testing.T) {
	const input = `{"note":"private fixture text"} {`
	got := intercept.RedactAuditInput("Read", []byte(input))
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(got, &fields); err != nil || len(fields) == 0 || strings.Contains(string(got), "private fixture text") {
		t.Fatal("invalid arguments must be replaced with an audit object without the original content")
	}
}

func assertActivitiesHideSecret(t *testing.T, activities []db.Activity, secret string) {
	t.Helper()
	for _, activity := range activities {
		if strings.Contains(activity.Summary, secret) || strings.Contains(activity.Detail, secret) {
			t.Fatalf("activity %s retained a registered secret", activity.Kind)
		}
	}
}

func assertResultActivityHas(t *testing.T, activities []db.Activity, want string) {
	t.Helper()
	for _, activity := range activities {
		if activity.Kind == "result" && (strings.Contains(activity.Summary, want) || strings.Contains(activity.Detail, want)) {
			return
		}
	}
	t.Fatalf("no result activity contained %q: %+v", want, activities)
}
