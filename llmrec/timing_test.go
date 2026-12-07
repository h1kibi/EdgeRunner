package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type timedStreamProvider struct{ completeProvider }

func (timedStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		time.Sleep(40 * time.Millisecond)
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 5}}, nil) {
			return
		}
		time.Sleep(70 * time.Millisecond)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hello"}, nil)
	}
}

type startOnlyStreamProvider struct{ completeProvider }

func (startOnlyStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		time.Sleep(30 * time.Millisecond)
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 5}}, nil)
	}
}

type errorStreamProvider struct{ completeProvider }

func (errorStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		time.Sleep(20 * time.Millisecond)
		yield(llm.StreamEvent{}, errors.New("stream failed"))
	}
}

type idleCancelledProvider struct {
	completeProvider
	cancel  context.CancelCauseFunc
	gap     time.Duration
	withErr bool
}

func (p idleCancelledProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "hello"}, nil) {
			return
		}
		time.Sleep(p.gap)
		p.cancel(fmt.Errorf("%w: no event for %s", ErrStreamIdle, p.gap))
		if p.withErr {
			// A provider that reports the bare cancellation must not hide the cause.
			yield(llm.StreamEvent{}, ctx.Err())
		}
	}
}

func TestStreamRecordsIdleCancellationCauseAndFinalGap(t *testing.T) {
	for _, withErr := range []bool{false, true} {
		t.Run(fmt.Sprintf("provider_error=%t", withErr), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var got db.LLMUsage
				ctx, cancel := context.WithCancelCause(context.Background())
				defer cancel(nil)
				const gap = 40 * time.Millisecond
				recorder := &Recorder{
					inner: idleCancelledProvider{cancel: cancel, gap: gap, withErr: withErr}, model: "idle",
					enabled: func() bool { return false },
					usageSink: func(usage *db.LLMUsage) error {
						got = *usage
						return nil
					},
				}
				for _, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
					if err != nil {
						if !errors.Is(err, context.Canceled) {
							t.Fatal(err)
						}
						continue
					}
					time.Sleep(2 * gap) // Handling an event is not waiting for the provider.
				}
				if got.Status != "error" || got.ErrorCode != "stream_idle" || got.MaxIdleMs != int(gap.Milliseconds()) {
					t.Fatalf("usage=%+v, want stream_idle with max_idle_ms=%d", got, gap.Milliseconds())
				}
				if got.FirstEventMs == nil || *got.FirstEventMs != 0 || got.FirstContentMs == nil || *got.FirstContentMs != 0 {
					t.Fatalf("immediately received content event was not recorded as zero: %+v", got)
				}
			})
		})
	}
}

func TestLLMErrorCodeClassification(t *testing.T) {
	cases := map[string]string{
		"":                                   "",
		"provider: status 429: rate limited": "http_429",
		"overloaded_error: try later":        "provider_overloaded",
		"context length exceeded":            "context_length",
		"i/o timeout":                        "timeout",
		"connection reset by peer":           "transport",
		"some opaque provider rejection":     "error",
	}
	for message, want := range cases {
		var err error
		if message != "" {
			err = errors.New(message)
		}
		if got := llmErrorCode(err); got != want {
			t.Fatalf("llmErrorCode(%q)=%q want %q", message, got, want)
		}
	}
}

func TestStreamRecordsFirstContentAndMaxIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got db.LLMUsage
		calls := 0
		recorder := &Recorder{
			inner: timedStreamProvider{}, model: "timed", enabled: func() bool { return false },
			usageSink: func(usage *db.LLMUsage) error {
				calls++
				got = *usage
				return nil
			},
		}
		for _, err := range recorder.Stream(context.Background(), llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
		}
		if calls != 1 || got.FirstEventMs == nil || got.FirstContentMs == nil {
			t.Fatalf("usage rows=%d, timings=%+v", calls, got)
		}
		first, content := *got.FirstEventMs, *got.FirstContentMs
		if first != 40 || content != 110 || got.MaxIdleMs != 70 || got.LatencyMs != 110 {
			t.Fatalf("first=%d content=%d idle=%d total=%d; want 40, 110, 70, 110", first, content, got.MaxIdleMs, got.LatencyMs)
		}
	})
}

func TestStreamWithoutContentRecordsOnlyFirstEvent(t *testing.T) {
	var got db.LLMUsage
	recorder := &Recorder{
		inner: startOnlyStreamProvider{}, model: "start-only", enabled: func() bool { return false },
		usageSink: func(usage *db.LLMUsage) error {
			got = *usage
			return nil
		},
	}
	for _, err := range recorder.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got.MaxIdleMs != 0 || got.FirstEventMs == nil || *got.FirstEventMs == 0 || got.LatencyMs < 20 {
		t.Fatalf("usage=%+v", got)
	}
	encoded, err := json.Marshal(&got)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["first_content_ms"]) != "null" {
		t.Fatalf("metadata-only stream must record unmeasured first content: %s", encoded)
	}
}

func TestStreamErrorWithoutEventsLeavesStreamTimingUnmeasured(t *testing.T) {
	var got db.LLMUsage
	recorder := &Recorder{
		inner: errorStreamProvider{}, model: "timed", enabled: func() bool { return false },
		usageSink: func(usage *db.LLMUsage) error {
			got = *usage
			return nil
		},
	}
	sawError := false
	for _, err := range recorder.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			sawError = true
		}
	}
	if !sawError {
		t.Fatal("stream error was not propagated")
	}
	if got.Status != "error" || got.ErrorCode != "error" || got.FirstEventMs != nil || got.FirstContentMs != nil || got.MaxIdleMs != 0 || got.LatencyMs < 10 {
		t.Fatalf("usage=%+v", got)
	}
}

func TestCompleteLeavesStreamTimingUnmeasured(t *testing.T) {
	var got db.LLMUsage
	recorder := &Recorder{
		inner: completeProvider{}, model: "atomic", enabled: func() bool { return false },
		usageSink: func(usage *db.LLMUsage) error {
			got = *usage
			return nil
		},
	}
	if _, _, _, err := recorder.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if got.FirstEventMs != nil || got.FirstContentMs != nil || got.MaxIdleMs != 0 || got.LatencyMs < 0 {
		t.Fatalf("usage=%+v", got)
	}
}
