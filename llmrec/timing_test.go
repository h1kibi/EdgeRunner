package llmrec

import (
	"context"
	"errors"
	"iter"
	"testing"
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

func TestStreamRecordsTTFTAndMaxIdle(t *testing.T) {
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
	if calls != 1 {
		t.Fatalf("usage rows = %d want 1", calls)
	}
	if got.TTFTMs < 90 || got.TTFTMs > 400 {
		t.Fatalf("ttft_ms=%d want ~110 (first content event)", got.TTFTMs)
	}
	if got.QueueMs < 20 || got.QueueMs > 400 || got.QueueMs > got.TTFTMs {
		t.Fatalf("queue_ms=%d ttft_ms=%d", got.QueueMs, got.TTFTMs)
	}
	if got.MaxIdleMs < 50 || got.MaxIdleMs > 400 {
		t.Fatalf("max_idle_ms=%d want ~70", got.MaxIdleMs)
	}
	if got.LatencyMs < got.TTFTMs {
		t.Fatalf("latency=%d ttft=%d", got.LatencyMs, got.TTFTMs)
	}
}

func TestStreamWithoutContentEventsUsesTotalLatency(t *testing.T) {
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
	if got.MaxIdleMs != 0 || got.QueueMs == 0 || got.TTFTMs != got.LatencyMs || got.LatencyMs < 20 {
		t.Fatalf("usage=%+v", got)
	}
}

func TestStreamErrorWithoutEventsUsesTotalLatency(t *testing.T) {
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
	if got.Status != "error" || got.ErrorCode != "error" || got.MaxIdleMs != 0 || got.TTFTMs != got.LatencyMs || got.LatencyMs < 10 {
		t.Fatalf("usage=%+v", got)
	}
}

func TestCompleteUsesTotalLatencyForTTFT(t *testing.T) {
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
	if got.TTFTMs != got.LatencyMs || got.MaxIdleMs != 0 || got.TTFTMs < 0 {
		t.Fatalf("usage=%+v", got)
	}
}
