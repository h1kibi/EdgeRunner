package llmpool

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// A rate-limited profile must be skipped on the next request without an
// in-process retry wait: the breaker was opened by the first failure.
func TestFailoverSkipsRateLimitedProfileWithoutWait(t *testing.T) {
	a, b := failProv("a", 429), okProv("b", "x")
	reg := NewRegistry(nil, nil)
	reg.SetPolicy(1, time.Minute)
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); err != nil {
		t.Fatalf("first failover: %v", err)
	}
	start := time.Now()
	got, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	elapsed := time.Since(start)
	if err != nil || got != "x" {
		t.Fatalf("second call = %q, %v", got, err)
	}
	if a.calls != 1 || b.calls != 2 {
		t.Fatalf("calls: a=%d b=%d, want 1/2", a.calls, b.calls)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("cooling profile was retried after %s", elapsed)
	}
}
