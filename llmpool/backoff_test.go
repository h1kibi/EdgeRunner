package llmpool

import (
	"testing"
	"time"
)

// The breaker ladder is the only place a provider failure can make a route
// wait. Its ceiling must stay at ten minutes so one fault cannot hold work for
// half an hour.
func TestBackoffCeilingStaysAtTenMinutes(t *testing.T) {
	r := NewRegistry(nil, nil)
	for trips := 1; trips <= 8; trips++ {
		r.mu.Lock()
		got := r.coolFor(trips)
		r.mu.Unlock()
		if got <= 0 || got > 10*time.Minute {
			t.Fatalf("trips=%d cooldown=%s, want (0, 10m]", trips, got)
		}
	}
}
