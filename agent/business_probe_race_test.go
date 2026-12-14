package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBusinessProbeConcurrentRequiresAuthorizedTestObjects(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	payload := func(concurrent bool, testObjects []string) json.RawMessage {
		body, err := json.Marshal(map[string]any{
			"group": "race", "concurrent": concurrent, "test_objects": testObjects,
			"cases": []map[string]any{
				{"label": "A", "url": server.URL + "/a"},
				{"label": "B", "url": server.URL + "/b"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}

	for _, objects := range [][]string{nil, {"   "}} {
		res, err := NewToolSet(nil, "").businessProbe().Call(context.Background(), payload(true, objects), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError || !strings.Contains(res.Flatten(), "test_objects") ||
			!strings.Contains(res.Flatten(), "授权测试对象") {
			t.Fatalf("concurrent probe without test_objects accepted: %s", res.Flatten())
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("rejected probe sent %d requests", got)
	}

	res, err := NewToolSet(nil, "").businessProbe().Call(context.Background(), payload(false, nil), nil)
	if err != nil || res.IsError {
		t.Fatalf("sequential probe without test_objects failed: %v %s", err, res.Flatten())
	}
}

func TestBusinessProbeConcurrentUsesProfileConcurrencyLimit(t *testing.T) {
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		time.Sleep(120 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	cases := make([]map[string]any, 0, 4)
	for i := range 4 {
		cases = append(cases, map[string]any{"label": fmt.Sprintf("case-%d", i), "url": fmt.Sprintf("%s/%d", server.URL, i)})
	}

	run := func(profile db.ProgramProfile) map[string]any {
		ts := NewToolSet(nil, "")
		ts.SetEngagement(TaskEngagement{Program: profile})
		raw, err := json.Marshal(map[string]any{
			"group": "race", "concurrent": true, "test_objects": []string{"order-1001"}, "cases": cases,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := ts.businessProbe().Call(context.Background(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("business_probe failed: err=%v result=%s", err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	out := run(db.ProgramProfile{MaxConcurrency: 2})
	if out["concurrency_used"] != float64(2) {
		t.Fatalf("concurrency_used = %#v, want 2", out["concurrency_used"])
	}
	objects, _ := out["test_objects"].([]any)
	if len(objects) != 1 || objects[0] != "order-1001" {
		t.Fatalf("test_objects = %#v", out["test_objects"])
	}
	mu.Lock()
	maxSeen := maxInFlight
	mu.Unlock()
	if maxSeen > 2 {
		t.Fatalf("max in-flight requests = %d, want <= 2", maxSeen)
	}

	out = run(db.ProgramProfile{})
	if out["concurrency_used"] != float64(4) {
		t.Fatalf("default concurrency_used = %#v, want 4", out["concurrency_used"])
	}
}
