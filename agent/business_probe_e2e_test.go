package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBusinessProbeExecutesControlledComparison(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch r.URL.Query().Get("tenant") {
		case "a":
			io.WriteString(w, `{"order":1,"owner":"a"}`)
		case "b":
			io.WriteString(w, `{"order":1,"owner":"b"}`)
		default:
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	raw := json.RawMessage(fmt.Sprintf(
		`{"group":"tenant","invariant":"A 不能读取 B 的订单","expected":"different","cases":[`+
			`{"label":"A","url":%q},{"label":"B","url":%q}]}`,
		server.URL+"/orders?tenant=a", server.URL+"/orders?tenant=b"))
	res, err := ts.businessProbe().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("business_probe failed: err=%v result=%s", err, res.Flatten())
	}
	var out struct {
		Observations []map[string]any `json:"observations"`
		Comparison   map[string]any   `json:"comparison"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Observations) != 2 || requests != 2 {
		t.Fatalf("observations=%d requests=%d", len(out.Observations), requests)
	}
	if out.Observations[0]["status"] != float64(200) || out.Observations[1]["status"] != float64(200) {
		t.Fatalf("statuses = %+v", out.Observations)
	}
	if out.Comparison["different"] != true || out.Comparison["matched"] != true {
		t.Fatalf("comparison = %+v", out.Comparison)
	}
}
