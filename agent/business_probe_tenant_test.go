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
	"testing"
)

func TestBusinessProbeTenantOrderExportAndReplay(t *testing.T) {
	var mu sync.Mutex
	balance := 100
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orders/1":
			io.WriteString(w, `{"order":1,"owner":"tenant-b"}`)
		case r.URL.Path == "/export":
			io.WriteString(w, `{"order":1,"owner":"tenant-b","via":"export"}`)
		case r.URL.Path == "/redeem" && r.Method == http.MethodPost:
			mu.Lock()
			balance -= 10
			current := balance
			mu.Unlock()
			fmt.Fprintf(w, `{"balance":%d}`, current)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	run := func(payload string) map[string]any {
		t.Helper()
		res, err := ts.businessProbe().Call(context.Background(), json.RawMessage(payload), nil)
		if err != nil || res.IsError {
			t.Fatalf("business_probe failed: %v %s", err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	identity := run(fmt.Sprintf(`{"group":"identity","invariant":"租户 A 不能读取租户 B 的订单",
"cases":[{"label":"A","url":%q,"headers":{"X-Tenant":"tenant-a"}},{"label":"B","url":%q,"headers":{"X-Tenant":"tenant-b"}}]}`,
		server.URL+"/orders/1", server.URL+"/orders/1"))
	observations, _ := identity["observations"].([]any)
	if len(observations) != 2 {
		t.Fatalf("identity observations = %+v", identity)
	}
	for _, observation := range observations {
		item := observation.(map[string]any)
		if item["status"] != float64(200) ||
			!strings.Contains(fmt.Sprint(item["body_preview"]), "tenant-b") {
			t.Fatalf("BOLA observation = %+v", item)
		}
	}
	comparison, _ := identity["comparison"].(map[string]any)
	if comparison["different"] != false {
		t.Fatalf("identical leaked responses should not differ: %+v", comparison)
	}

	entry := run(fmt.Sprintf(`{"group":"entrypoint","invariant":"订单详情与导出使用同一权限检查",
"cases":[{"label":"detail","url":%q,"headers":{"X-Tenant":"tenant-a"}},{"label":"export","url":%q,"headers":{"X-Tenant":"tenant-a"}}]}`,
		server.URL+"/orders/1", server.URL+"/export?id=1"))
	for _, observation := range entry["observations"].([]any) {
		item := observation.(map[string]any)
		if item["status"] != float64(200) ||
			!strings.Contains(fmt.Sprint(item["body_preview"]), "tenant-b") {
			t.Fatalf("entrypoint observation = %+v", item)
		}
	}

	state := run(fmt.Sprintf(`{"group":"state","invariant":"同一兑换请求不能重复扣减","expected":"different",
"cases":[{"label":"first","url":%q,"method":"POST","body":"id=1"},{"label":"second","url":%q,"method":"POST","body":"id=1"}]}`,
		server.URL+"/redeem", server.URL+"/redeem"))
	stateComparison, _ := state["comparison"].(map[string]any)
	if stateComparison["different"] != true {
		t.Fatalf("state replay comparison = %+v", state)
	}
}
