package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestNormalizeLeaseHost(t *testing.T) {
	cases := map[string]string{
		"http://Example.COM.:8080/a/b?x=1":   "example.com",
		"https://user:pass@example.com:443/": "example.com",
		"example.com:8080":                   "example.com",
		"EXAMPLE.com.":                       "example.com",
		"[2001:DB8::1]:8080":                 "2001:db8::1",
		"2001:0DB8:0:0::1":                   "2001:db8::1",
		"https://[::1]:8443/x":               "::1",
		"//example.com/path":                 "example.com",
		"":                                   "",
	}
	for input, want := range cases {
		if got := NormalizeLeaseHost(input); got != want {
			t.Errorf("NormalizeLeaseHost(%q)=%q want %q", input, got, want)
		}
	}
}

func TestMutationLeaseLifecycle(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newMutationLeaseManager(time.Minute, func() time.Time { return now })

	if _, err := m.Acquire(1, "http://A.Example:8080/x", 10); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	// Same intent re-entry refreshes heartbeat and succeeds.
	now = now.Add(20 * time.Second)
	if _, err := m.Acquire(1, "a.example", 10); err != nil {
		t.Fatalf("same intent re-entry: %v", err)
	}
	// Another intent conflicts before TTL.
	_, err := m.Acquire(1, "https://a.example/", 11)
	var conflict *MutationLeaseConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	for _, want := range []string{"a.example", "#10", "已持有", "最近心跳", "TTL", "lease_status", "wait_for_lease", "只读"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("conflict message missing %q: %s", want, err.Error())
		}
	}
	if strings.Contains(strings.ToLower(err.Error()), "sleep") {
		t.Fatalf("conflict message must not suggest sleep: %s", err.Error())
	}
	if got := m.Heartbeat(1, 10); got != 1 {
		t.Fatalf("heartbeat count=%d", got)
	}
	status := m.Status(1, "")
	if len(status) != 1 || status[0].Host != "a.example" || status[0].HolderIntentID != 10 || status[0].Stale {
		t.Fatalf("status=%+v", status)
	}
	// Heartbeat keeps the lease alive past the original TTL.
	now = now.Add(50 * time.Second)
	if _, err := m.Acquire(1, "a.example", 11); err == nil {
		t.Fatal("fresh heartbeat should still block other intent")
	}
	// Advance past TTL from the last heartbeat: stale can be taken over.
	now = now.Add(61 * time.Second)
	if st := m.Status(1, "a.example"); len(st) != 1 || !st[0].Stale {
		t.Fatalf("want stale lease, got %+v", st)
	}
	if _, err := m.Acquire(1, "a.example", 11); err != nil {
		t.Fatalf("stale takeover failed: %v", err)
	}
	// Intent/task release isolation.
	m.Acquire(2, "a.example", 99)
	if n := m.ReleaseIntent(1, 11); n != 1 {
		t.Fatalf("ReleaseIntent=%d", n)
	}
	if len(m.Status(1, "")) != 0 {
		t.Fatalf("task 1 leases not released: %+v", m.Status(1, ""))
	}
	if len(m.Status(2, "")) != 1 {
		t.Fatalf("other task lease should stay: %+v", m.Status(2, ""))
	}
	if n := m.ReleaseTask(2); n != 1 {
		t.Fatalf("ReleaseTask=%d", n)
	}
}

func TestMutationLeaseStatusSortedAndFiltered(t *testing.T) {
	m := newMutationLeaseManager(time.Minute, time.Now)
	m.Acquire(1, "b.example", 1)
	m.Acquire(1, "a.example", 2)
	m.Acquire(2, "c.example", 3)
	all := m.Status(1, "")
	if len(all) != 2 || all[0].Host != "a.example" || all[1].Host != "b.example" {
		t.Fatalf("status not sorted: %+v", all)
	}
	filtered := m.Status(1, "https://B.example:8443/x")
	if len(filtered) != 1 || filtered[0].HolderIntentID != 1 {
		t.Fatalf("filtered status=%+v", filtered)
	}
}

func TestMutationLeaseTTLFromEnv(t *testing.T) {
	t.Setenv("ARTEX_STATEFUL_LEASE_TTL_S", "")
	if got := NewMutationLeaseManager().TTL(); got != defaultMutationLeaseTTL {
		t.Fatalf("default ttl=%v", got)
	}
	t.Setenv("ARTEX_STATEFUL_LEASE_TTL_S", "120")
	if got := NewMutationLeaseManager().TTL(); got != 120*time.Second {
		t.Fatalf("env ttl=%v", got)
	}
	t.Setenv("ARTEX_STATEFUL_LEASE_TTL_S", "999999")
	if got := NewMutationLeaseManager().TTL(); got != maxMutationLeaseTTL {
		t.Fatalf("capped ttl=%v", got)
	}
	t.Setenv("ARTEX_STATEFUL_LEASE_TTL_S", "not-a-number")
	if got := NewMutationLeaseManager().TTL(); got != defaultMutationLeaseTTL {
		t.Fatalf("invalid ttl fallback=%v", got)
	}
}

func TestWaitForLeaseSuccessTimeoutAndCancel(t *testing.T) {
	m := newMutationLeaseManager(time.Minute, time.Now)
	if _, err := m.Acquire(1, "w.example", 1); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		m.ReleaseIntent(1, 1)
	}()
	st, err := m.WaitForLease(context.Background(), 1, "https://W.example:443/a", 2, time.Second)
	if err != nil || st.HolderIntentID != 2 || st.Host != "w.example" {
		t.Fatalf("wait success status=%+v err=%v", st, err)
	}

	if _, err := m.Acquire(1, "x.example", 3); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = m.WaitForLease(context.Background(), 1, "x.example", 4, 40*time.Millisecond)
	if !errors.Is(err, ErrMutationLeaseWaitTimeout) {
		t.Fatalf("want timeout error, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("wait_for_lease timeout took too long: %v", time.Since(start))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err = m.WaitForLease(ctx, 1, "x.example", 4, time.Second)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want ctx deadline exceeded, got %v", err)
	}
}

func TestClassifyToolWriteHosts(t *testing.T) {
	tests := []struct {
		name string
		tool string
		in   string
		want []string
	}{
		{"http post", "http_request", `{"url":"http://Example.com:8080/x","method":"POST"}`, []string{"example.com"}},
		{"http put", "http_request", `{"url":"https://a.example/x","method":"PUT","body":"x"}`, []string{"a.example"}},
		{"http get", "http_request", `{"url":"http://example.com/x","method":"GET"}`, nil},
		{"http head", "http_request", `{"url":"http://example.com/x","method":"HEAD"}`, nil},
		{"http multipart default post", "http_request", `{"url":"http://m.example/upload","multipart":{"fields":{"a":"1"}}}`, []string{"m.example"}},
		{"curl explicit post", "Bash", `{"command":"curl -s -X POST http://a.example:8080/api -d 'x=1'"}`, []string{"a.example"}},
		{"curl implicit post body", "Bash", `{"command":"curl -d 'x=1' https://b.example/x"}`, []string{"b.example"}},
		{"curl form", "Bash", `{"command":"curl -F file=@/tmp/a http://c.example/up"}`, []string{"c.example"}},
		{"curl delete", "Bash", `{"command":"curl --request DELETE \"http://d.example/item\" -H 'X: 1'"}`, []string{"d.example"}},
		{"curl get", "Bash", `{"command":"curl -sS http://e.example/health"}`, nil},
		{"curl get with data -G", "Bash", `{"command":"curl -G -d a=1 http://e.example/search"}`, nil},
		{"curl no target", "Bash", `{"command":"echo curl -X POST"}`, nil},
		{"wget post", "Bash", `{"command":"wget --post-data=x http://f.example/submit"}`, []string{"f.example"}},
		{"wget get", "Bash", `{"command":"wget -q http://g.example/file"}`, nil},
		{"curl pipe chain", "Bash", `{"command":"curl -X PATCH http://h.example/x | tee out.txt"}`, []string{"h.example"}},
		{"curl.exe post", "Bash", `{"command":"curl.exe -X POST http://win.example/api -d 'x=1'"}`, []string{"win.example"}},
		{"wget.exe post", "Bash", `{"command":"wget.exe --post-data=x http://winw.example/submit"}`, []string{"winw.example"}},
		{"curl bundled method", "Bash", `{"command":"curl -sX POST http://bundle.example/api"}`, []string{"bundle.example"}},
		{"curl bundled data", "Bash", `{"command":"curl -sSd 'x=1' http://bundledata.example/api"}`, []string{"bundledata.example"}},
		{"curl newline chain", "Bash", `{"command":"cd /tmp\ncurl -X POST http://line.example/api -d x=1"}`, []string{"line.example"}},
		{"ssh file write", "ssh_file_write", `{"host":"SSH.Example","path":"/tmp/a","content":"x"}`, []string{"ssh.example"}},
		{"db inspect allow write", "db_inspect", `{"kind":"mssql","host":"db.example","allow_write":true}`, []string{"db.example"}},
		{"db inspect read", "db_inspect", `{"kind":"postgres","host":"db.example"}`, nil},
		{"business probe write", "business_probe", `{"cases":[{"label":"a","url":"http://bp.example/x","method":"GET"},{"label":"b","url":"https://BP.example/y","method":"POST"}]}`, []string{"bp.example"}},
		{"business probe read only", "business_probe", `{"cases":[{"label":"a","url":"http://bp.example/x"},{"label":"b","url":"http://bp.example/y","method":"GET"}]}`, nil},
		{"python requests post", "python_exec", `{"code":"import requests\nrequests.post('http://py.example/api', json={})"}`, []string{"py.example"}},
		{"python httpx delete url kw", "python_exec", `{"code":"import httpx\nhttpx.delete(url=\"https://[::1]:8443/x\")"}`, []string{"::1"}},
		{"python requests get", "python_exec", `{"code":"requests.get('http://py.example/api')"}`, nil},
		{"python unknown url var", "python_exec", `{"code":"requests.post(url, json={})"}`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyToolWriteHosts(tc.tool, json.RawMessage(tc.in))
			if len(got) != len(tc.want) {
				t.Fatalf("hosts=%v want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("hosts=%v want %v", got, tc.want)
				}
			}
		})
	}
}

func TestLeaseGuardBlocksWriteBeforeNetworkAndAllowsRead(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	realHTTP := actool.Build(actool.Spec{
		Name: "http_request", Description: "fake", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			hits.Add(1)
			return actool.Text("ok"), nil
		},
	})
	leaseMgr := newMutationLeaseManager(time.Minute, time.Now)
	if _, err := leaseMgr.Acquire(1, srv.URL, 7); err != nil {
		t.Fatal(err)
	}
	tool := wrapToolsWithMutationLease([]actool.CoreTool{realHTTP}, leaseMgr)[0]
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 8})
	ctx = WithTaskRuntime(ctx, TaskRuntimeServices{MutationLeases: leaseMgr})

	post := json.RawMessage(`{"url":"` + srv.URL + `/x","method":"POST","body":"a=1"}`)
	res, err := tool.Call(ctx, post, nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "lease_status") {
		t.Fatalf("POST should be lease-blocked, got isErr=%v %q", res.IsError, res.Flatten())
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked POST reached target %d times", hits.Load())
	}

	get := json.RawMessage(`{"url":"` + srv.URL + `/x","method":"GET"}`)
	res, err = tool.Call(ctx, get, nil)
	if err != nil || res.IsError {
		t.Fatalf("GET should pass: err=%v res=%s", err, res.Flatten())
	}
	if hits.Load() != 1 {
		t.Fatalf("GET hits=%d", hits.Load())
	}
	// Lease of intent 7 must stay active; intent 8 did not acquire GET.
	if st := leaseMgr.Status(1, srv.URL); len(st) != 1 || st[0].HolderIntentID != 7 {
		t.Fatalf("lease changed by read: %+v", st)
	}
}

func TestHTTPRequestRedirectAcquiresTargetLease(t *testing.T) {
	leaseMgr := newMutationLeaseManager(time.Minute, time.Now)
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	ts.SetHTTPConfig(HTTPRequestConfig{WorkDir: t.TempDir()})
	ts.SetMutationLeaseManager(leaseMgr)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 9})
	cfg := ts.resolvedHTTPConfig(ctx)
	if cfg.BeforeRedirect == nil {
		t.Fatal("resolved HTTP config missing redirect lease hook")
	}
	postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://redirect.example/x", nil)
	if err := cfg.BeforeRedirect(ctx, postReq); err != nil {
		t.Fatalf("redirect POST lease acquisition failed: %v", err)
	}
	if got := leaseMgr.Status(1, "redirect.example"); len(got) != 1 || got[0].HolderIntentID != 9 {
		t.Fatalf("redirect target lease = %+v", got)
	}
	getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://readonly.example/x", nil)
	if err := cfg.BeforeRedirect(ctx, getReq); err != nil {
		t.Fatalf("redirect GET hook failed: %v", err)
	}
	if got := leaseMgr.Status(1, "readonly.example"); len(got) != 0 {
		t.Fatalf("GET redirect acquired a write lease: %+v", got)
	}
}

func TestLeaseGuardedToolPreservesIdentityAndRawInput(t *testing.T) {
	base := actool.Build(actool.Spec{
		Name: "Demo", Description: "desc", Schema: map[string]any{"type": "object"}, RawInput: true,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	wrapped := wrapToolsWithMutationLease([]actool.CoreTool{base}, nil)[0]
	if wrapped.Name() != "Demo" || wrapped.Description() != "desc" || !wrapped.IsReadOnly(nil) || wrapped.IsConcurrencySafe(nil) {
		t.Fatalf("lease wrapper changed tool identity/flags")
	}
	raw, ok := wrapped.(interface{ AcceptsRawInput() bool })
	if !ok || !raw.AcceptsRawInput() {
		t.Fatalf("lease wrapper lost AcceptsRawInput")
	}
}

func TestLeaseToolsStatusAndWait(t *testing.T) {
	m := newMutationLeaseManager(time.Minute, time.Now)
	if _, err := m.Acquire(1, "lease.example", 3); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(1)
	ts.SetMutationLeaseManager(m)

	// lease_status needs task context but not a graph store.
	res, err := ts.leaseStatusTool().Call(context.Background(), json.RawMessage(`{"host":"LEASE.example"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("lease_status failed: err=%v res=%s", err, res.Flatten())
	}
	var statusOut struct {
		Leases []MutationLeaseStatus `json:"leases"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &statusOut); err != nil {
		t.Fatalf("decode status: %v / %s", err, res.Flatten())
	}
	if len(statusOut.Leases) != 1 || statusOut.Leases[0].HolderIntentID != 3 || statusOut.Leases[0].TTLSeconds != 60 {
		t.Fatalf("lease_status output=%+v", statusOut)
	}
	noTask := NewToolSet(nil, "worker")
	res, err = noTask.leaseStatusTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "任务上下文") {
		t.Fatalf("want task-context error, got err=%v res=%s", err, res.Flatten())
	}

	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1, IntentID: 4})
	waitRes, err := ts.waitForLeaseTool().Call(ctx, json.RawMessage(`{"host":"free.example","max_wait_seconds":9999}`), nil)
	if err != nil || waitRes.IsError {
		t.Fatalf("wait_for_lease failed: err=%v res=%s", err, waitRes.Flatten())
	}
	var waitOut map[string]any
	if err := json.Unmarshal([]byte(waitRes.Flatten()), &waitOut); err != nil {
		t.Fatal(err)
	}
	if waitOut["acquired"] != true || waitOut["host"] != "free.example" {
		t.Fatalf("wait output=%s", waitRes.Flatten())
	}
	if got := waitOut["max_wait_seconds"].(float64); got != 300 {
		t.Fatalf("max_wait_seconds not clamped to 300: %v", got)
	}
}

func TestWorkerExecuteReleasesIntentLease(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("lease release", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddNode("intent", map[string]any{"summary": "write test"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	leaseMgr := newMutationLeaseManager(time.Minute, time.Now)
	if _, err := leaseMgr.Acquire(task.ID, "worker-release.example", intentID); err != nil {
		t.Fatal(err)
	}
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}
	worker := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 3)
	ctx := WithTaskRuntime(context.Background(), TaskRuntimeServices{MutationLeases: leaseMgr})
	_, _, err = worker.Execute(ctx, "test-worker", task.ID, nil, store, &db.Node{ID: intentID, Payload: []byte(`{"summary":"write test"}`)}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if st := leaseMgr.Status(task.ID, ""); len(st) != 0 {
		t.Fatalf("intent lease not released on worker return: %+v", st)
	}
}

func TestGraphOverviewMutationLeases(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("lease overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	leaseMgr := newMutationLeaseManager(time.Minute, time.Now)
	ts.SetMutationLeaseManager(leaseMgr)

	if _, ok := ts.graphOverviewData()["mutation_leases"]; ok {
		t.Fatal("mutation_leases should be omitted when no active lease exists")
	}
	if _, err := leaseMgr.Acquire(task.ID, "b.example", 12); err != nil {
		t.Fatal(err)
	}
	if _, err := leaseMgr.Acquire(task.ID, "a.example", 11); err != nil {
		t.Fatal(err)
	}
	out := ts.graphOverviewData()
	leases, ok := out["mutation_leases"].([]map[string]any)
	if !ok || len(leases) != 2 {
		t.Fatalf("mutation_leases=%#v", out["mutation_leases"])
	}
	if leases[0]["host"] != "a.example" || leases[1]["host"] != "b.example" {
		t.Fatalf("mutation_leases not sorted: %#v", leases)
	}
	if leases[0]["holder_intent_id"] != int64(11) {
		t.Fatalf("holder=%v", leases[0]["holder_intent_id"])
	}
	projected := ts.plannerOverviewData()
	if _, ok := projected["mutation_leases"]; !ok {
		t.Fatal("plannerOverviewData dropped mutation_leases")
	}
}

func TestMutationLeaseToolSeedsAndIntentFlag(t *testing.T) {
	seeds := map[string][]string{}
	for _, s := range BuiltinToolSeeds() {
		seeds[s.Key] = s.Agents
	}
	hasAgent := func(list []string, want string) bool {
		for _, a := range list {
			if a == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"mainagent", "planner", "worker"} {
		if !hasAgent(seeds["lease_status"], want) {
			t.Fatalf("lease_status missing default agent %s: %v", want, seeds["lease_status"])
		}
	}
	if !hasAgent(seeds["wait_for_lease"], "worker") {
		t.Fatalf("wait_for_lease missing worker binding: %v", seeds["wait_for_lease"])
	}

	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("intent lease flag", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	id, err := ts.addOneIntent(intentItem{Summary: "wait for host", WaitForLease: true})
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("node: %v", err)
	}
	var payload map[string]any
	_ = json.Unmarshal(node.Payload, &payload)
	if payload["wait_for_lease"] != true {
		t.Fatalf("wait_for_lease not persisted: %s", node.Payload)
	}
	schema := ts.addIntent().InputSchema()
	props, _ := schema["properties"].(map[string]any)
	if props["wait_for_lease"] == nil {
		t.Fatalf("add_intent schema missing wait_for_lease: %#v", schema)
	}
}
