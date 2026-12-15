package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func seedTrafficExchangeRaw(
	t *testing.T, tr *traffic.Traffic, id string, taskID, ts int64,
	method, rawURL, contentType, body string, extraHeaders ...string,
) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\nHost: %s\n", method, u.RequestURI(), u.Host)
	if contentType != "" {
		fmt.Fprintf(&head, "Content-Type: %s\n", contentType)
	}
	for _, line := range extraHeaders {
		head.WriteString(line)
		head.WriteByte('\n')
	}
	reqHead := head.String()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,intent_id)
VALUES(?,?,?,?,?,?,200,?,?,?, '',?,0)`,
		id, ts, u.Hostname(), strings.ToUpper(method), u.EscapedPath(), rawURL, contentType, len(body), 2, taskID); err != nil {
		t.Fatalf("seed exchange: %v", err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, reqHead, []byte(body), "HTTP 200\n", []byte("ok")); err != nil {
		t.Fatalf("seed exchange body: %v", err)
	}
}

func seedTrafficExchange(t *testing.T, tr *traffic.Traffic, id string, taskID, ts int64, method, rawURL, contentType, body string) {
	t.Helper()
	seedTrafficExchangeRaw(t, tr, id, taskID, ts, method, rawURL, contentType, body)
}

func seedTrafficExchangeWithoutBody(t *testing.T, tr *traffic.Traffic, id string, taskID, ts int64, rawURL string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,intent_id)
VALUES(?,?,?,?,?,?,200,'',0,0,'',?,0)`, id, ts, u.Hostname(), "GET", u.EscapedPath(), rawURL, taskID); err != nil {
		t.Fatalf("seed exchange without body: %v", err)
	}
}

func newApplicationModelTrafficServer(t *testing.T) (*Server, *traffic.Traffic) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	tr, err := traffic.Open(filepath.Join(m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic = tr
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		cancel()
		stopAllServerTasks(s, m)
	})
	return s, tr
}

func newTrafficModelTask(t *testing.T, s *Server) int64 {
	t.Helper()
	task, err := s.m.CreateTask("application model traffic", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil || taskID <= 0 {
		t.Fatalf("invalid task id %q: %v", task.ID, err)
	}
	return taskID
}

func callTrafficModelTool(t *testing.T, s *Server, ctx context.Context, payload any) (map[string]any, string, bool) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.toolApplicationModelFromTraffic().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("application_model_from_traffic call error: %v", err)
	}
	text := res.Flatten()
	if res.IsError {
		return nil, text, true
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode tool result: %v\n%s", err, text)
	}
	return out, text, false
}

func TestExtractTrafficApplicationModelNormalizesAndSanitizes(t *testing.T) {
	exchanges := []traffic.ExchangeMeta{
		{ID: "1", Method: "GET", URL: "http://app.test/api/orders/42?order_id=99&page=2&token=QUERYSECRET#frag"},
		{ID: "2", Method: "post", URL: "http://app.test/api/users/550e8400-e29b-41d4-a716-446655440000"},
		{ID: "3", Method: "PUT", URL: "http://app.test/api/orders/42"},
		{ID: "4", Method: "GET", URL: "http://app.test/health"},
		{ID: "5", Method: "DELETE", URL: "http://app.test/api/items/7"},
	}
	requests := map[string]string{
		"1": "GET /api/orders/42?order_id=99&page=2&token=QUERYSECRET HTTP/1.1\nHost: app.test\nAuthorization: Bearer AUTH_SECRET\nCookie: sid=COOKIE_SECRET\n\n",
		"2": "POST /api/users/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nrole=admin&password=FORM_SECRET&status=active",
		"3": "PUT /api/orders/42 HTTP/1.1\nHost: app.test\nContent-Type: application/json\n\n{\"name\":\"JSONSECRET\",\"order_id\":\"OBJSECRET\",\"password\":\"JSONPASS\",\"items\":[]}",
		"4": "GET /health HTTP/1.1\nHost: app.test\n\n",
		"5": "DELETE /api/items/7 HTTP/1.1\nHost: app.test\n\n",
	}
	load := func(id string) (string, string, error) {
		req, ok := requests[id]
		if !ok {
			return "", "", errors.New("missing request")
		}
		return req, "", nil
	}
	draft := extractTrafficApplicationModel(exchanges, load)
	if draft.Scanned != 5 || draft.Parsed != 5 || draft.Skipped != 0 {
		t.Fatalf("counts=%d/%d/%d", draft.Scanned, draft.Parsed, draft.Skipped)
	}
	if draft.Source != "traffic" || draft.Provenance["endpoints"] != "traffic" || draft.Provenance["objects"] != "traffic" {
		t.Fatalf("provenance=%v source=%q", draft.Provenance, draft.Source)
	}
	byKey := map[string]db.ApplicationEndpoint{}
	for _, ep := range draft.Endpoints {
		byKey[ep.Method+" "+ep.Path] = ep
	}
	wantPaths := map[string]string{
		"GET /api/orders/{id}":   "orders",
		"POST /api/users/{id}":   "users",
		"PUT /api/orders/{id}":   "orders",
		"GET /health":            "",
		"DELETE /api/items/{id}": "items",
	}
	if len(draft.Endpoints) != len(wantPaths) {
		t.Fatalf("endpoints=%+v", draft.Endpoints)
	}
	for key, object := range wantPaths {
		ep, ok := byKey[key]
		if !ok {
			t.Fatalf("missing endpoint %q in %+v", key, draft.Endpoints)
		}
		if ep.Object != object {
			t.Fatalf("%s object=%q want %q", key, ep.Object, object)
		}
	}
	getOrders := byKey["GET /api/orders/{id}"]
	if strings.Join(getOrders.Params, ",") != "order_id,page" {
		t.Fatalf("GET orders params=%v", getOrders.Params)
	}
	putOrders := byKey["PUT /api/orders/{id}"]
	if strings.Join(putOrders.Params, ",") != "items,name,order_id" {
		t.Fatalf("PUT orders params=%v", putOrders.Params)
	}
	postUsers := byKey["POST /api/users/{id}"]
	if strings.Join(postUsers.Params, ",") != "role,status" {
		t.Fatalf("POST users params=%v", postUsers.Params)
	}

	objects := map[string]db.ApplicationObject{}
	for _, obj := range draft.Objects {
		objects[obj.Name] = obj
	}
	if objects["orders"].IDField != "order_id" || objects["users"].IDField != "id" || objects["items"].IDField != "id" {
		t.Fatalf("objects=%+v", draft.Objects)
	}
	if len(draft.Objects) != 3 {
		t.Fatalf("unexpected objects=%+v", draft.Objects)
	}

	blob, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, secret := range []string{"QUERYSECRET", "AUTH_SECRET", "COOKIE_SECRET", "FORM_SECRET", "JSONSECRET", "OBJSECRET", "JSONPASS", "42"} {
		if strings.Contains(text, secret) {
			t.Fatalf("draft leaked %q:\n%s", secret, text)
		}
	}
	for _, sensitive := range []string{"password", "token", "cookie", "authorization"} {
		if strings.Contains(strings.ToLower(text), sensitive) {
			t.Fatalf("draft contains sensitive param name %q:\n%s", sensitive, text)
		}
	}
}

func TestExtractTrafficApplicationModelSkipsBadAndTruncates(t *testing.T) {
	exchanges := []traffic.ExchangeMeta{
		{ID: "missing", Method: "GET", URL: "http://app.test/a"},
		{ID: "broken", Method: "GET", URL: "http://app.test/broken"},
		{ID: "connect", Method: "CONNECT", URL: "http://app.test/"},
		{ID: "good", Method: "GET", URL: "http://app.test/api/orders/1"},
	}
	load := func(id string) (string, string, error) {
		switch id {
		case "missing":
			return "", "", errors.New("no body")
		case "broken":
			return "GARBAGE", "", nil
		case "connect":
			return "CONNECT app.test:443 HTTP/1.1\nHost: app.test\n\n", "", nil
		default:
			return "GET /api/orders/1 HTTP/1.1\nHost: app.test\n\n", "", nil
		}
	}
	draft := extractTrafficApplicationModel(exchanges, load)
	if draft.Scanned != 4 || draft.Parsed != 1 || draft.Skipped != 3 {
		t.Fatalf("counts=%d/%d/%d", draft.Scanned, draft.Parsed, draft.Skipped)
	}
	if len(draft.Endpoints) != 1 || draft.Endpoints[0].Path != "/api/orders/{id}" {
		t.Fatalf("endpoints=%+v", draft.Endpoints)
	}

	empty := extractTrafficApplicationModel(nil, load)
	if empty.Endpoints == nil || len(empty.Endpoints) != 0 || empty.Objects == nil || len(empty.Objects) != 0 {
		t.Fatalf("empty draft=%+v", empty)
	}

	many := make([]traffic.ExchangeMeta, 0, 120)
	reqs := map[string]string{}
	for i := range 120 {
		id := fmt.Sprintf("e%d", i)
		path := fmt.Sprintf("/api/r%d/%d", i, 1000+i)
		many = append(many, traffic.ExchangeMeta{ID: id, Method: "GET", URL: "http://app.test" + path})
		reqs[id] = "GET " + path + " HTTP/1.1\nHost: app.test\n\n"
	}
	loadMany := func(id string) (string, string, error) { return reqs[id], "", nil }
	truncated := extractTrafficApplicationModel(many, loadMany)
	if !truncated.Truncated || len(truncated.Endpoints) != applicationModelTrafficMaxEndpoints || len(truncated.Objects) != applicationModelTrafficMaxObjects {
		t.Fatalf("truncated=%v endpoints=%d objects=%d", truncated.Truncated, len(truncated.Endpoints), len(truncated.Objects))
	}
	again := extractTrafficApplicationModel(many, loadMany)
	a, _ := json.Marshal(truncated)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("extraction is not deterministic")
	}
}

func TestApplicationModelFromTrafficToolDraftAndSecrets(t *testing.T) {
	s, tr := newApplicationModelTrafficServer(t)
	taskID := newTrafficModelTask(t, s)
	seedTrafficExchangeRaw(t, tr, "1", taskID, 100, "GET",
		"http://app.test/api/orders/42?order_id=99&page=2&token=QUERYSECRET",
		"", "", "Authorization: Bearer AUTH_SECRET", "Cookie: sid=COOKIE_SECRET")
	seedTrafficExchangeWithoutBody(t, tr, "2", taskID, 101, "http://app.test/api/broken/1")
	seedTrafficExchange(t, tr, "3", taskID, 102, "POST",
		"http://app.test/api/orders/42", "application/json",
		`{"password":"BODYSECRET","name":"demo"}`)

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	out, text, isErr := callTrafficModelTool(t, s, ctx, map[string]any{"host": "app.test"})
	if isErr {
		t.Fatalf("tool error: %s", text)
	}
	if out["model_name"] != "traffic" || out["source"] != "traffic" || out["saved"] != false {
		t.Fatalf("out=%s", text)
	}
	if out["scanned"] != float64(3) || out["parsed"] != float64(2) || out["skipped"] != float64(1) {
		t.Fatalf("counts wrong: %s", text)
	}
	note, _ := out["note"].(string)
	if !strings.Contains(note, "角色/租户/业务状态") || !strings.Contains(note, "不会自动执行差分请求") || !strings.Contains(note, "finding") {
		t.Fatalf("note=%q", note)
	}
	for _, secret := range []string{"QUERYSECRET", "AUTH_SECRET", "COOKIE_SECRET", "BODYSECRET", "42"} {
		if strings.Contains(text, secret) {
			t.Fatalf("tool output leaked %q: %s", secret, text)
		}
	}
	model, err := s.m.pg.GetApplicationModel(taskID, "traffic")
	if err != nil || model != nil {
		t.Fatalf("save=false wrote a model: %+v err=%v", model, err)
	}
}

func TestApplicationModelFromTrafficToolHostAndTaskIsolation(t *testing.T) {
	s, tr := newApplicationModelTrafficServer(t)
	taskA := newTrafficModelTask(t, s)
	taskB := newTrafficModelTask(t, s)
	seedTrafficExchange(t, tr, "a1", taskA, 100, "GET", "http://app.test/api/orders/1", "", "")
	seedTrafficExchange(t, tr, "a2", taskA, 101, "GET", "http://other.test/api/other/2", "", "")
	seedTrafficExchange(t, tr, "b1", taskB, 102, "GET", "http://app.test/api/users/3", "", "")

	ctxA := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskA})
	out, text, isErr := callTrafficModelTool(t, s, ctxA, map[string]any{})
	if isErr {
		t.Fatalf("tool error: %s", text)
	}
	if out["scanned"] != float64(2) {
		t.Fatalf("task isolation failed: %s", text)
	}
	if strings.Contains(text, "/api/users/{id}") {
		t.Fatalf("other task traffic leaked: %s", text)
	}
	out, text, isErr = callTrafficModelTool(t, s, ctxA, map[string]any{"host": "app.test"})
	if isErr || out["scanned"] != float64(1) || strings.Contains(text, "/api/other/{id}") {
		t.Fatalf("host filter failed: err=%v out=%s", isErr, text)
	}
}

func TestApplicationModelFromTrafficToolSaveAndMergeKeepsManualData(t *testing.T) {
	s, tr := newApplicationModelTrafficServer(t)
	taskID := newTrafficModelTask(t, s)
	seedTrafficExchange(t, tr, "1", taskID, 100, "GET",
		"http://app.test/api/orders/42?order_id=9", "", "")
	seedTrafficExchange(t, tr, "2", taskID, 101, "GET",
		"http://app.test/api/users/7", "", "")
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})

	out, text, isErr := callTrafficModelTool(t, s, ctx, map[string]any{"model_name": "draft", "save": true})
	if isErr || out["saved"] != true {
		t.Fatalf("save failed: err=%v out=%s", isErr, text)
	}
	saved, err := s.m.pg.GetApplicationModel(taskID, "draft")
	if err != nil || saved == nil {
		t.Fatalf("saved model=%+v err=%v", saved, err)
	}
	if saved.Source != "traffic" || saved.Provenance["endpoints"] != "traffic" || saved.Provenance["objects"] != "traffic" {
		t.Fatalf("saved source/provenance=%q %+v", saved.Source, saved.Provenance)
	}
	if len(saved.Roles) != 0 || len(saved.Tenants) != 0 || len(saved.States) != 0 || len(saved.Invariants) != 0 {
		t.Fatalf("traffic draft invented business semantics: %+v", saved)
	}
	if len(saved.Endpoints) != 2 || len(saved.Objects) != 2 {
		t.Fatalf("saved endpoints=%+v objects=%+v", saved.Endpoints, saved.Objects)
	}
	// Saving the same traffic again deduplicates.
	if _, text, isErr := callTrafficModelTool(t, s, ctx, map[string]any{"model_name": "draft", "save": true}); isErr {
		t.Fatalf("second save failed: %s", text)
	}
	saved, err = s.m.pg.GetApplicationModel(taskID, "draft")
	if err != nil || len(saved.Endpoints) != 2 || len(saved.Objects) != 2 {
		t.Fatalf("second save duplicated: %+v err=%v", saved, err)
	}

	// A pre-existing manual model must keep every manual section and field.
	if _, err := s.m.pg.UpsertApplicationModel(db.ApplicationModelInput{
		TaskID: taskID, Name: "manual", Platform: "web", Source: "agent",
		Roles:      []db.ApplicationRole{{Name: "user", Description: "buyer"}},
		Tenants:    []db.ApplicationTenant{{Name: "tenant-a"}},
		States:     []db.ApplicationState{{Name: "order"}},
		Invariants: []db.ApplicationInvariant{{Name: "points", Description: "积分不可重复累计"}},
		Objects: []db.ApplicationObject{{
			Name: "orders", IDField: "id", OwnerField: "user_id", TenantField: "tenant_id",
		}},
		Endpoints: []db.ApplicationEndpoint{{
			Method: "GET", Path: "/api/orders/{id}", Object: "orders", Role: "user",
		}},
		Provenance: map[string]string{
			"roles": "manual", "tenants": "manual", "objects": "manual", "endpoints": "manual",
		},
	}); err != nil {
		t.Fatal(err)
	}
	var findingsBefore int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&findingsBefore); err != nil {
		t.Fatal(err)
	}
	out, text, isErr = callTrafficModelTool(t, s, ctx, map[string]any{"model_name": "manual", "save": true})
	if isErr || out["saved"] != true {
		t.Fatalf("merge save failed: err=%v out=%s", isErr, text)
	}
	merged, err := s.m.pg.GetApplicationModel(taskID, "manual")
	if err != nil || merged == nil {
		t.Fatalf("merged model=%+v err=%v", merged, err)
	}
	if merged.Platform != "web" || merged.Source != "agent" || len(merged.Roles) != 1 || len(merged.Tenants) != 1 ||
		len(merged.States) != 1 || len(merged.Invariants) != 1 {
		t.Fatalf("manual metadata lost: %+v", merged)
	}
	for _, section := range []string{"roles", "tenants", "objects", "endpoints"} {
		if merged.Provenance[section] != "manual" {
			t.Fatalf("provenance %s overwritten: %+v", section, merged.Provenance)
		}
	}
	if len(merged.Endpoints) != 2 || len(merged.Objects) != 2 {
		t.Fatalf("merge counts endpoints=%+v objects=%+v", merged.Endpoints, merged.Objects)
	}
	foundManualEP := false
	for _, ep := range merged.Endpoints {
		if ep.Path == "/api/orders/{id}" && ep.Method == "GET" {
			foundManualEP = true
			if ep.Role != "user" {
				t.Fatalf("manual endpoint overwritten: %+v", ep)
			}
		}
	}
	if !foundManualEP {
		t.Fatalf("manual endpoint lost: %+v", merged.Endpoints)
	}
	foundManualObj := false
	for _, obj := range merged.Objects {
		if obj.Name == "orders" {
			foundManualObj = true
			if obj.OwnerField != "user_id" || obj.TenantField != "tenant_id" || obj.IDField != "id" {
				t.Fatalf("manual object overwritten: %+v", obj)
			}
		}
	}
	if !foundManualObj {
		t.Fatalf("manual object lost: %+v", merged.Objects)
	}
	var findingsAfter int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&findingsAfter); err != nil {
		t.Fatal(err)
	}
	if findingsAfter != findingsBefore {
		t.Fatalf("findings changed: %d -> %d", findingsBefore, findingsAfter)
	}
}

func TestApplicationModelFromTrafficToolErrors(t *testing.T) {
	s, _ := newApplicationModelTrafficServer(t)
	taskID := newTrafficModelTask(t, s)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})

	_, text, isErr := callTrafficModelTool(t, s, context.Background(), map[string]any{})
	if !isErr || !strings.Contains(text, "任务上下文") {
		t.Fatalf("missing task context result=%q isErr=%v", text, isErr)
	}
	_, text, isErr = callTrafficModelTool(t, s, ctx, map[string]any{})
	if !isErr || !strings.Contains(text, "流量") {
		t.Fatalf("no traffic result=%q isErr=%v", text, isErr)
	}
	_, text, isErr = callTrafficModelTool(t, s, ctx, map[string]any{"host": "app.test:99999"})
	if !isErr || !strings.Contains(text, "host") {
		t.Fatalf("invalid host result=%q isErr=%v", text, isErr)
	}
	_, text, isErr = callTrafficModelTool(t, s, ctx, map[string]any{"model_name": strings.Repeat("x", 65)})
	if !isErr || !strings.Contains(text, "model_name") {
		t.Fatalf("invalid model_name result=%q isErr=%v", text, isErr)
	}
	res, err := s.toolApplicationModelFromTraffic().Call(ctx, json.RawMessage(`{`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "JSON") {
		t.Fatalf("malformed JSON res=%v err=%v", res.Flatten(), err)
	}
}

func TestApplicationModelTrafficToolSeedBindingsAndHealth(t *testing.T) {
	s, _ := newApplicationModelTrafficServer(t)
	pg := s.m.pg
	const toolName = applicationModelFromTrafficToolName
	old, err := pg.GetTool(toolName)
	if err != nil || old == nil {
		t.Fatalf("tool not seeded on startup: %+v err=%v", old, err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
		_ = pg.RemoveAgentFromTool("custom-model-agent", toolName)
	})
	if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, toolName); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("application_model_traffic_tool_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedApplicationModelTrafficTools()
	row, err := pg.GetTool(toolName)
	if err != nil || row == nil {
		t.Fatalf("tool after seed=%+v err=%v", row, err)
	}
	for _, want := range []string{"worker", "planner"} {
		if !contains(row.Agents, want) {
			t.Fatalf("default agents=%v missing %s", row.Agents, want)
		}
	}
	for _, unwanted := range []string{"auto", "watchdog", "reporter"} {
		if contains(row.Agents, unwanted) {
			t.Fatalf("default agents=%v must not include %s", row.Agents, unwanted)
		}
	}
	const custom = "custom-model-agent"
	if err := pg.AddAgentToToolBinding(custom, []string{toolName}); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("application_model_traffic_tool_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedApplicationModelTrafficTools()
	row, err = pg.GetTool(toolName)
	if err != nil || row == nil {
		t.Fatalf("tool after second seed=%+v err=%v", row, err)
	}
	for _, want := range []string{"worker", "planner", custom} {
		if !contains(row.Agents, want) {
			t.Fatalf("custom binding not preserved: %v missing %s", row.Agents, want)
		}
	}
	if value, _, _ := pg.GetSetting("application_model_traffic_tool_v1"); value != "true" {
		t.Fatalf("seed flag=%q", value)
	}
	// The one-time flag makes the migration idempotent.
	if err := pg.RemoveAgentFromTool("worker", toolName); err != nil {
		t.Fatal(err)
	}
	s.seedApplicationModelTrafficTools()
	row, err = pg.GetTool(toolName)
	if err != nil || row == nil || contains(row.Agents, "worker") {
		t.Fatalf("seeded flag was not respected: %+v err=%v", row, err)
	}

	runtimeFound := false
	hostTools, _ := s.hostTools()
	for _, tool := range hostTools {
		if tool.Name() == toolName {
			runtimeFound = true
			break
		}
	}
	if !runtimeFound {
		t.Fatal("application_model_from_traffic missing from runtime host tools")
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tools/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tool health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var health struct {
		MissingRuntime  []string `json:"missing_runtime"`
		UnseededRuntime []string `json:"unseeded_runtime"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(append(append([]string{}, health.MissingRuntime...), health.UnseededRuntime...), ",")
	if strings.Contains(joined, toolName) {
		t.Fatalf("tool health reported %s as drift: %s", toolName, joined)
	}
}
