package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorkerToolBM25PureWebDefersIntranetTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	intent := &db.Node{
		ID:      101,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"检查评论区反射型 XSS"}`),
	}

	def := applyWorkerToolSelection(NewToolSet(nil, "worker"), intent, tools, DeferredInfo{})
	deferredSet := map[string]bool{}
	for _, name := range def.Deferred {
		deferredSet[name] = true
	}
	globalSet := map[string]bool{}
	for _, name := range def.GlobalNames {
		globalSet[name] = true
	}

	for _, wantDeferred := range []string{"db_inspect", "ssh_exec", "pivot_open", "credential_list", "listener_start"} {
		if !deferredSet[wantDeferred] {
			t.Errorf("%s should be deferred for pure Web XSS intent, got Deferred=%v", wantDeferred, def.Deferred)
		}
		if !globalSet[wantDeferred] {
			t.Errorf("%s should be listed in GlobalNames, got GlobalNames=%v", wantDeferred, def.GlobalNames)
		}
		if def.Unlock == nil || !def.Unlock.Has(wantDeferred) {
			t.Errorf("%s should be unlocked for ExecuteExtraTool", wantDeferred)
		}
	}

	for _, wantActive := range []string{"http_request", "python_exec", "record_fact", "net_probe", "Bash", "Read"} {
		if deferredSet[wantActive] {
			t.Errorf("core tool %s must remain active, got Deferred=%v", wantActive, def.Deferred)
		}
	}
	for _, wantDeferred := range []string{
		"business_probe", "business_health", "business_hypotheses",
		"application_model_set", "application_model_list",
		"whitebox_scan", "lookup_intel",
	} {
		if !deferredSet[wantDeferred] {
			t.Errorf("domain tool %s should be deferred for pure Web XSS intent, got Deferred=%v", wantDeferred, def.Deferred)
		}
	}
}

func TestWorkerToolBM25BusinessIntentUnlocksBusinessTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	intent := &db.Node{
		ID:      104,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"测试订单越权与租户隔离的业务逻辑，建立应用模型并做差分验证"}`),
	}
	def := applyWorkerToolSelection(NewToolSet(nil, "worker"), intent, tools, DeferredInfo{})
	deferredSet := map[string]bool{}
	for _, name := range def.Deferred {
		deferredSet[name] = true
	}
	for _, wantActive := range []string{"business_probe", "business_hypotheses", "application_model_set"} {
		if deferredSet[wantActive] {
			t.Errorf("%s should be unlocked by business intent, got Deferred=%v", wantActive, def.Deferred)
		}
	}
}

func TestWorkerToolBM25IntranetIntentKeepsMatchedAndFamilyTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tools := append(ts.WorkerTools(), defaultToolsExcept("MultiEdit", "Glob", "Grep")...)
	intent := &db.Node{
		ID:      102,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"经 SSH 跳板连接内网 MySQL 数据库检查凭据"}`),
	}

	def := applyWorkerToolSelection(NewToolSet(nil, "worker"), intent, tools, DeferredInfo{})
	deferredSet := map[string]bool{}
	for _, name := range def.Deferred {
		deferredSet[name] = true
	}

	for _, wantActive := range []string{
		"pivot_open",
		"pivot_env",
		"ssh_exec",
		"db_inspect",
		"credential_list",
		"credential_matrix",
		"channel_list",
	} {
		if deferredSet[wantActive] {
			t.Errorf("%s should stay active for intranet SSH/MySQL/credential intent, got Deferred=%v", wantActive, def.Deferred)
		}
	}
}

func TestExtractIntentQueryTextIgnoresUntrustedKeys(t *testing.T) {
	intent := &db.Node{
		ID:   103,
		Kind: db.KindIntent,
		Payload: json.RawMessage(`{
			"summary": "验证首页搜索参数",
			"objective": "确认是否存在模板注入",
			"http_body": "ssh_exec db_inspect pivot_open mysql",
			"response": "listener_start credential_list",
			"activities": "redis postgres"
		}`),
	}

	got := extractIntentQueryText(intent)
	if !strings.Contains(got, "验证首页搜索参数") || !strings.Contains(got, "确认是否存在模板注入") {
		t.Fatalf("expected summary and objective in query text, got %q", got)
	}
	for _, forbidden := range []string{"ssh_exec", "db_inspect", "pivot_open", "listener_start", "credential_list", "redis"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("extractIntentQueryText leaked untrusted payload content %q in %q", forbidden, got)
		}
	}
	if extractIntentQueryText(nil) != "" {
		t.Fatal("nil intent should produce empty query text")
	}
}

type stubFootholds struct {
	rows []db.TaskFoothold
}

func (s stubFootholds) UpsertTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
	return in, nil
}
func (s stubFootholds) RegisterTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
	return in, nil
}
func (s stubFootholds) ListTaskFootholds(int64) ([]db.TaskFoothold, error) { return s.rows, nil }
func (s stubFootholds) UpdateTaskFootholdState(int64, string, int64, string, string) (bool, error) {
	return false, nil
}
func (s stubFootholds) AppendFootholdProbedCIDR(int64, string, int64, string) error { return nil }

func TestWorkerIntranetMountingFollowsTaskState(t *testing.T) {
	web := &db.Node{ID: 201, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"检查评论页反射型 XSS"}`)}
	if workerNeedsIntranetTools(NewToolSet(nil, "worker"), web) {
		t.Fatal("plain external web intent should not mount the intranet group")
	}

	toolset := NewToolSet(nil, "worker")
	toolset.SetTaskID(7)
	toolset.SetFootholdStore(stubFootholds{rows: []db.TaskFoothold{{TaskID: 7, PivotName: "p1", State: "active"}}})
	if !workerNeedsIntranetTools(toolset, web) {
		t.Fatal("active foothold must mount the intranet group")
	}

	fromText := &db.Node{ID: 202, Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"经跳板进入内网 10.20.30.0/24 横向"}`)}
	if !workerNeedsIntranetTools(NewToolSet(nil, "worker"), fromText) {
		t.Fatal("internal CIDR intent must mount the intranet group")
	}

	withCreds := NewToolSet(nil, "worker")
	withCreds.SetTaskID(7)
	creds := newFakeCredentialService()
	creds.items[1] = db.TaskCredential{ID: 1, TaskID: 7, Health: "unknown"}
	withCreds.SetCredentialService(creds)
	if !workerNeedsIntranetTools(withCreds, web) {
		t.Fatal("untested credential must mount the intranet group")
	}

	withAttempts := NewToolSet(nil, "worker")
	withAttempts.SetTaskID(7)
	withAttempts.SetCredentialService(&attemptRecordingService{
		fakeCredentialService: newFakeCredentialService(),
		attempts:              []db.CredentialAttempt{{CredentialID: 9, Status: db.AttemptUntested}},
	})
	if !workerNeedsIntranetTools(withAttempts, web) {
		t.Fatal("untested credential_attempts cell must mount the intranet group")
	}
}

func TestAssetNeedsIntranetToolset(t *testing.T) {
	port := 3306
	cases := []struct {
		name  string
		asset *db.Asset
		want  bool
	}{
		{"private ip", &db.Asset{IP: "10.1.2.3"}, true},
		{"public ip", &db.Asset{IP: "203.0.113.9"}, false},
		{"via zone", &db.Asset{Domain: "app.example", NetworkZone: "task:1:via:4"}, true},
		{"db port", &db.Asset{IP: "203.0.113.9", Port: &port}, true},
		{"web port", &db.Asset{IP: "203.0.113.9", Port: new(443)}, false},
	}
	for _, tc := range cases {
		if got := assetNeedsIntranetToolset(tc.asset); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestWorkerDeferredMapsDropRetiredTools(t *testing.T) {
	for _, name := range []string{"session_login", "ssrf_encode", "upload_probe", "injection_probe", "ssh_file_write", "ssh_process"} {
		if deferredWorkerDomainTools[name] || intranetWorkerTools[name] {
			t.Fatalf("retired/opt-in tool %s still has a worker deferred mapping", name)
		}
	}
}

func TestRenderFallbackToolsAreOptInOnly(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	for _, name := range []string{"net_probe", "web_recon", "ssh_file_write", "ssh_process"} {
		if !defaultUnbound[name] {
			t.Fatalf("%s must be opt-in only", name)
		}
	}
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key == "net_probe" || seed.Key == "web_recon" || seed.Key == "ssh_file_write" || seed.Key == "ssh_process" {
			if len(seed.Agents) != 0 {
				t.Fatalf("%s default agents = %v, want none", seed.Key, seed.Agents)
			}
		}
	}
	names := map[string]bool{}
	for _, tool := range ts.IntranetTools() {
		names[tool.Name()] = true
	}
	if !names["net_probe"] {
		t.Fatal("net_probe fallback implementation must stay available in IntranetTools")
	}
	if names["web_recon"] {
		t.Fatal("web_recon should not be in IntranetTools")
	}
}
