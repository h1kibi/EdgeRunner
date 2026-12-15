package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
)

// testRedisError satisfies the public redis.Error interface so classification
// can be checked without a live Redis server.
type testRedisError string

func (e testRedisError) Error() string { return string(e) }
func (testRedisError) RedisError()     {}

// fakeCredentialService is an in-memory CredentialService for tool-level tests.
type fakeCredentialService struct {
	next    int64
	items   map[int64]db.TaskCredential
	secrets map[int64]string
	results []string
}

func newFakeCredentialService() *fakeCredentialService {
	return &fakeCredentialService{next: 1, items: map[int64]db.TaskCredential{}, secrets: map[int64]string{}}
}

func (f *fakeCredentialService) List(int64) ([]db.TaskCredential, error) {
	out := make([]db.TaskCredential, 0, len(f.items))
	for _, c := range f.items {
		c.SecretCipher = nil
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeCredentialService) Get(_, id int64) (*db.TaskCredential, error) {
	c, ok := f.items[id]
	if !ok {
		return nil, nil
	}
	c.SecretCipher = nil
	return &c, nil
}

func (f *fakeCredentialService) Decrypt(_, id int64) (string, *db.TaskCredential, error) {
	c, ok := f.items[id]
	if !ok {
		return "", nil, errFakeCredentialMissing
	}
	c.SecretCipher = nil
	return f.secrets[id], &c, nil
}

func (f *fakeCredentialService) StoreCandidate(_ int64, in db.TaskCredential, plaintext string) (db.TaskCredential, error) {
	for id, c := range f.items {
		if c.Role == in.Role && c.Kind == in.Kind && c.Username == in.Username && c.Endpoint == in.Endpoint {
			f.secrets[id] = plaintext
			return c, nil
		}
	}
	in.ID = f.next
	f.next++
	f.items[in.ID] = in
	f.secrets[in.ID] = plaintext
	return in, nil
}

func (f *fakeCredentialService) AddReferenced(_ context.Context, _ int64, in db.TaskCredential, _ int64) (db.TaskCredential, error) {
	return f.StoreCandidate(0, in, "from-source")
}

func (f *fakeCredentialService) CheckBreaker(_, _ int64, _ time.Time) (bool, string, error) {
	return true, "", nil
}

func (f *fakeCredentialService) RecordResult(_, id int64, status string, _ time.Time) error {
	f.results = append(f.results, status)
	if status == "ok" {
		c := f.items[id]
		c.Health = "ok"
		f.items[id] = c
	}
	return nil
}

func (f *fakeCredentialService) CredentialAttemptCount(_, _ int64, _ string, _ int, _ string) (int, error) {
	return 0, nil
}

func (f *fakeCredentialService) CredentialAttemptCountCell(_, _ int64, _ string, _ int, _ string, _ db.CredentialCellKey) (int, error) {
	return 0, nil
}

type fakeCredentialError string

func (e fakeCredentialError) Error() string { return string(e) }

const errFakeCredentialMissing = fakeCredentialError("credential not found")

func TestRepairDBTextGB18030AndMojibake(t *testing.T) {
	gb := []byte{0xD6, 0xD0, 0xCE, 0xC4} // “中文” in GB18030
	if got := repairDBText(string(gb)); got != "中文" {
		t.Fatalf("GB18030 repair = %q, want 中文", got)
	}
	mojibake := "ä¸­æ–‡"
	if got := repairDBText(mojibake); got != "中文" {
		t.Fatalf("mojibake repair = %q, want 中文", got)
	}
	if got := repairDBText("plain ascii"); got != "plain ascii" {
		t.Fatalf("ascii changed: %q", got)
	}
}

func TestReadOnlySQLAndBoundedQuery(t *testing.T) {
	for _, q := range []string{
		"SELECT id FROM users LIMIT 10",
		"select * from t",
		"SHOW TABLES",
		"EXPLAIN SELECT 1",
	} {
		if !isReadOnlySQL(q) {
			t.Errorf("read-only query rejected: %q", q)
		}
	}
	for _, q := range []string{
		"DELETE FROM users",
		"SELECT 1; DROP TABLE users",
		"UPDATE t SET a=1",
		"select * from t for update",
		"SELECT * FROM t WHERE x=1 -- comment",
		"INSERT INTO t VALUES (1)",
	} {
		if isReadOnlySQL(q) {
			t.Errorf("unsafe query accepted: %q", q)
		}
	}
	got := boundReadOnlyQuery("SELECT a FROM t", 20, "mysql")
	if !strings.Contains(got, "LIMIT 5000") || !strings.Contains(got, "LIMIT 20") {
		t.Fatalf("bounded query = %q, want inner 5000 and outer 20", got)
	}
	if got := boundReadOnlyQuery("SHOW TABLES", 20, "mysql"); got != "SHOW TABLES" {
		t.Fatalf("SHOW was wrapped: %q", got)
	}
	mssql := boundReadOnlyQuery("SELECT a FROM t", 20, "mssql")
	if !strings.Contains(mssql, "TOP 20") {
		t.Fatalf("mssql bounded query = %q", mssql)
	}
}

func TestScrubToolInputRedactsCredentialSecrets(t *testing.T) {
	in := json.RawMessage(`{"summary":"cfg","credential_candidates":[{"username":"admin","secret":"S3cr3t!"}]}`)
	out := string(intercept.RedactAuditInput("record_fact", in))
	if strings.Contains(out, "S3cr3t!") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("credential candidate secret not scrubbed: %s", out)
	}
	add := json.RawMessage(`{"role":"admin","kind":"password","password":"S3cr3t!","endpoint":"http://x"}`)
	if out := string(intercept.RedactAuditInput("credential_add", add)); strings.Contains(out, "S3cr3t!") {
		t.Fatalf("credential_add password not scrubbed: %s", out)
	}
	plain := json.RawMessage(`{"q":"SELECT password FROM t"}`)
	if out := string(intercept.RedactAuditInput("db_inspect", plain)); !strings.Contains(out, "SELECT password") {
		t.Fatalf("normal text was altered: %s", out)
	}
}

func TestListenerManagerCapturesAndStops(t *testing.T) {
	m := NewListenerManager()
	defer m.CloseTask(7)
	info, err := m.Start(7, "cb", "127.0.0.1", 0, "10.0.0.5", "")
	if err != nil {
		// Port 0 is outside the tool's 1024-65535 rule but the manager accepts it for
		// tests that need an ephemeral port; if the implementation tightens this,
		// pick a fixed high port instead.
		t.Fatalf("start: %v", err)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(info.Port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	_, _ = conn.Write([]byte("GET /?x=1 HTTP/1.1\r\nHost: t\r\n\r\n"))
	conn.Close()
	deadline := time.Now().Add(3 * time.Second)
	var sessions []ListenerSession
	for time.Now().Before(deadline) {
		snapshot, serr := m.Sessions(7, "cb", 10)
		if serr != nil {
			t.Fatal(serr)
		}
		sessions = snapshot.Sessions
		if len(sessions) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	if sessions[0].Ref != "listener:cb:1" || !strings.Contains(sessions[0].Preview, "GET /?x=1") {
		t.Fatalf("unexpected session: %+v", sessions[0])
	}
	final, err := m.Stop(7, "cb")
	if err != nil || final.SessionCount != 1 {
		t.Fatalf("stop = %+v err=%v", final, err)
	}
	if _, err := m.Stop(7, "cb"); err == nil {
		t.Fatal("second stop accepted")
	}
}

func TestListenerRejectsWildcardAndLowPorts(t *testing.T) {
	m := NewListenerManager()
	if _, err := m.Start(1, "x", "0.0.0.0", 40000, "", ""); err == nil {
		t.Fatal("0.0.0.0 bind accepted")
	}
	if _, err := m.Start(1, "x", "127.0.0.1", 80, "", ""); err == nil {
		t.Fatal("privileged port accepted")
	}
	if _, err := m.Start(0, "x", "127.0.0.1", 40000, "", ""); err == nil {
		t.Fatal("listener without task accepted")
	}
}

func TestIntranetToolsRefuseWithoutWiring(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(5)
	for _, name := range []string{"pivot_open", "pivot_list", "pivot_close", "pivot_env", "foothold_report", "ssh_exec", "db_inspect", "tcp_send", "credential_list", "credential_add", "credential_verify", "net_probe"} {
		var tool actool.CoreTool
		for _, candidate := range ts.IntranetTools() {
			if candidate.Name() == name {
				tool = candidate
				break
			}
		}
		if tool == nil {
			t.Fatalf("%s not registered", name)
		}
		res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("%s transport error: %v", name, err)
		}
		if !res.IsError {
			t.Fatalf("%s without wiring returned non-error: %s", name, res.Flatten())
		}
	}
}

func TestDBInspectRejectsWindowsProtocols(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(1)
	schema := ts.dbInspect().InputSchema()
	props := schema["properties"].(map[string]any)
	kindProps := props["kind"].(map[string]any)
	enum := kindProps["enum"].([]string)
	for _, value := range enum {
		if value == "smb" || value == "winrm" {
			t.Fatalf("db_inspect schema still exposes %s: %v", value, enum)
		}
	}
	for _, kind := range []string{"smb", "winrm"} {
		raw, _ := json.Marshal(map[string]any{"kind": kind, "host": "127.0.0.1"})
		res, err := ts.dbInspect().Call(context.Background(), raw, nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "mysql") {
			t.Fatalf("db_inspect %s accepted: err=%v result=%s", kind, err, res.Flatten())
		}
	}
}

func TestRecordFactCredentialCandidatesAreEncryptedAndRedacted(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("credential candidates", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.0.0.5", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddIntent(map[string]any{"summary": "read config"}, 5, []int64{assetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "Bash", IsError: false,
		Summary: "config", Detail: "DB_PASSWORD=Sup3rSecret! user=admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	creds := newFakeCredentialService()
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetOwnerNode(intentID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCredentialService(creds)

	input := `{"summary":"found db password Sup3rSecret!","detail":"DB_PASSWORD=Sup3rSecret!","source_activity_ids":[` +
		itoa64(activityID) + `],"credential_candidates":[{"source_activity_id":` + itoa64(activityID) +
		`,"username":"admin","secret":"Sup3rSecret!","endpoint":"http://10.0.0.5","protocol":"mysql","role":"db","kind":"password"}]}`
	res := callWrite(t, ts.recordFact(), input)
	if res.IsError {
		t.Fatalf("record_fact rejected: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "Sup3rSecret!") || !strings.Contains(res.Flatten(), "credential:1") {
		t.Fatalf("result leaked or failed to name credential: %s", res.Flatten())
	}
	factID := parseRecordedID(t, res.Flatten())
	node, err := store.GetNode(factID)
	if err != nil || node == nil {
		t.Fatalf("fact missing: %v", err)
	}
	if strings.Contains(string(node.Payload), "Sup3rSecret!") {
		t.Fatalf("plaintext secret persisted in fact payload: %s", node.Payload)
	}
	if !strings.Contains(string(node.Payload), "credential:1") {
		t.Fatalf("credential reference missing from payload: %s", node.Payload)
	}
	if len(creds.items) != 1 {
		t.Fatalf("credentials stored = %d, want 1", len(creds.items))
	}
	stored := creds.items[1]
	if stored.SourceAssetID == nil || *stored.SourceAssetID != assetID {
		t.Fatalf("candidate source asset = %v, want %d", stored.SourceAssetID, assetID)
	}
}

func TestRecordFactRejectsUnverifiedCredentialCandidate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("bad credential candidate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, _ := store.AddIntent(map[string]any{"summary": "read config"}, 5, nil, "worker")
	activityID, _ := store.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "Bash",
		Summary: "config", Detail: "user=admin",
	})
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetCredentialService(newFakeCredentialService())
	input := `{"summary":"claim","source_activity_ids":[` + itoa64(activityID) +
		`],"credential_candidates":[{"source_activity_id":` + itoa64(activityID) +
		`,"username":"admin","secret":"NotInSource!","role":"db","kind":"password"}]}`
	res := callWrite(t, ts.recordFact(), input)
	if !res.IsError || !strings.Contains(res.Flatten(), "逐字") {
		t.Fatalf("unverified candidate accepted: %s", res.Flatten())
	}
}

func TestCredentialListNeverReturnsPlaintext(t *testing.T) {
	creds := newFakeCredentialService()
	stored, _ := creds.StoreCandidate(0, db.TaskCredential{Role: "admin", Kind: "password", Username: "root", Endpoint: "http://10.0.0.5", Health: "ok"}, "TopSecret!")
	_ = stored
	ts := NewToolSet(nil, "")
	ts.SetTaskID(3)
	ts.SetCredentialService(creds)
	res, err := ts.credentialList().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("credential_list failed: %v %s", err, res.Flatten())
	}
	if strings.Contains(res.Flatten(), "TopSecret!") {
		t.Fatalf("credential_list leaked plaintext: %s", res.Flatten())
	}
	for _, field := range []string{"credential_id", "role", "kind", "username", "endpoint", "health"} {
		if !strings.Contains(res.Flatten(), field) {
			t.Fatalf("credential_list missing %s: %s", field, res.Flatten())
		}
	}
}

func TestCredentialAddRejectsPlaintext(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(3)
	ts.SetCredentialService(newFakeCredentialService())
	res, err := ts.credentialAdd().Call(context.Background(), json.RawMessage(`{"role":"admin","kind":"password","secret":"abc123"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "明文") {
		t.Fatalf("plaintext credential_add accepted: %v %s", err, res.Flatten())
	}
}

func TestCredentialVerifyRefusesQueryCredentials(t *testing.T) {
	creds := newFakeCredentialService()
	stored, _ := creds.StoreCandidate(3, db.TaskCredential{
		Role: "web", Kind: "password", Username: "alice",
		Endpoint: "https://login.example.invalid/", Health: "unknown",
	}, "fixture-secret")
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(creds)
	res := callAgentTool(t, newHTTPVerifyTool(tools), map[string]any{
		"credential_id": stored.ID, "endpoint": "https://login.example.invalid/", "method": "get",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "必须通过请求体提交凭据") {
		t.Fatalf("query-based login was not refused at input validation: %s", res.Flatten())
	}
}

func TestCredentialVerifyDoesNotFollowCredentialRedirect(t *testing.T) {
	const canary = "fixture-login-secret"
	requests := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.URL.Path
		if r.URL.Path == "/login" {
			w.Header().Set("Location", "/redirect?value="+canary)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}))
	defer server.Close()
	creds := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	endpoint := server.URL + "/login"
	cred, err := creds.StoreCandidate(3, db.TaskCredential{Endpoint: endpoint, Health: "unknown"}, canary)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(creds)
	tools.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }
	res := callAgentTool(t, newHTTPVerifyTool(tools), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
	if res.IsError || strings.Contains(res.Flatten(), canary) {
		t.Fatal("login failed or returned sensitive data")
	}
	select {
	case path := <-requests:
		if path != "/login" {
			t.Fatalf("first request path = %q", path)
		}
	default:
		t.Fatal("login request was not received")
	}
	select {
	case <-requests:
		t.Fatal("login followed a redirect")
	default:
	}
	if len(creds.results) != 0 {
		t.Fatalf("redirect changed credential health: %v", creds.results)
	}
}

func TestSessionLoginChecksEgressBeforeSendingSecret(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	creds := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	endpoint := server.URL + "/login"
	cred, err := creds.StoreCandidate(3, db.TaskCredential{Endpoint: endpoint, Health: "unknown"}, "fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(creds)
	tools.SetEgressGuard(egress.NewGuard())
	res := callAgentTool(t, newHTTPVerifyTool(tools), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
	if !res.IsError || !strings.Contains(res.Flatten(), "出站") {
		t.Fatalf("login did not surface egress rejection: %s", res.Flatten())
	}
	if requests != 0 {
		t.Fatalf("login sent %d requests after egress rejection", requests)
	}
	if len(creds.results) != 0 {
		t.Fatalf("egress rejection wrote credential health: %v", creds.results)
	}
}

func TestSessionLoginStopsAtPerTargetAttemptLimit(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	endpoint := server.URL + "/login"
	cred, err := svc.StoreCandidate(3, db.TaskCredential{Endpoint: endpoint, Health: "unknown"}, "fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	svc.used = 5
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(svc)
	tools.SetCredentialAttemptLimit(5)
	tools.loginEgressCheck = func(_ context.Context, _, _ string, _ int, _ string) error { return nil }
	res := callAgentTool(t, newHTTPVerifyTool(tools), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("credential_verify ignored the attempt cap: %s", res.Flatten())
	}
	if requests != 0 {
		t.Fatalf("credential_verify sent %d requests after the cap", requests)
	}
}

func TestWebReconParsesOpenAPIAndJS(t *testing.T) {
	doc := []byte(`{"openapi":"3.0.0","paths":{"/user/{id};v=1":{"get":{"parameters":[{"name":"id","in":"path"}],"security":[{"bearer":[]}]},"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}}}}}}`)
	endpoints, ok := parseOpenAPIDocument(doc, "http://x/openapi.json")
	if !ok || len(endpoints) != 2 {
		t.Fatalf("endpoints = %+v ok=%v", endpoints, ok)
	}
	foundPath := false
	for _, ep := range endpoints {
		if ep.Path == "/user/{id};v=1" && ep.Auth {
			foundPath = true
			if ep.Methods[0] != "GET" && ep.Methods[0] != "POST" {
				t.Fatalf("method = %v", ep.Methods)
			}
		}
	}
	if !foundPath {
		t.Fatalf("semicolon path or auth flag lost: %+v", endpoints)
	}
	js := []byte(`fetch("/api/v1/list"); var u="jdbc:mysql://10.0.0.7:3306/app"; var cfg={password:"JsSecret123"}`)
	if eps := parseJSEndpoints(js, "http://x/app.js"); len(eps) == 0 || eps[0].Path != "/api/v1/list" {
		t.Fatalf("js endpoints = %+v", eps)
	}
	clues := parseJSClues(js, "http://x/app.js")
	kinds := map[string]bool{}
	for _, c := range clues {
		kinds[fmtString(c["kind"])] = true
	}
	if !kinds["connection_string"] || !kinds["secret_like"] {
		t.Fatalf("js clues = %+v", clues)
	}
}

func TestEgressGuardRequiredForSocketTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetTaskID(3)
	ts.SetEgressGuard(nil)
	res, err := ts.tcpSend().Call(context.Background(), json.RawMessage(`{"host":"10.0.0.5","port":80,"payload":"x"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "出站保护") {
		t.Fatalf("tcp_send without guard: %v %s", err, res.Flatten())
	}
	ts.SetEgressGuard(egress.NewGuard())
	res, err = ts.tcpSend().Call(context.Background(), json.RawMessage(`{"host":"10.0.0.5","port":80,"payload":"x","pivot":"missing"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("tcp_send with unknown pivot: %v %s", err, res.Flatten())
	}
}

func TestDBInspectReportsDeadlineAsToolError(t *testing.T) {
	tools := NewToolSet(nil, "")
	tools.SetEgressGuard(egress.NewGuard())
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()

	res, err := tools.dbInspect().Call(ctx, json.RawMessage("{\"kind\":\"mysql\",\"host\":\"192.0.2.4\"}"), nil)
	if err != nil || !res.IsError {
		t.Fatalf("deadline must be a tool error, got %v, %s", err, res.Flatten())
	}
	var out struct {
		Error     string `json:"error"`
		ErrorKind string `json:"error_kind"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Error != "连接或查询超时" || out.ErrorKind != "net_err" {
		t.Fatalf("error = %q kind=%q, want deadline/net_err", out.Error, out.ErrorKind)
	}
}

func TestClassifyDBAttemptKeepsCategoriesApart(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus string
		wantKind   string
	}{
		{"mysql access denied", &mysql.MySQLError{Number: 1045, Message: "Access denied for user 'app'"}, db.AttemptFail, db.AttemptErrorAuthRejected},
		{"mysql database denied", &mysql.MySQLError{Number: 1044, Message: "Access denied for user 'app' to database 'x'"}, db.AttemptUnknown, db.AttemptErrorPermission},
		{"postgres invalid password", &pgconn.PgError{Code: "28P01", Message: "password authentication failed for user \"app\""}, db.AttemptFail, db.AttemptErrorAuthRejected},
		{"mssql login rejected", mssql.Error{Number: 18456, Message: "Login failed for user 'app'."}, db.AttemptFail, db.AttemptErrorAuthRejected},
		{"redis wrong password", testRedisError("WRONGPASS invalid username-password pair or user is disabled."), db.AttemptFail, db.AttemptErrorAuthRejected},
		{"text authentication stays unknown", errors.New("authentication failed while reading server settings"), db.AttemptUnknown, db.AttemptErrorUnknown},
		{"text access denied stays unknown", errors.New("Access denied for user 'app'"), db.AttemptUnknown, db.AttemptErrorUnknown},
		{"permission denied", errors.New("permission denied for table users"), db.AttemptUnknown, db.AttemptErrorPermission},
		{"unknown database", errors.New("Error 1049: Unknown database 'app'"), db.AttemptUnknown, db.AttemptErrorParameter},
		{"unreachable", errors.New("dial tcp 10.0.0.5:3306: i/o timeout"), db.AttemptNetErr, db.AttemptErrorTransport},
		{"protocol refused", errors.New("tls: handshake failure"), db.AttemptUnknown, db.AttemptErrorTargetDenied},
		{"unclassified", errors.New("driver returned an unexpected state"), db.AttemptUnknown, db.AttemptErrorUnknown},
		{"local parameter", localDBError(errors.New("mode 必须是 ping")), "", ""},
		{"post auth", postAuthError(errors.New("query failed")), db.AttemptOK, ""},
		{"post auth reconnect", postAuthError(&targetDialError{err: errors.New("dial tcp 10.0.0.5:5432: connect: connection refused")}), db.AttemptOK, ""},
		{"post auth local", postAuthError(localDBError(errors.New("mode 必须是 ping"))), db.AttemptOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, kind := classifyDBAttempt(tc.err)
			if status != tc.wantStatus || kind != tc.wantKind {
				t.Fatalf("classifyDBAttempt(%q) = %q/%q, want %q/%q", tc.err, status, kind, tc.wantStatus, tc.wantKind)
			}
		})
	}
	if kind := classifyDBErrorKind(errors.New("permission denied for table users")); kind != "permission_denied" {
		t.Fatalf("permission error kind = %q", kind)
	}
	if kind := classifyDBErrorKind(errors.New("Unknown database 'app'")); kind != "parameter" {
		t.Fatalf("parameter error kind = %q", kind)
	}
}

// Invalid modes and queries are local mistakes. They are rejected before a
// reservation, so no future post-Ping path can spend an attempt on them.
func TestDBInspectValidatesRequestBeforeReservation(t *testing.T) {
	cases := []struct {
		name  string
		kind  string
		mode  string
		query string
		want  string
	}{
		{"unknown mode", "postgres", "schemaa", "", "mode 必须是"},
		{"write query", "postgres", "query", "DELETE FROM users", "只允许单条只读查询"},
		{"empty query", "mysql", "query", " ", "查询为空"},
		{"forbidden redis command", "redis", "query", "HGETALL users", "禁止 HGETALL"},
		{"unknown redis command", "redis", "query", "KEYS *", "只允许"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, svc, cred := newReservingToolSet(t, "http://127.0.0.1:1/login")
			raw, _ := json.Marshal(map[string]any{
				"kind": tc.kind, "host": "127.0.0.1", "port": 5432,
				"credential_id": cred.ID, "mode": tc.mode, "query": tc.query,
			})
			res, err := ts.dbInspect().Call(context.Background(), raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), tc.want) {
				t.Fatalf("request validation = %s, want %q", res.Flatten(), tc.want)
			}
			svc.mu.Lock()
			defer svc.mu.Unlock()
			if len(svc.reservations) != 0 || len(svc.settled) != 0 || svc.released != 0 {
				t.Fatalf("local rejection touched the budget: reservations=%d settled=%+v released=%d",
					len(svc.reservations), svc.settled, svc.released)
			}
		})
	}
}

// A real PostgreSQL server proves the post-auth path: Ping authenticates, the
// read-only query then fails on a missing relation, and the attempt stays
// consumed instead of being refunded as a connection failure.
func TestDBInspectPostAuthQueryFailureConsumesAttempt(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("db inspect post auth", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newControlTestToolSet(t, d, task.ID)
	host, port, database, username, password := postgresTargetFromDSN(t)
	if _, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "pgreal", Mode: pivot.ModePortForward, Host: host, Port: port,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}

	svc := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	cred, err := svc.StoreCandidate(task.ID, db.TaskCredential{
		Role: "db", Kind: "password", Username: username, Protocol: "postgres",
	}, password)
	if err != nil {
		t.Fatal(err)
	}
	ts.SetCredentialService(svc)
	ts.SetCredentialAttemptLimit(5)

	raw, _ := json.Marshal(map[string]any{
		"kind": "postgres", "host": host, "port": port, "database": database,
		"username": username, "credential_id": cred.ID, "mode": "query",
		"pivot": "pgreal",
		"query": "SELECT * FROM table_that_does_not_exist_artex",
	})
	res, err := ts.dbInspect().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("missing relation query reported success: %s", res.Flatten())
	}
	if len(svc.settlements) != 1 {
		t.Fatalf("settlements = %+v, want one (result=%s used=%d)", svc.settlements, res.Flatten(), svc.used)
	}
	if got := svc.settlements[0]; got.status != db.AttemptOK || !got.consume {
		t.Fatalf("post-auth query failure settled as %+v, want consumed %s", got, db.AttemptOK)
	}
	if svc.used != 1 {
		t.Fatalf("post-auth query failure refunded the reservation: used=%d", svc.used)
	}
}

func postgresTargetFromDSN(t *testing.T) (host string, port int, database, username, password string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		t.Skipf("database DSN is not a URL: %s", dsn)
	}
	host = u.Hostname()
	port = 5432
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			t.Fatalf("database DSN port: %v", err)
		}
	}
	database = strings.TrimPrefix(u.Path, "/")
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	return host, port, database, username, password
}

// The MSSQL legacy-TLS fallback must not resubmit a credential that the first
// attempt already sent. Only prelogin/TLS failures are safe to retry.
func TestMSSQLFallbackOnlyBeforeLogin(t *testing.T) {
	login := mssql.Error{Number: 18456, Message: "Login failed for user 'sa'."}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"login rejected", login, false},
		{"login wrapped", fmt.Errorf("connect: %w", login), false},
		{"tls handshake", errors.New("TLS Handshake failed: tls: server selected unsupported protocol version 301"), true},
		{"prelogin read", errors.New("cannot read handshake packet: EOF"), true},
		{"encrypt negotiation", errors.New("encrypt negotiation failed"), true},
		{"generic reset", errors.New("connection reset by peer"), false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mssqlFallbackBeforeLogin(tc.err); got != tc.want {
				t.Fatalf("mssqlFallbackBeforeLogin(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// Secrets discovered by db_inspect are encrypted and referenced; the plaintext
// must not travel back to the caller in the hit record.
func TestDBSecretScanReturnsCredentialReferenceNotPlaintext(t *testing.T) {
	const secret = "fixture-db-secret-9c1a"
	svc := newFakeCredentialService()
	ts := &ToolSet{taskID: 3, creds: svc}
	exec := func(context.Context, string) ([]string, [][]any, error) {
		return []string{"id", "username", "password"}, [][]any{{"1", "alice", secret}}, nil
	}
	hits, captured := ts.scanSQLSecrets(context.Background(), nil, "mysql", []string{"users"}, exec, "10.0.0.9:3306")
	if captured != 1 || len(hits) != 1 {
		t.Fatalf("captured=%d hits=%+v", captured, hits)
	}
	if strings.Contains(fmt.Sprint(hits[0]), secret) {
		t.Fatalf("secret returned in hit: %+v", hits[0])
	}
	if hits[0]["credential_id"] == nil {
		t.Fatalf("hit has no credential reference: %+v", hits[0])
	}
	stored := false
	for _, value := range svc.secrets {
		if value == secret {
			stored = true
		}
	}
	if !stored {
		t.Fatalf("secret was not encrypted into the ledger: %+v", svc.secrets)
	}
}

func TestWebReconCluesRedactCapturedSecrets(t *testing.T) {
	const secret = "fixture-web-token-4f2b"
	svc := newFakeCredentialService()
	ts := &ToolSet{taskID: 3, creds: svc}
	clues := []map[string]any{{
		"kind": "secret_like", "field": "token", "value": secret, "source": "http://target.test/app.js",
	}}
	if captured := ts.captureWebReconClues("http://target.test", clues); captured != 1 {
		t.Fatalf("captured = %d, clues=%+v", captured, clues)
	}
	if strings.Contains(fmt.Sprint(clues[0]), secret) {
		t.Fatalf("captured clue still carries the secret: %+v", clues[0])
	}
	if clues[0]["credential_id"] == nil {
		t.Fatalf("captured clue has no credential reference: %+v", clues[0])
	}
}

type failingFootholdStore struct {
	upsertErr error
	seen      db.TaskFoothold
}

func (f *failingFootholdStore) UpsertTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
	f.seen = in
	if f.upsertErr != nil {
		return db.TaskFoothold{}, f.upsertErr
	}
	return in, nil
}
func (f *failingFootholdStore) RegisterTaskFoothold(in db.TaskFoothold) (db.TaskFoothold, error) {
	f.seen = in
	if f.upsertErr != nil {
		return db.TaskFoothold{}, f.upsertErr
	}
	return in, nil
}
func (*failingFootholdStore) ListTaskFootholds(int64) ([]db.TaskFoothold, error) { return nil, nil }
func (*failingFootholdStore) UpdateTaskFootholdState(int64, string, int64, string, string) (bool, error) {
	return false, nil
}
func (*failingFootholdStore) AppendFootholdProbedCIDR(int64, string, int64, string) error { return nil }

func TestRecordPivotFootholdNormalizesKindAndFailsOnStoreError(t *testing.T) {
	store := &failingFootholdStore{}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(9)
	tools.SetFootholdStore(store)

	if outcome, err := tools.recordPivotFoothold(&pivot.Session{ID: 1, Name: "bridge", Mode: pivot.ModeHTTPBridge}, pivotEntry{}, 42, "", ""); err != nil || !outcome.Registered {
		t.Fatalf("unexpected outcome=%+v err=%v", outcome, err)
	}
	if store.seen.Kind != "webshell" || store.seen.Privilege != "user" {
		t.Fatalf("foothold = %+v, want kind=webshell privilege=user", store.seen)
	}

	store.upsertErr = errors.New("database read-only")
	if _, err := tools.recordPivotFoothold(&pivot.Session{ID: 2, Name: "fwd", Mode: pivot.ModePortForward}, pivotEntry{}, 42, "", ""); err == nil {
		t.Fatal("expected persistence error to propagate")
	}
	if store.seen.Kind != "rce_shell" {
		t.Fatalf("port_forward kind = %q, want rce_shell", store.seen.Kind)
	}
}

func fmtString(v any) string {
	s, _ := v.(string)
	return s
}

func TestControlPointRegistrationBindsCurrentFoothold(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("control point registration", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	entry, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.20.30.9", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	fh, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: entry, Kind: "ssh", PivotName: "fh-db",
		State: "active", InstanceEpoch: 12345,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	ts.SetFootholdStore(d)

	wantZone := "task:" + strconv.FormatInt(task.ID, 10) + ":via:fh:" + strconv.FormatInt(fh.ID, 10)
	ipReg, err := ts.registerControlPoint(controlPoint{
		Kind: "db_exec", Host: "10.20.30.50", Port: 5432, Service: "postgres",
		Username: "archive", Pivot: "fh-db", PivotEpoch: fh.InstanceEpoch,
		Fingerprint: dbEntryFingerprint("postgres", "archive", "10.20.30.50", 5432),
	})
	if err != nil || ipReg.AssetID <= 0 || ipReg.FootholdID <= 0 {
		t.Fatalf("ip registration = %+v err=%v", ipReg, err)
	}
	if ipReg.NetworkZone != wantZone || ipReg.ViaFootholdID != fh.ID || ipReg.ViaAssetID != entry {
		t.Fatalf("ip registration = %+v, want zone=%q viaAsset=%d viaFoothold=%d", ipReg, wantZone, entry, fh.ID)
	}
	ipID := ipReg.AssetID
	ipRows, err := d.Assets().GetByIDs([]int64{ipID})
	if err != nil || len(ipRows) != 1 {
		t.Fatalf("ip asset = %+v err=%v", ipRows, err)
	}
	if ipRows[0].NetworkZone != wantZone {
		t.Fatalf("ip zone = %q, want %q", ipRows[0].NetworkZone, wantZone)
	}
	if ipRows[0].ViaFootholdID == nil || *ipRows[0].ViaFootholdID != fh.ID {
		t.Fatalf("ip via_foothold_id = %v, want %d", ipRows[0].ViaFootholdID, fh.ID)
	}
	if ipRows[0].ViaAssetID == nil || *ipRows[0].ViaAssetID != entry {
		t.Fatalf("ip via_asset_id = %v, want %d", ipRows[0].ViaAssetID, entry)
	}

	svcReg, err := ts.registerControlPoint(controlPoint{
		Kind: "db_exec", Host: "db-reg.example", Port: 6379, Service: "redis",
		Username: "archive", Pivot: "fh-db", PivotEpoch: fh.InstanceEpoch,
		Fingerprint: dbEntryFingerprint("redis", "archive", "db-reg.example", 6379),
	})
	if err != nil || svcReg.AssetID <= 0 || svcReg.FootholdID <= 0 {
		t.Fatalf("service registration = %+v err=%v", svcReg, err)
	}
	svcRows, err := d.Assets().GetByIDs([]int64{svcReg.AssetID})
	if err != nil || len(svcRows) != 1 {
		t.Fatalf("service asset = %+v err=%v", svcRows, err)
	}
	if svcRows[0].NetworkZone != wantZone {
		t.Fatalf("service zone = %q, want %q", svcRows[0].NetworkZone, wantZone)
	}
	if svcRows[0].ViaFootholdID == nil || *svcRows[0].ViaFootholdID != fh.ID {
		t.Fatalf("service via_foothold_id = %v, want %d", svcRows[0].ViaFootholdID, fh.ID)
	}
	if svcRows[0].Domain != "db-reg.example" || svcRows[0].ServiceName != "redis" {
		t.Fatalf("service = %+v", svcRows[0])
	}
	if svcRows[0].Port == nil || *svcRows[0].Port != 6379 {
		t.Fatalf("service port = %v", svcRows[0].Port)
	}
}

// countingPGProxy forwards every accepted TCP connection to the real server.
// authenticated counts connections whose plaintext startup packet carries the
// login name, which is exactly one PostgreSQL authentication submission. A
// plaintext connection may be preceded by an SSLRequest-only connection when
// sslmode=prefer falls back; that one never authenticates. killOn closes the
// pair once the byte sequence appears in the client-to-server stream.
func countingPGProxy(t *testing.T, target, killOn string) (string, func() int, func() int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var authed, total atomic.Int64
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			total.Add(1)
			go func(client net.Conn) {
				defer client.Close()
				upstream, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() {
					defer client.Close()
					defer upstream.Close()
					var seen []byte
					authenticated := false
					buf := make([]byte, 4096)
					for {
						n, err := client.Read(buf)
						if n > 0 {
							if _, werr := upstream.Write(buf[:n]); werr != nil {
								return
							}
							seen = append(seen, buf[:n]...)
							if !authenticated && bytes.Contains(seen, []byte("user\x00")) {
								authenticated = true
								authed.Add(1)
							}
							if len(seen) > 512 {
								seen = seen[len(seen)-512:]
							}
							if killOn != "" && bytes.Contains(seen, []byte(killOn)) {
								return
							}
						}
						if err != nil {
							return
						}
					}
				}()
				_, _ = io.Copy(client, upstream)
			}(client)
		}
	}()
	return listener.Addr().String(), func() int { return int(total.Load()) }, func() int { return int(authed.Load()) }
}

func dialThroughProxy(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, addr)
	}
}

// requirePlaintextPG skips wire-inspection tests when the server encrypts
// connections: the startup packet would not be visible to the proxy.
func requirePlaintextPG(t *testing.T) {
	t.Helper()
	d := testDB(t)
	defer d.Close()
	var ssl string
	if err := d.QueryRow("SHOW ssl").Scan(&ssl); err != nil {
		t.Skipf("cannot read server ssl mode: %v", err)
	}
	if ssl == "on" {
		t.Skip("server requires TLS; startup packets are not observable")
	}
}

// A real PostgreSQL rejection is classified from the driver error code, and the
// error text never repeats the submitted password.
func TestDBInspectPostgresAuthRejectionIsTyped(t *testing.T) {
	host, port, database, username, password := postgresTargetFromDSN(t)
	ts := NewToolSet(nil, "")
	wrong := password + "-wrong"
	_, err := ts.dbInspectPostgres(context.Background(), dialThroughProxy(net.JoinHostPort(host, strconv.Itoa(port))),
		host, port, database, username, wrong, "ping", "", 20, "db:test")
	if err == nil {
		t.Fatal("wrong password was accepted")
	}
	status, kind := classifyDBAttempt(err)
	if status != db.AttemptFail || kind != db.AttemptErrorAuthRejected {
		t.Fatalf("real 28P01 classified as %q/%q: %v", status, kind, err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Fatalf("driver error echoed the password: %v", err)
	}
}

// One reservation covers one authentication: every statement of the attempt
// runs on the pinned connection, so the client opens exactly one connection.
func TestDBInspectPostgresPinsOneConnectionPerAttempt(t *testing.T) {
	requirePlaintextPG(t)
	host, port, database, username, password := postgresTargetFromDSN(t)
	target := net.JoinHostPort(host, strconv.Itoa(port))
	for _, tc := range []struct {
		name  string
		mode  string
		query string
	}{
		{"ping", "ping", ""},
		{"query", "query", "SELECT 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _, authenticated := countingPGProxy(t, target, "")
			ph, ppText, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			pp, _ := strconv.Atoi(ppText)
			ts := NewToolSet(nil, "")
			out, err := ts.dbInspectPostgres(context.Background(), dialThroughProxy(addr),
				ph, pp, database, username, password, tc.mode, tc.query, 20, "db:test")
			if err != nil || out["connected"] != true {
				t.Fatalf("dbInspectPostgres = %v err=%v", out, err)
			}
			if got := authenticated(); got != 1 {
				t.Fatalf("one attempt submitted authentication %d times, want 1", got)
			}
		})
	}
}

// A socket lost after the Ping must fail instead of silently dialing a second
// authenticating connection under the same reservation.
func TestDBInspectPostgresDoesNotReconnectAfterLostConnection(t *testing.T) {
	requirePlaintextPG(t)
	host, port, database, username, password := postgresTargetFromDSN(t)
	target := net.JoinHostPort(host, strconv.Itoa(port))
	addr, _, authenticated := countingPGProxy(t, target, "SELECT version()")
	ph, ppText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := strconv.Atoi(ppText)
	ts := NewToolSet(nil, "")
	_, err = ts.dbInspectPostgres(context.Background(), dialThroughProxy(addr),
		ph, pp, database, username, password, "query", "SELECT 1", 20, "db:test")
	if err == nil {
		t.Fatal("lost connection was reported as success")
	}
	if status, kind := classifyDBAttempt(err); status != db.AttemptOK {
		t.Fatalf("post-Ping socket loss classified as %q/%q, want a consumed auth", status, kind)
	}
	if got := authenticated(); got != 1 {
		t.Fatalf("reconnected after socket loss: %d authentications", got)
	}
}

// mysqlTestTarget points at a real MySQL server supplied by the environment.
// The lab fixture is labdb / lab / LabPass123!.
func mysqlTestTarget(t *testing.T) (string, int) {
	t.Helper()
	addr := strings.TrimSpace(os.Getenv("ARTEX_TEST_MYSQL_ADDR"))
	if addr == "" {
		t.Skip("set ARTEX_TEST_MYSQL_ADDR (127.0.0.1:13306 with labdb/lab/LabPass123!) for the real MySQL check")
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("ARTEX_TEST_MYSQL_ADDR: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("ARTEX_TEST_MYSQL_ADDR port: %v", err)
	}
	return host, port
}

// A real MySQL rejection must classify from the driver error code, and one
// reservation must open one authenticated connection.
func TestDBInspectMySQLRealAuth(t *testing.T) {
	host, port := mysqlTestTarget(t)
	ts := NewToolSet(nil, "")
	target := net.JoinHostPort(host, strconv.Itoa(port))
	_, err := ts.dbInspectMySQL(context.Background(), dialThroughProxy(target),
		host, port, "labdb", "lab", "wrong-password", "ping", "", 20, "db:test")
	if err == nil {
		t.Fatal("wrong MySQL password was accepted")
	}
	if status, kind := classifyDBAttempt(err); status != db.AttemptFail || kind != db.AttemptErrorAuthRejected {
		t.Fatalf("real MySQL rejection classified as %q/%q: %v", status, kind, err)
	}

	addr, connections, _ := countingPGProxy(t, target, "")
	ph, ppText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := strconv.Atoi(ppText)
	out, err := ts.dbInspectMySQL(context.Background(), dialThroughProxy(addr),
		ph, pp, "labdb", "lab", "LabPass123!", "query", "SELECT 1", 20, "db:test")
	if err != nil || out["connected"] != true {
		t.Fatalf("dbInspectMySQL = %v err=%v", out, err)
	}
	if got := connections(); got != 1 {
		t.Fatalf("one MySQL attempt opened %d connections, want 1", got)
	}
}

// A real Redis rejection carries the WRONGPASS protocol code, and the pinned
// connection keeps one attempt on one socket.
func TestDBInspectRedisRealAuth(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("ARTEX_TEST_REDIS_ADDR"))
	if addr == "" {
		t.Skip("set ARTEX_TEST_REDIS_ADDR (127.0.0.1:16379 with password redispw) for the real Redis check")
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("ARTEX_TEST_REDIS_ADDR: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("ARTEX_TEST_REDIS_ADDR port: %v", err)
	}
	ts := NewToolSet(nil, "")
	_, err = ts.dbInspectRedis(context.Background(), dialThroughProxy(addr),
		host, port, "0", "", "wrong-password", "ping", "", 20, "db:test")
	if err == nil {
		t.Fatal("wrong Redis password was accepted")
	}
	if status, kind := classifyDBAttempt(err); status != db.AttemptFail || kind != db.AttemptErrorAuthRejected {
		t.Fatalf("real Redis rejection classified as %q/%q: %v", status, kind, err)
	}

	proxy, connections, _ := countingPGProxy(t, addr, "")
	ph, ppText, err := net.SplitHostPort(proxy)
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := strconv.Atoi(ppText)
	out, err := ts.dbInspectRedis(context.Background(), dialThroughProxy(proxy),
		ph, pp, "0", "", "redispw", "ping", "", 20, "db:test")
	if err != nil || out["connected"] != true {
		t.Fatalf("dbInspectRedis = %v err=%v", out, err)
	}
	if got := connections(); got != 1 {
		t.Fatalf("one Redis attempt opened %d connections, want 1", got)
	}
}

// The connector URL must stay valid with and without a database name, and the
// password must be escaped rather than echoed into the URL structure.
func TestMSSQLConnectorDSNParses(t *testing.T) {
	for _, database := range []string{"", "app"} {
		dsn := mssqlConnectorDSN("10.0.0.5", 1433, database, "sa", "p@ss:word&x", "encrypt=disable")
		if _, err := mssql.NewConnector(dsn); err != nil {
			t.Fatalf("database %q: mssql.NewConnector(%q) = %v", database, dsn, err)
		}
	}
}
