package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
	actool "github.com/Autumn-27/norma/tool"
)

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
	for _, name := range []string{"pivot_open", "pivot_list", "pivot_close", "pivot_env", "foothold_report", "ssh_exec", "db_inspect", "tcp_send", "credential_list", "credential_add", "credential_verify", "session_login", "net_probe"} {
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

func TestSessionLoginRefusesQueryCredentials(t *testing.T) {
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(newFakeCredentialService())
	res := callAgentTool(t, tools.sessionLogin(), map[string]any{
		"credential_id": 1, "endpoint": "https://login.example.invalid/", "method": "get",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "必须通过请求体提交凭据") {
		t.Fatalf("query-based login was not refused at input validation: %s", res.Flatten())
	}
}

func TestSessionLoginDoesNotFollowCredentialRedirect(t *testing.T) {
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
	creds := newFakeCredentialService()
	endpoint := server.URL + "/login"
	cred, err := creds.StoreCandidate(3, db.TaskCredential{Endpoint: endpoint, Health: "unknown"}, canary)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(creds)
	tools.loginEgressCheck = func(_, _ string, _ int, _ string) error { return nil }
	res := callAgentTool(t, tools.sessionLogin(), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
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
	creds := newFakeCredentialService()
	endpoint := server.URL + "/login"
	cred, err := creds.StoreCandidate(3, db.TaskCredential{Endpoint: endpoint, Health: "unknown"}, "fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(3)
	tools.SetCredentialService(creds)
	tools.SetEgressGuard(egress.NewGuard())
	res := callAgentTool(t, tools.sessionLogin(), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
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
	tools.loginEgressCheck = func(_, _ string, _ int, _ string) error { return nil }
	res := callAgentTool(t, tools.sessionLogin(), map[string]any{"credential_id": cred.ID, "endpoint": endpoint, "session": "none"})
	if !res.IsError || !strings.Contains(res.Flatten(), "单目标上限") {
		t.Fatalf("session_login ignored the attempt cap: %s", res.Flatten())
	}
	if requests != 0 {
		t.Fatalf("session_login sent %d requests after the cap", requests)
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
func (*failingFootholdStore) ListTaskFootholds(int64) ([]db.TaskFoothold, error) { return nil, nil }
func (*failingFootholdStore) UpdateTaskFootholdState(int64, string, int64, string, string) (bool, error) {
	return false, nil
}
func (*failingFootholdStore) SupersedeTaskFootholdsForAsset(int64, int64, string, string) (int64, error) {
	return 0, nil
}
func (*failingFootholdStore) AppendFootholdProbedCIDR(int64, string, int64, string) error { return nil }

func TestRecordPivotFootholdNormalizesKindAndFailsOnStoreError(t *testing.T) {
	store := &failingFootholdStore{}
	tools := NewToolSet(nil, "")
	tools.SetTaskID(9)
	tools.SetFootholdStore(store)

	if err := tools.recordPivotFoothold(&pivot.Session{ID: 1, Name: "bridge", Mode: pivot.ModeHTTPBridge}, 42, "", ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if store.seen.Kind != "webshell" || store.seen.Privilege != "user" {
		t.Fatalf("foothold = %+v, want kind=webshell privilege=user", store.seen)
	}

	store.upsertErr = errors.New("database read-only")
	if err := tools.recordPivotFoothold(&pivot.Session{ID: 2, Name: "fwd", Mode: pivot.ModePortForward}, 42, "", ""); err == nil {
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

func TestDBInspectRegistrationBindsCurrentFoothold(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("db inspect registration", "fixture", nil, 0, 0)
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
	ipID, err := ts.registerDBInspectTarget("postgres", "10.20.30.50", 5432, "fh-db", fh.InstanceEpoch)
	if err != nil || ipID <= 0 {
		t.Fatalf("ip registration id=%d err=%v", ipID, err)
	}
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

	svcID, err := ts.registerDBInspectTarget("redis", "db-reg.example", 6379, "fh-db", fh.InstanceEpoch)
	if err != nil || svcID <= 0 {
		t.Fatalf("service registration id=%d err=%v", svcID, err)
	}
	svcRows, err := d.Assets().GetByIDs([]int64{svcID})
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
