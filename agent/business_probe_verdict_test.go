package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type fakeBusinessModelStore struct {
	model db.ApplicationModel
}

func (f fakeBusinessModelStore) UpsertApplicationModel(in db.ApplicationModelInput) (db.ApplicationModel, error) {
	return db.ApplicationModel{}, nil
}

func (f fakeBusinessModelStore) ListApplicationModels(taskID int64, limit int) ([]db.ApplicationModel, error) {
	return []db.ApplicationModel{f.model}, nil
}

func (f fakeBusinessModelStore) GetApplicationModel(taskID int64, name string) (*db.ApplicationModel, error) {
	if !strings.EqualFold(strings.TrimSpace(name), f.model.Name) {
		return nil, nil
	}
	model := f.model
	return &model, nil
}

func runBusinessProbe(t *testing.T, ts *ToolSet, payload string) map[string]any {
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

func businessComparison(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	comparison, _ := out["comparison"].(map[string]any)
	if comparison == nil {
		t.Fatalf("missing comparison: %+v", out)
	}
	return comparison
}

func TestBusinessProbeSessionsIsolateLabels(t *testing.T) {
	owner, ownerSet := businessProbeSession("owner", "")
	attacker, attackerSet := businessProbeSession("attacker", "")
	if ownerSet || attackerSet || owner == attacker || owner == "default" || attacker == "default" {
		t.Fatalf("auto sessions owner=%q/%v attacker=%q/%v", owner, ownerSet, attacker, attackerSet)
	}
	if again, _ := businessProbeSession("owner", ""); again != owner {
		t.Fatalf("same label produced different sessions: %q vs %q", owner, again)
	}
	explicit, explicitSet := businessProbeSession("owner", "tenant-a")
	if !explicitSet || explicit != "tenant-a" {
		t.Fatalf("explicit session = %q/%v", explicit, explicitSet)
	}
}

func TestBusinessProbeVerdictUnauthorizedAccessObserved(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":100,"owner":"A"}`)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(t.TempDir())
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","invariant":"B 不能读取 A 的订单",
"object_field":"id","owner_field":"owner","expected_object_id":"100",
"cases":[{"label":"owner","url":%q},{"label":"attacker","url":%q}]}`,
		server.URL+"/orders/100", server.URL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "unauthorized_access_observed" {
		t.Fatalf("verdict = %+v", comparison)
	}
	if comparison["positive_control"] != true || comparison["negative_control_denied"] != false {
		t.Fatalf("controls = %+v", comparison)
	}
	if comparison["variable"] != "identity" || comparison["variable_source"] != "declared" ||
		comparison["variable_control"] != false {
		t.Fatalf("variable = %+v source=%+v control=%+v", comparison["variable"],
			comparison["variable_source"], comparison["variable_control"])
	}
	if !strings.Contains(fmt.Sprint(comparison["reason"]), "100") {
		t.Fatalf("reason = %+v", comparison["reason"])
	}
	observations, _ := out["observations"].([]any)
	if len(observations) != 2 {
		t.Fatalf("observations = %+v", observations)
	}
	for _, raw := range observations {
		observation := raw.(map[string]any)
		fields, _ := observation["fields"].(map[string]any)
		if observation["status"] != float64(200) || fields["id"] != "100" || fields["owner"] != "A" {
			t.Fatalf("observation = %+v", observation)
		}
		if ref, _ := observation["artifact_ref"].(string); !strings.HasPrefix(ref, "artifact:business-probe/") {
			t.Fatalf("durable evidence ref missing: %+v", observation)
		}
	}
}

func TestBusinessProbeVerdictControlConsistent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User") == "owner" {
			io.WriteString(w, `{"id":100,"owner":"A"}`)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","object_field":"id","owner_field":"owner","expected_object_id":"100",
"cases":[{"label":"owner","url":%q,"headers":{"X-User":"owner"}},{"label":"attacker","url":%q,"headers":{"X-User":"attacker"}}]}`,
		server.URL+"/orders/100", server.URL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "control_consistent" || comparison["negative_control_denied"] != true {
		t.Fatalf("verdict = %+v", comparison)
	}
	if comparison["positive_control"] != true {
		t.Fatalf("positive control = %+v", comparison)
	}
	if comparison["variable"] != "headers" || comparison["variable_control"] != true {
		t.Fatalf("variable = %+v source=%+v control=%+v", comparison["variable"],
			comparison["variable_source"], comparison["variable_control"])
	}
}

func TestBusinessProbeVerdictNotProvenWithoutObjectFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User") == "owner" {
			io.WriteString(w, `{"id":100,"owner":"A"}`)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","object_field":"id","owner_field":"owner","expected_object_id":"100",
"cases":[{"label":"owner","url":%q,"headers":{"X-User":"owner"}},{"label":"attacker","url":%q,"headers":{"X-User":"attacker"}}]}`,
		server.URL+"/orders/100", server.URL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "not_proven" {
		t.Fatalf("verdict = %+v", comparison)
	}
	if comparison["positive_control"] != true || comparison["negative_control_denied"] != false {
		t.Fatalf("controls = %+v", comparison)
	}
}

func TestBusinessProbeVerdictUnassessedOnTruncatedBody(t *testing.T) {
	padding := strings.Repeat("x", 9000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User") == "owner" {
			fmt.Fprintf(w, `{"padding":%q,"id":100,"owner":"A"}`, padding)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","object_field":"id","owner_field":"owner","expected_object_id":"100",
"cases":[{"label":"owner","url":%q,"headers":{"X-User":"owner"}},{"label":"attacker","url":%q,"headers":{"X-User":"attacker"}}]}`,
		server.URL+"/orders/100", server.URL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "unassessed" {
		t.Fatalf("verdict = %+v", comparison)
	}
	missing, _ := comparison["missing"].([]any)
	if len(missing) == 0 {
		t.Fatalf("missing = %+v", comparison)
	}
	observations, _ := out["observations"].([]any)
	owner := observations[0].(map[string]any)
	if owner["body_truncated"] != true {
		t.Fatalf("truncation not reported: %+v", owner)
	}
}

func TestBusinessProbeVerdictExplicitLabelsAndFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":100,"owner":"A","tenant":"t1"}`)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","object_field":"id","owner_field":"owner","tenant_field":"tenant",
"owner_label":"owner","deny_label":"attacker","expected_object_id":100,
"cases":[{"label":"owner","url":%q,"object_id":100,"owner":"A","tenant":"t1"},
{"label":"attacker","url":%q,"object_id":100,"owner":"A","tenant":"t1"}]}`,
		server.URL+"/orders/100", server.URL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "unauthorized_access_observed" {
		t.Fatalf("verdict = %+v", comparison)
	}
	controls, _ := comparison["controls"].(map[string]any)
	if controls["owner_label"] != "owner" || controls["deny_label"] != "attacker" || controls["expected_object_id"] != "100" {
		t.Fatalf("controls = %+v", controls)
	}
	fields, _ := comparison["object_fields"].(map[string]any)
	if fields["object_field"] != "id" || fields["owner_field"] != "owner" || fields["tenant_field"] != "tenant" {
		t.Fatalf("object_fields = %+v", fields)
	}
}

func TestBusinessProbeVerdictUsesApplicationModelFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":{"id":"ord-100","owner":"A"},"tenant":"t1"}`)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	ts.SetApplicationModelStore(fakeBusinessModelStore{model: db.ApplicationModel{
		TaskID: 7, Name: "shop",
		Objects: []db.ApplicationObject{{
			Name: "order", IDField: "data.id", OwnerField: "data.owner", TenantField: "tenant",
		}},
	}})
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"tenant","application_model":"shop","object":"order","expected_object_id":"ord-100",
"cases":[{"label":"owner","url":%q},{"label":"attacker","url":%q}]}`,
		server.URL+"/orders/ord-100", server.URL+"/orders/ord-100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "unauthorized_access_observed" {
		t.Fatalf("verdict = %+v", comparison)
	}
	fields, _ := comparison["object_fields"].(map[string]any)
	if fields["object_field"] != "data.id" || fields["owner_field"] != "data.owner" || fields["tenant_field"] != "tenant" {
		t.Fatalf("model fields not applied: %+v", fields)
	}
	observations, _ := out["observations"].([]any)
	observation := observations[0].(map[string]any)
	parsed, _ := observation["fields"].(map[string]any)
	if parsed["data.id"] != "ord-100" || parsed["data.owner"] != "A" || parsed["tenant"] != "t1" {
		t.Fatalf("nested fields = %+v", parsed)
	}
}

func TestBusinessProbeVerdictUnassessedOnRequestFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"id":100,"owner":"A"}`)
	}))
	serverURL := server.URL
	server.Close()

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"identity","object_field":"id","owner_field":"owner","expected_object_id":"100",
"cases":[{"label":"owner","url":%q},{"label":"attacker","url":%q}]}`,
		serverURL+"/orders/100", deadURL+"/orders/100"))

	comparison := businessComparison(t, out)
	if comparison["verdict"] != "unassessed" {
		t.Fatalf("verdict = %+v", comparison)
	}
	missing, _ := comparison["missing"].([]any)
	if len(missing) == 0 {
		t.Fatalf("missing = %+v", comparison)
	}
	observations, _ := out["observations"].([]any)
	attacker := observations[1].(map[string]any)
	if _, failed := attacker["error"]; !failed {
		t.Fatalf("request failure not reported: %+v", attacker)
	}
}

func TestBusinessProbeJSONPathLookup(t *testing.T) {
	var root any
	if err := json.Unmarshal([]byte(`{"data":{"items":[{"id":7}],"owner":"A"}}`), &root); err != nil {
		t.Fatal(err)
	}
	if value, ok := lookupJSONPath(root, "data.items[0].id"); !ok || value != "7" {
		t.Fatalf("array path = %q %v", value, ok)
	}
	if value, ok := lookupJSONPath(root, "data.owner"); !ok || value != "A" {
		t.Fatalf("object path = %q %v", value, ok)
	}
	if _, ok := lookupJSONPath(root, "data.missing"); ok {
		t.Fatal("missing path resolved")
	}
}

func TestBusinessProbeDifferentiatesBodiesAfterPreviewTruncation(t *testing.T) {
	prefix := strings.Repeat("x", 300)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/b") {
			io.WriteString(w, prefix+"B")
			return
		}
		io.WriteString(w, prefix+"A")
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	out := runBusinessProbe(t, ts, fmt.Sprintf(`{
"group":"tenant","expected":"different",
"cases":[{"label":"owner","url":%q},{"label":"attacker","url":%q}]}`,
		server.URL+"/a", server.URL+"/b"))
	comparison := businessComparison(t, out)
	if comparison["different"] != true {
		t.Fatalf("identical previews hid a body difference: %+v", comparison)
	}
	observations, _ := out["observations"].([]any)
	if len(observations) != 2 {
		t.Fatalf("observations = %+v", observations)
	}
	first := observations[0].(map[string]any)
	second := observations[1].(map[string]any)
	if first["body_preview"] != second["body_preview"] {
		t.Fatalf("test fixture previews should be equal: %q vs %q", first["body_preview"], second["body_preview"])
	}
	if first["body_sha256"] == second["body_sha256"] || first["body_sha256"] == "" {
		t.Fatalf("body hashes did not distinguish the full bodies: %+v %+v", first["body_sha256"], second["body_sha256"])
	}
}

func TestRedactBusinessProbeArtifact(t *testing.T) {
	input := "POST /login\nAuthorization: Bearer secret-token\nSet-Cookie: session=secret-cookie; HttpOnly\nX-Api-Key: key-secret\nbody:\nvisible"
	out := redactBusinessProbeArtifact(input)
	for _, secret := range []string{"secret-token", "secret-cookie", "key-secret"} {
		if strings.Contains(out, secret) {
			t.Fatalf("artifact still contains %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "visible") || !strings.Contains(out, "Authorization: [redacted]") {
		t.Fatalf("unexpected redacted artifact: %s", out)
	}
}
