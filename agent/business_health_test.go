package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// businessHealthTool uses the real ledger: a fake would have to reimplement the
// summary and review-state rules the tool depends on.
func businessHealthTool(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("agent business health", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetBusinessHealthStore(d)
	return ts, d
}

func TestBusinessHealthBaselineThenCheckReportsAnomalyWithoutCausality(t *testing.T) {
	body := "ok"
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer server.Close()

	ts, _ := businessHealthTool(t)
	payload := func(action string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"action":%q,"url":%q,"check_name":"home"}`, action, server.URL+"/home"))
	}
	res, err := ts.businessHealthCheck().Call(context.Background(), payload("baseline"), nil)
	if err != nil || res.IsError {
		t.Fatalf("baseline failed: %v %s", err, res.Flatten())
	}
	status, body = http.StatusBadGateway, "upstream unavailable"
	res, err = ts.businessHealthCheck().Call(context.Background(), payload("check"), nil)
	if err != nil || res.IsError {
		t.Fatalf("check failed: %v %s", err, res.Flatten())
	}
	var out struct {
		Status      string `json:"status"`
		NeedsReview bool   `json:"needs_review"`
		Note        string `json:"note"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != db.BusinessHealthAnomaly || !out.NeedsReview {
		t.Fatalf("status=%q needs_review=%v", out.Status, out.NeedsReview)
	}
	if out.Note == "" || !containsAnyText(out.Note, "复核", "因果") {
		t.Fatalf("anomaly note does not limit the claim: %q", out.Note)
	}
}

func TestBusinessHealthRejectsWriteMethodsAndMarksProbeFailure(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, "fail", http.StatusInternalServerError)
	}))
	defer server.Close()

	ts, d := businessHealthTool(t)
	res, err := ts.businessHealthCheck().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"action":"baseline","url":%q,"method":"POST"}`, server.URL)), nil)
	if err != nil || !res.IsError {
		t.Fatalf("POST was not refused: err=%v result=%s", err, res.Flatten())
	}
	rows, err := d.ListBusinessHealth(ts.taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 0 || len(rows) != 0 {
		t.Fatalf("refused request reached target: requests=%d rows=%d", requests, len(rows))
	}

	// A baseline requires a successful response. A 500 still produces a valid
	// HTTP observation, so the baseline succeeds; the follow-up probe failure is
	// then recorded as probe_failed rather than an anomaly.
	if _, err := ts.businessHealthCheck().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"action":"baseline","url":%q}`, server.URL)), nil); err != nil {
		t.Fatal(err)
	}
	// Point the check at a closed listener to make the probe itself fail.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	res, err = ts.businessHealthCheck().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"action":"check","url":%q,"check_name":"default"}`, deadURL)), nil)
	if err != nil || res.IsError {
		t.Fatalf("probe failure not recorded: err=%v result=%s", err, res.Flatten())
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != db.BusinessHealthProbeFail {
		t.Fatalf("status=%q want %q", out.Status, db.BusinessHealthProbeFail)
	}
}

func TestClassifyBusinessHealthSeparatesNormalAnomalyAndUnassessed(t *testing.T) {
	base := db.BusinessHealthObservation{Status: 200, BodyBytes: 100, LatencyMS: 50}
	if status, _ := classifyBusinessHealth(base, db.BusinessHealthObservation{Status: 200, BodyBytes: 110, LatencyMS: 60}, 25, 3); status != db.BusinessHealthNormal {
		t.Fatalf("normal status=%q", status)
	}
	if status, reason := classifyBusinessHealth(base, db.BusinessHealthObservation{Status: 503, BodyBytes: 10}, 25, 3); status != db.BusinessHealthAnomaly || reason == "" {
		t.Fatalf("status anomaly=%q reason=%q", status, reason)
	}
	if status, _ := classifyBusinessHealth(base, db.BusinessHealthObservation{Status: 200, BodyBytes: 100, LatencyMS: 500}, 25, 3); status != db.BusinessHealthAnomaly {
		t.Fatalf("latency anomaly=%q", status)
	}
	if status, _ := classifyBusinessHealth(db.BusinessHealthObservation{}, base, 25, 3); status != db.BusinessHealthUnassessed {
		t.Fatalf("missing baseline=%q", status)
	}
}

func TestBusinessHealthLatencyOnlyAnomalyRequiresReview(t *testing.T) {
	baseline := db.BusinessHealthObservation{Status: 200, BodyBytes: 100, LatencyMS: 50}
	current := db.BusinessHealthObservation{Status: 200, BodyBytes: 100, LatencyMS: 450}
	status, reason := classifyBusinessHealth(baseline, current, 25, 3)
	if status != db.BusinessHealthAnomaly {
		t.Fatalf("status=%q, want anomaly", status)
	}
	if !containsAnyText(reason, "响应耗时", "450ms") {
		t.Fatalf("reason does not identify latency: %q", reason)
	}
	if !containsAnyText(reason, "复核", "不证明") {
		t.Fatalf("reason claims causality: %q", reason)
	}
}

func TestBusinessHealthReviewClearsUnreviewedAnomalyAndKeepsHistory(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("agent business health review", "review", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	status, body := http.StatusOK, "ok"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer server.Close()

	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetBusinessHealthStore(d)
	call := func(action string) map[string]any {
		t.Helper()
		payload := fmt.Sprintf(`{"action":%q,"url":%q,"check_name":"checkout"}`, action, server.URL+"/health")
		res, err := ts.businessHealthCheck().Call(context.Background(), json.RawMessage(payload), nil)
		if err != nil || res.IsError {
			t.Fatalf("%s failed: %v %s", action, err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	call("baseline")
	status, body = http.StatusServiceUnavailable, "maintenance"
	if out := call("check"); out["status"] != db.BusinessHealthAnomaly {
		t.Fatalf("first check = %#v", out)
	}
	summary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 1 || summary.Anomaly != 1 {
		t.Fatalf("anomaly summary = %+v", summary)
	}
	status, body = http.StatusOK, "ok"
	if out := call("check"); out["status"] != db.BusinessHealthNormal {
		t.Fatalf("review check = %#v", out)
	}
	summary, err = d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 0 || summary.Anomaly != 1 || summary.Total != 3 {
		t.Fatalf("reviewed summary = %+v", summary)
	}
	rows, err := d.ListBusinessHealth(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("history rows = %d, want 3", len(rows))
	}
	foundAnomaly := false
	for _, row := range rows {
		if row.Status == db.BusinessHealthAnomaly {
			foundAnomaly = true
		}
	}
	if !foundAnomaly {
		t.Fatalf("resolved history lost its anomaly row: %+v", rows)
	}
}

func TestBusinessHealthProbeFailureIsNotAnomaly(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("agent business health probe failure", "review", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	url := server.URL + "/health"

	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetBusinessHealthStore(d)
	if res, err := ts.businessHealthCheck().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"action":"baseline","url":%q,"check_name":"checkout"}`, url)), nil); err != nil || res.IsError {
		t.Fatalf("baseline failed: %v %s", err, res.Flatten())
	}
	server.Close()
	res, err := ts.businessHealthCheck().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"action":"check","url":%q,"check_name":"checkout"}`, url)), nil)
	if err != nil || res.IsError {
		t.Fatalf("probe failure not recorded: %v %s", err, res.Flatten())
	}
	var out struct {
		Status      string `json:"status"`
		NeedsReview bool   `json:"needs_review"`
		Note        string `json:"note"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != db.BusinessHealthProbeFail || out.NeedsReview {
		t.Fatalf("probe failure = %+v", out)
	}
	if !containsAnyText(out.Note, "不能据此判断业务异常") {
		t.Fatalf("probe failure note infers degradation: %q", out.Note)
	}
	summary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.UnreviewedAnomalies != 0 || summary.ProbeFailed != 1 || summary.Anomaly != 0 {
		t.Fatalf("probe failure summary = %+v", summary)
	}
	rows, err := d.ListBusinessHealth(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 || rows[0].Status != db.BusinessHealthProbeFail ||
		!containsAnyText(rows[0].Reason, "检查本身失败", "不推断目标退化") {
		t.Fatalf("probe failure row = %+v", rows)
	}
}

func containsAnyText(value string, needles ...string) bool {
	for _, needle := range needles {
		if len(needle) > 0 && len(value) >= len(needle) {
			for i := 0; i+len(needle) <= len(value); i++ {
				if value[i:i+len(needle)] == needle {
					return true
				}
			}
		}
	}
	return false
}
