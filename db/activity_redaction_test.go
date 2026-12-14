package db

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// Historical activity rows written before a secret was registered must be
// scrubbed without touching another task's rows.
func TestRedactActivitySecretsScopesTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("redact-history", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("redact-other", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)

	const secret = "eval-token-9f3c7b1e"
	appendActivity := func(taskID, explorationID int64, summary, detail string) {
		t.Helper()
		store := d.Exploration(explorationID)
		if _, err := store.AppendActivity(Activity{
			Kind: "tool_result", Tool: "http_request", Summary: summary, Detail: detail,
		}); err != nil {
			t.Fatal(err)
		}
	}
	appendActivity(task.ID, task.ExplorationID, "Authorization: Bearer "+secret, "body mentions "+secret)
	appendActivity(other.ID, other.ExplorationID, "Authorization: Bearer "+secret, "other task")

	updated, err := d.RedactActivitySecrets(task.ID, []SecretReplacement{{
		Find: secret, Replace: "credential:42",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if updated != 1 {
		t.Fatalf("updated rows = %d, want 1", updated)
	}

	var summary, detail string
	if err := d.QueryRow(`SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity
WHERE exploration_id=$1 ORDER BY id DESC LIMIT 1`, task.ExplorationID).Scan(&summary, &detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(summary+detail, secret) || !strings.Contains(summary, "credential:42") {
		t.Fatalf("task row not redacted: summary=%q detail=%q", summary, detail)
	}
	var otherSummary string
	if err := d.QueryRow(`SELECT COALESCE(summary,'') FROM activity
WHERE exploration_id=$1 ORDER BY id DESC LIMIT 1`, other.ExplorationID).Scan(&otherSummary); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(otherSummary, secret) {
		t.Fatalf("other task was modified: %q", otherSummary)
	}
}

// Historical LLM rows written before a secret was registered must be scrubbed
// across all four body columns, without touching another task's rows. A second
// invocation is a no-op because the plaintext no longer occurs.
func TestRedactLLMRecordSecretsScopesTaskAndColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("llm-redact-history", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("llm-redact-other", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	defer d.DeleteLLMRecords(strconv.FormatInt(task.ID, 10))
	defer d.DeleteLLMRecords(strconv.FormatInt(other.ID, 10))

	const (
		secret  = "llm-history-secret-8c1d"
		marker  = "ORDINARY-LLM-MARKER"
		replace = "credential:42"
	)
	insert := func(taskID int64, session string) {
		t.Helper()
		body := marker + " contains " + secret
		if err := d.InsertLLMRecord(&LLMRecord{
			SessionID:    session,
			TaskID:       strconv.FormatInt(taskID, 10),
			RequestBody:  "request " + body,
			ResponseBody: "response " + body,
			RawRequest:   "raw_request " + body,
			RawResponse:  "raw_response " + body,
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert(task.ID, "llm-redact-history")
	insert(other.ID, "llm-redact-other")

	updated, err := d.RedactLLMRecordSecrets(task.ID, []SecretReplacement{{
		Find: secret, Replace: replace,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if updated != 1 {
		t.Fatalf("updated rows = %d, want 1", updated)
	}

	var requestBody, responseBody, rawRequest, rawResponse string
	if err := d.QueryRow(`SELECT COALESCE(request_body,''), COALESCE(response_body,''),
COALESCE(raw_request,''), COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`,
		strconv.FormatInt(task.ID, 10)).Scan(&requestBody, &responseBody, &rawRequest, &rawResponse); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{requestBody, responseBody, rawRequest, rawResponse} {
		if strings.Contains(body, secret) || !strings.Contains(body, replace) || !strings.Contains(body, marker) {
			t.Fatalf("target llm record column not redacted while preserving ordinary text")
		}
	}

	var otherRequestBody, otherResponseBody, otherRawRequest, otherRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(request_body,''), COALESCE(response_body,''),
COALESCE(raw_request,''), COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`,
		strconv.FormatInt(other.ID, 10)).Scan(&otherRequestBody, &otherResponseBody, &otherRawRequest, &otherRawResponse); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{otherRequestBody, otherResponseBody, otherRawRequest, otherRawResponse} {
		if !strings.Contains(body, secret) {
			t.Fatalf("other task llm record was modified")
		}
	}

	again, err := d.RedactLLMRecordSecrets(task.ID, []SecretReplacement{{
		Find: secret, Replace: replace,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if again != 0 {
		t.Fatalf("repeated redaction updated %d rows, want 0", again)
	}
}

// The breaker threshold and cooldown come from the configured policy.
func TestCredentialBreakerUsesPolicy(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credpolicy")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "root",
		Endpoint: "10.0.0.9:22", Protocol: "ssh",
		SecretCipher: []byte{1, 2, 3}, SecretHint: "hint", SecretHash: "h1",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := d.RecordCredentialResultWithPolicy(task.ID, cred.ID, "auth_failed", now, CredentialPolicy{
		LockoutThreshold: 1, Cooldown: 90 * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "failed" || got.CooldownUntil == nil {
		t.Fatalf("policy threshold=1 did not open breaker: %+v", got)
	}
	if delta := got.CooldownUntil.Sub(now); delta < 80*time.Second || delta > 100*time.Second {
		t.Fatalf("cooldown = %v, want ~90s", delta)
	}
	if used, err := d.CredentialAttemptCount(task.ID, cred.ID, "10.0.0.9", 22, "ssh"); err != nil || used != 0 {
		t.Fatalf("attempt count before any matrix write = %d err %v", used, err)
	}
	if err := d.RecordCredentialOutcomeWithPolicy(task.ID, cred.ID, "10.0.0.9", 22, "ssh", AttemptOK, "", now, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if used, err := d.CredentialAttemptCount(task.ID, cred.ID, "10.0.0.9", 22, "ssh"); err != nil || used != 1 {
		t.Fatalf("attempt count = %d err %v", used, err)
	}
}

func TestCountSecretMatchesIsScopedAndDisappearsAfterRedaction(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("count-secret-history", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("count-secret-other", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	const secret = "count-secret-4f8c2a"
	for _, item := range []struct {
		taskID int64
		expID  int64
	}{{task.ID, task.ExplorationID}, {other.ID, other.ExplorationID}} {
		if _, err := d.Exploration(item.expID).AppendActivity(Activity{
			Kind: "tool_result", Tool: "http_request", Summary: "token " + secret, Detail: secret,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := d.CountActivitySecretMatches(task.ID, secret); err != nil || n != 1 {
		t.Fatalf("task count = %d err=%v", n, err)
	}
	if n, err := d.CountActivitySecretMatches(other.ID, secret); err != nil || n != 1 {
		t.Fatalf("other count = %d err=%v", n, err)
	}
	if _, err := d.RedactActivitySecrets(task.ID, []SecretReplacement{{Find: secret, Replace: "[REDACTED]"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := d.CountActivitySecretMatches(task.ID, secret); err != nil || n != 0 {
		t.Fatalf("post-redaction count = %d err=%v", n, err)
	}
	if n, err := d.CountActivitySecretMatches(other.ID, secret); err != nil || n != 1 {
		t.Fatalf("other task was touched: count=%d err=%v", n, err)
	}
}
