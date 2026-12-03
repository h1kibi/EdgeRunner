package agent

import (
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type attemptRecordingService struct {
	*fakeCredentialService
	attempts []db.CredentialAttempt
	status   string
	detail   string
}

func (s *attemptRecordingService) RecordCredentialOutcome(_ int64, _ int64, _ string, _ int, _ string, status, detail string, _ time.Time) error {
	s.status = status
	s.detail = detail
	return nil
}

func (s *attemptRecordingService) ListCredentialAttempts(int64, int) ([]db.CredentialAttempt, error) {
	return s.attempts, nil
}

func TestClassifySSHFailure(t *testing.T) {
	cases := []struct {
		message string
		status  string
	}{
		{"ssh: unable to authenticate, attempted methods [none password], no supported methods remain", db.AttemptFail},
		{"ssh: unable to authenticate, attempted methods [none password]", db.AttemptFail},
		{"Permission denied (publickey,password)", db.AttemptFail},
		{"i/o timeout", db.AttemptNetErr},
		{"context deadline exceeded", db.AttemptNetErr},
		{"connection refused", db.AttemptNetErr},
	}
	for _, tc := range cases {
		status, detail := classifySSHFailure(errors.New(tc.message))
		if status != tc.status || detail == "" {
			t.Fatalf("classifySSHFailure(%q)=%q/%q want %q", tc.message, status, detail, tc.status)
		}
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"publickey"}, true, false); status != db.AttemptMethodUnsupported {
		t.Fatalf("password on publickey-only server = %q", status)
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"password"}, true, false); status != db.AttemptFail {
		t.Fatalf("wrong password on password server = %q", status)
	}
	if status, _ := classifySSHFailureWithMethods(errors.New("unable to authenticate"), []string{"publickey"}, false, true); status != db.AttemptFail {
		t.Fatalf("key attempt = %q", status)
	}
}

func TestRecordCredentialOutcomeKeepsTransportOutOfBreaker(t *testing.T) {
	// Without a matrix-capable store the helper falls back to health updates.
	fallback := newFakeCredentialService()
	ts := &ToolSet{taskID: 7, creds: fallback}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptNetErr, "dial tcp: i/o timeout")
	if len(fallback.results) != 0 {
		t.Fatalf("transport error reached RecordResult: %v", fallback.results)
	}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptOK, "")
	if len(fallback.results) != 1 || fallback.results[0] != "ok" {
		t.Fatalf("auth success not mirrored in fallback: %v", fallback.results)
	}

	// With a matrix-capable store the DB owns both the cell and the health
	// decision; the tool layer must not duplicate the write.
	recorder := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	ts = &ToolSet{taskID: 7, creds: recorder}
	ts.recordCredentialOutcome(3, "10.0.0.5", 5432, "postgres", db.AttemptNetErr, "dial tcp: i/o timeout")
	if recorder.status != db.AttemptNetErr || recorder.detail == "" {
		t.Fatalf("transport outcome not delegated: %+v", recorder)
	}
	if len(recorder.results) != 0 {
		t.Fatalf("delegated outcome double-wrote health: %v", recorder.results)
	}
}

func TestCredentialMatrixPendingFiltersAuthNoise(t *testing.T) {
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService(), attempts: []db.CredentialAttempt{
		{ID: 1, CredentialID: 4, TargetHost: "10.0.0.6", TargetPort: 22, Protocol: "ssh", Status: db.AttemptFail, AttemptCount: 2, LastError: "SSH 认证失败"},
		{ID: 2, CredentialID: 5, TargetHost: "10.0.0.5", TargetPort: 5432, Protocol: "postgres", Status: db.AttemptNetErr, AttemptCount: 1, LastError: "连接或查询超时"},
		{ID: 3, CredentialID: 6, TargetHost: "10.0.0.7", TargetPort: 3306, Protocol: "mysql", Status: db.AttemptOK, AttemptCount: 1},
	}}
	ts := &ToolSet{taskID: 7, creds: svc}
	pending := ts.credentialMatrixPending(5)
	if len(pending) != 2 {
		t.Fatalf("pending = %+v", pending)
	}
	if pending[0]["target"] != "10.0.0.5:5432" || pending[0]["status"] != db.AttemptNetErr {
		t.Fatalf("first pending = %+v", pending[0])
	}
	if pending[1]["credential_id"] != int64(6) || pending[1]["protocol"] != "mysql" {
		t.Fatalf("second pending = %+v", pending[1])
	}
}
