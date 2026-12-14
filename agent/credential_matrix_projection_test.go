package agent

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSynthedCredentialCellUsesCrossZoneUsedBudget(t *testing.T) {
	now := time.Now().UTC()
	cred := db.TaskCredential{
		ID: 9, TaskID: 7, Role: "user", Kind: "password", Username: "Alice",
		Endpoint: "10.0.0.5:22", Protocol: "ssh", Health: "unknown",
	}
	used := map[string]int{
		credentialBudgetKey(cred.ID, "10.0.0.5", 22, "ssh", "alice"): 3,
	}
	ts := &ToolSet{taskID: 7}
	cell := ts.synthedCredentialCell(cred, 5, used, nil, now)
	if cell.Target != "10.0.0.5:22" {
		t.Fatalf("target = %q", cell.Target)
	}
	if cell.AttemptLimit != 5 || cell.RemainingTries != 2 {
		t.Fatalf("remaining = %d/%d, want 2/5 after cross-zone use", cell.RemainingTries, cell.AttemptLimit)
	}
}

func TestCredentialMatrixReportsSourceWindowTruncation(t *testing.T) {
	const sourceLimit = credentialMatrixAttemptSourceLimit
	svc := &attemptRecordingService{fakeCredentialService: newFakeCredentialService()}
	svc.items[1] = matrixCredential(1, "10.0.0.5:22", "ssh", "ok")
	attempts := make([]db.CredentialAttempt, 0, sourceLimit)
	for range sourceLimit {
		attempts = append(attempts, db.CredentialAttempt{
			CredentialID: 1, TargetHost: "10.0.0.5", TargetPort: 22, Protocol: "ssh",
			Identity: "alice", Status: db.AttemptOK, AttemptCount: 1, UpdatedAt: time.Now().UTC(),
		})
	}
	svc.attempts = attempts
	ts := &ToolSet{taskID: 7, creds: svc, credentialAttemptLimit: 5}

	matrix := ts.credentialMatrix(10)
	if !matrix.SourceTruncated || matrix.SourceLimit != sourceLimit {
		t.Fatalf("source flags = truncated:%t limit:%d", matrix.SourceTruncated, matrix.SourceLimit)
	}
	summary := ts.compactCredentialMatrix(matrix, 10)
	if summary["source_truncated"] != true || summary["source_limit"] != sourceLimit {
		t.Fatalf("compact summary = %#v", summary)
	}
}
