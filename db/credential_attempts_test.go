package db

import (
	"strings"
	"testing"
	"time"
)

func TestSeedCredentialUntestedIsIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credseed")
	defer d.DeleteTask(task.ID)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "seed-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.SeedCredentialUntested(task.ID, cred.ID, "10.0.0.6", 3306, "mysql"); err != nil {
			t.Fatal(err)
		}
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptUntested || attempts[0].AttemptCount != 0 {
		t.Fatalf("seeded matrix = %+v", attempts)
	}
}

func TestCredentialAttemptMatrixDoesNotBlameTransport(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credattempt")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		Endpoint: "10.0.0.5:5432", Protocol: "postgres",
		SecretCipher: []byte{1, 2, 3}, SecretHint: "s3cr3t", SecretHash: "h1",
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptNetErr, "dial tcp: i/o timeout", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "unknown" || got.FailCount != 0 || got.CooldownUntil != nil {
		t.Fatalf("transport error changed credential state: %+v", got)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptNetErr || attempts[0].AttemptCount != 2 {
		t.Fatalf("attempt cell = %+v", attempts)
	}

	if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptOK, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "ok" || got.FailCount != 0 || got.LastVerifiedAt == nil {
		t.Fatalf("auth_ok not recorded: %+v", got)
	}
	attempts, err = d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptOK || attempts[0].AttemptCount != 3 {
		t.Fatalf("attempt cell after success = %+v", attempts)
	}

	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 5432, "postgres", AttemptFail, "Access denied", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "failed" || got.FailCount != 2 || got.CooldownUntil == nil {
		t.Fatalf("breaker not opened after two auth failures: %+v", got)
	}
}

func TestCredentialAttemptMethodUnsupportedDoesNotBlame(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credmethod")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "app",
		Endpoint: "10.0.0.8:22", Protocol: "ssh",
		SecretCipher: []byte{1, 2, 3}, SecretHint: "s", SecretHash: "h-method",
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.8", 22, "ssh", AttemptMethodUnsupported, "no supported methods remain", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "unknown" || got.FailCount != 0 || got.CooldownUntil != nil {
		t.Fatalf("unsupported method changed credential state: %+v", got)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptMethodUnsupported || attempts[0].AttemptCount != 2 {
		t.Fatalf("attempt cell = %+v", attempts)
	}
	var definition string
	if err := d.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint
 WHERE conrelid = to_regclass('credential_attempts')
   AND conname='credential_attempts_status_check'`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(definition, AttemptMethodUnsupported) {
		t.Fatalf("status constraint = %s", definition)
	}
}

func TestCredentialWriteSeedsUntestedCell(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credseed")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "admin",
		Endpoint: "https://10.0.0.5:8443/login", SecretCipher: []byte{1}, SecretHint: "s", SecretHash: "h-seed",
	})
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptUntested || attempts[0].TargetHost != "10.0.0.5" ||
		attempts[0].TargetPort != 8443 || attempts[0].Protocol != "https" || attempts[0].AttemptCount != 0 {
		t.Fatalf("seeded cell = %+v", attempts)
	}

	if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.0.0.5", 8443, "https", AttemptOK, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "admin",
		Endpoint: "https://10.0.0.5:8443/login", SecretCipher: []byte{1}, SecretHint: "s", SecretHash: "h-seed",
	}); err != nil {
		t.Fatal(err)
	}
	attempts, err = d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Status != AttemptOK {
		t.Fatalf("re-upsert erased verification: %+v", attempts)
	}
}
