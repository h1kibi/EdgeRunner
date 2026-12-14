package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func reservationTestCredential(t *testing.T, d *DB, label string) (*Task, *TaskCredential) {
	t.Helper()
	task, _ := newFootholdCredentialTestTask(t, d, label)
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: label + "-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	return task, &cred
}

// Concurrent callers must claim the remaining attempts without overshooting the
// limit: the read-then-write path let every caller see the same free budget.
func TestReserveCredentialAttemptIsAtomicUnderConcurrency(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credreserve")
	host, port, protocol := "10.9.0.7", 5432, "postgres"
	const limit = 3
	const workers = 24

	start := make(chan struct{})
	type claim struct {
		res CredentialAttemptReservation
		err error
	}
	claims := make(chan claim, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, limit)
			claims <- claim{res: res, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(claims)

	allowed := 0
	refused := 0
	for c := range claims {
		if c.err != nil {
			t.Fatalf("reserve failed: %v", c.err)
		}
		if c.res.Allowed {
			allowed++
			if c.res.Used < 1 || c.res.Used > limit {
				t.Fatalf("reserved attempt reported used=%d limit=%d", c.res.Used, limit)
			}
			continue
		}
		refused++
	}
	if allowed != limit || refused != workers-limit {
		t.Fatalf("allowed=%d refused=%d, want %d/%d", allowed, refused, limit, workers-limit)
	}
	used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{})
	if err != nil {
		t.Fatal(err)
	}
	if used != limit {
		t.Fatalf("recorded attempts = %d, want cap %d", used, limit)
	}
}

// A failure that never issued authentication returns the reserved attempt; an
// unknown result keeps it because the credential may have been sent.
func TestReservedCredentialAttemptRefundsOnlyPreAuthFailures(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credrefund")
	host, port, protocol := "10.9.0.8", 5432, "postgres"

	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Used != 1 {
		t.Fatalf("first reservation = %+v", res)
	}
	key := CredentialCellKey{Identity: res.Identity, Zone: res.NetworkZone}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptNetErr, AttemptErrorTransport, "dial tcp 10.9.0.8:5432: connect: connection refused",
		time.Now(), false, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key); err != nil || used != 0 {
		t.Fatalf("pre-auth failure kept %d attempts (err=%v), want 0", used, err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts = %+v err=%v", attempts, err)
	}
	if attempts[0].Status != AttemptNetErr || attempts[0].AttemptCount != 0 {
		t.Fatalf("pre-auth failure cell = %+v", attempts[0])
	}

	// The refunded budget is available again.
	res, err = d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed {
		t.Fatalf("refunded attempt was not reusable: %+v", res)
	}
	key = CredentialCellKey{Identity: res.Identity, Zone: res.NetworkZone}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptUnknown, AttemptErrorTargetDenied, "HTTP 403", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key); err != nil || used != 1 {
		t.Fatalf("unknown result kept %d attempts (err=%v), want 1", used, err)
	}
	res, err = d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed {
		t.Fatalf("unknown result did not consume the budget: %+v", res)
	}
}

func TestConsecutiveRefundsKeepLatestPreAuthenticationFailure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "refund-latest-error")
	for _, detail := range []string{"first dial failure", "second dial failure"} {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, "10.9.0.8", 5432, "postgres", CredentialCellKey{}, 1)
		if err != nil || !res.Allowed {
			t.Fatalf("reserve=%+v err=%v", res, err)
		}
		if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
			AttemptNetErr, AttemptErrorTransport, detail, time.Now(), false, DefaultCredentialPolicy); err != nil {
			t.Fatal(err)
		}
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts=%+v err=%v", attempts, err)
	}
	cell := attempts[0]
	if cell.Status != AttemptNetErr || cell.ErrorKind != AttemptErrorTransport || cell.LastError != "second dial failure" || cell.AttemptCount != 0 {
		t.Fatalf("cell after refunds=%+v", cell)
	}
}

func TestRefundPreservesPriorSuccessfulAuthentication(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "refund-after-success")
	host, port, protocol := "10.9.0.8", 5432, "postgres"
	reserve := func() CredentialAttemptReservation {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 2)
		if err != nil || !res.Allowed {
			t.Fatalf("reserve=%+v err=%v", res, err)
		}
		return res
	}
	success, refund := reserve(), reserve()
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, success.ReservationID, AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, refund.ReservationID, AttemptNetErr, AttemptErrorTransport, "dial failed", time.Now(), false, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts=%+v err=%v", attempts, err)
	}
	if attempts[0].Status != AttemptOK || attempts[0].AttemptCount != 1 || attempts[0].ErrorKind != "" || attempts[0].LastError != "" {
		t.Fatalf("cell after refund=%+v", attempts[0])
	}
}

func TestRefundPreservesPriorAuthenticationResult(t *testing.T) {
	for _, status := range []string{AttemptFail, AttemptUnknown, AttemptNetErr} {
		t.Run(status, func(t *testing.T) {
			d, err := Open(testDSN(t))
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			task, cred := reservationTestCredential(t, d, "refund-history-"+status)
			reserve := func() CredentialAttemptReservation {
				res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, "10.9.0.8", 5432, "postgres", CredentialCellKey{}, 3)
				if err != nil || !res.Allowed {
					t.Fatalf("reserve=%+v err=%v", res, err)
				}
				return res
			}
			first, second := reserve(), reserve()
			if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, first.ReservationID, status, AttemptErrorTargetDenied, "previous result", time.Now(), true, DefaultCredentialPolicy); err != nil {
				t.Fatal(err)
			}
			if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, second.ReservationID, AttemptNetErr, AttemptErrorTransport, "dial failed", time.Now(), false, DefaultCredentialPolicy); err != nil {
				t.Fatal(err)
			}
			attempts, err := d.ListCredentialAttempts(task.ID, 10)
			if err != nil || len(attempts) != 1 {
				t.Fatalf("attempts=%+v err=%v", attempts, err)
			}
			cell := attempts[0]
			if cell.Status != status || cell.ErrorKind != AttemptErrorTargetDenied || cell.LastError != "previous result" || cell.AttemptCount != 1 {
				t.Fatalf("cell after refund=%+v", cell)
			}
		})
	}
}

func TestRefundPreservesDirectlyRecordedResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "refund-direct-history")
	if err := d.RecordCredentialAttemptDetail(task.ID, cred.ID, "10.9.0.8", 5432, "postgres", CredentialCellKey{}, AttemptNetErr, AttemptErrorTransport, "recorded result"); err != nil {
		t.Fatal(err)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, "10.9.0.8", 5432, "postgres", CredentialCellKey{}, 2)
	if err != nil || !res.Allowed {
		t.Fatalf("reserve=%+v err=%v", res, err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID, AttemptNetErr, AttemptErrorTransport, "new dial failure", time.Now(), false, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts=%+v err=%v", attempts, err)
	}
	cell := attempts[0]
	if cell.Status != AttemptNetErr || cell.ErrorKind != AttemptErrorTransport || cell.LastError != "recorded result" || cell.AttemptCount != 1 {
		t.Fatalf("cell after refund=%+v", cell)
	}
}

func TestRefundWaitsForDirectAuthenticationResult(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "refund-concurrent-direct")
	host, port, protocol := "10.9.0.8", 5432, "postgres"
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 2)
	if err != nil || !res.Allowed {
		t.Fatalf("reserve=%+v err=%v", res, err)
	}

	// Hold the direct writer inside its UPDATE after PostgreSQL locks the cell.
	function := fmt.Sprintf("refund_direct_barrier_%d", task.ID)
	trigger := function + "_trigger"
	_, err = d.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.task_id = %d AND NEW.status = '%s' THEN
    PERFORM pg_advisory_xact_lock(%d);
  END IF;
  RETURN NEW;
END $$`, function, task.ID, AttemptOK, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec("DROP FUNCTION " + function + "() CASCADE") }()
	if _, err := d.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON credential_attempts FOR EACH ROW EXECUTE FUNCTION %s()`, trigger, function)); err != nil {
		t.Fatal(err)
	}
	barrier, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Rollback() //nolint:errcheck
	if _, err := barrier.Exec(`SELECT pg_advisory_xact_lock($1)`, task.ID); err != nil {
		t.Fatal(err)
	}
	direct, directPID := openTaskDeleteTestDB(t, dsn)
	refund, refundPID := openTaskDeleteTestDB(t, dsn)
	directDone := make(chan error, 1)
	go func() {
		directDone <- direct.RecordCredentialAttemptDetail(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, AttemptOK, "", "")
	}()
	if err := waitForTaskDeleteBlock(d, directPID, directDone); err != nil {
		t.Fatal(err)
	}
	refundDone := make(chan error, 1)
	go func() {
		refundDone <- refund.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID, AttemptNetErr, AttemptErrorTransport, "dial failed", time.Now(), false, DefaultCredentialPolicy)
	}()
	if err := waitForTaskDeleteBlock(d, refundPID, refundDone); err != nil {
		t.Fatal(err)
	}
	if err := barrier.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := waitForTaskDeleteResult(directDone); err != nil {
		t.Fatal(err)
	}
	if err := waitForTaskDeleteResult(refundDone); err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts=%+v err=%v", attempts, err)
	}
	cell := attempts[0]
	if cell.Status != AttemptOK || cell.ErrorKind != "" || cell.LastError != "" || cell.AttemptCount != 1 {
		t.Fatalf("cell after concurrent refund=%+v", cell)
	}
}

// Releasing a reservation without an outcome leaves no spent attempt and no
// fabricated result.
func TestReleaseCredentialAttemptRefundsWithoutOutcome(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credrelease")
	host, port, protocol := "10.9.0.9", 3306, "mysql"

	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{Identity: "alice"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed {
		t.Fatalf("reservation refused: %+v", res)
	}
	if err := d.ReleaseCredentialAttempt(task.ID, cred.ID, res.ReservationID); err != nil {
		t.Fatal(err)
	}
	attempts, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts = %+v err=%v", attempts, err)
	}
	if attempts[0].Status != AttemptUntested || attempts[0].AttemptCount != 0 {
		t.Fatalf("released cell = %+v", attempts[0])
	}
	// Settling an already refunded reservation is a programming error, not silence.
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err == nil {
		t.Fatal("settling a refunded reservation did not fail")
	}
}

// Settling a reservation must apply the same credential health policy as a
// directly recorded outcome.
func TestReservedCredentialOutcomeAppliesHealthPolicy(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credreservehealth")
	host, port, protocol := "10.9.0.11", 5432, "postgres"
	for range 2 {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 2)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allowed {
			t.Fatalf("reservation refused before the cap: %+v", res)
		}
		if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
			AttemptFail, AttemptErrorAuthRejected, "denied", time.Now(), true, DefaultCredentialPolicy); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "failed" || got.FailCount != 2 || got.CooldownUntil == nil {
		t.Fatalf("reserved auth failures did not open the breaker: %+v", got)
	}
	// The breaker refuses attempts until the cooldown elapses; the recovery
	// probe then proves the credential again and closes it.
	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=now() - interval '1 second'
WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}

	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: "recovery"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed {
		t.Fatalf("recovery reservation refused: %+v", res)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Health != "ok" || got.FailCount != 0 || got.LastVerifiedAt == nil {
		t.Fatalf("reserved success did not recover the credential: %+v", got)
	}
}

// Pre-upgrade rows carry no network_zone because the migration does not guess
// one. They must still count against the asset-resolved zone of the same
// credential target, and a new reservation must not open a fresh budget.
func TestCredentialAttemptBudgetCountsLegacyUnknownZone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credlegacyzone")
	host, port, protocol := "10.9.1.7", 5432, "postgres"
	if _, err := d.Assets().UpsertIP(UpsertIPReq{IP: host, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	zone := fmt.Sprintf("task:%d:direct", task.ID)
	if _, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'','app','auth_fail','auth_rejected','legacy denial',4)`,
		task.ID, cred.ID, host, port, protocol); err != nil {
		t.Fatal(err)
	}

	used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{})
	if err != nil || used != 4 {
		t.Fatalf("legacy unknown-zone attempts counted as %d (err=%v), want 4", used, err)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Used != 5 || res.NetworkZone != zone || res.Identity != "app" {
		t.Fatalf("reservation over legacy row = %+v, want allowed used=5 zone=%q identity=app", res, zone)
	}
	reservationID := res.ReservationID
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 5)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || blocked.Used != 5 {
		t.Fatalf("legacy attempts did not consume the resolved-zone budget: %+v", blocked)
	}

	// Settling the in-flight claim as a pre-auth failure refunds only that
	// claim; the legacy four stay counted and the zone row remains addressable.
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, reservationID,
		AttemptNetErr, AttemptErrorTransport, "dial failed", time.Now(), false, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	used, err = d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{})
	if err != nil || used != 4 {
		t.Fatalf("after refund counted = %d (err=%v), want 4", used, err)
	}
	res, err = d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 5)
	if err != nil || !res.Allowed || res.Used != 5 {
		t.Fatalf("refunded claim not reusable with legacy budget: res=%+v err=%v", res, err)
	}

	var legacyZone string
	if err := d.QueryRow(`SELECT network_zone FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND identity='app' AND attempt_count=4`,
		task.ID, cred.ID, host).Scan(&legacyZone); err != nil {
		t.Fatal(err)
	}
	if legacyZone != "" {
		t.Fatalf("legacy row zone rewritten to %q", legacyZone)
	}
}

// Four legacy attempts plus one shared lock must admit exactly one more claim
// even when reservations run concurrently.
func TestCredentialAttemptBudgetCountsLegacyUnknownZoneUnderConcurrency(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credlegacyrace")
	host, port, protocol := "10.9.2.7", 5432, "postgres"
	if _, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'','app','auth_fail','auth_rejected','legacy denial',4)`,
		task.ID, cred.ID, host, port, protocol); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	start := make(chan struct{})
	results := make(chan error, workers)
	allowed := make(chan bool, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
				CredentialCellKey{Identity: "app", Zone: fmt.Sprintf("task:zone-%d", i)}, 5)
			if err != nil {
				results <- err
				return
			}
			allowed <- res.Allowed
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	close(allowed)
	for err := range results {
		t.Fatalf("concurrent reservation failed: %v", err)
	}
	claims := 0
	for ok := range allowed {
		if ok {
			claims++
		}
	}
	if claims != 1 {
		t.Fatalf("legacy budget admitted %d concurrent claims, want 1", claims)
	}
	used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: "app", Zone: "global"})
	if err != nil || used != 5 {
		t.Fatalf("recorded attempts = %d (err=%v), want 5", used, err)
	}
}

// A login identity longer than the cell column limit must address the same
// stored row whether it is supplied explicitly or resolved from the credential.
// Otherwise the truncated write and the untruncated lookups count separate
// cells and the budget can be bypassed with a long username.
func TestCredentialAttemptBudgetTruncatesIdentityConsistently(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credlongid")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	longIdentity := strings.Repeat("u", 300)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: longIdentity,
		SecretCipher: []byte{1, 2, 3}, SecretHash: "longid-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.9.4.7", 22, "ssh"
	key := CredentialCellKey{Zone: "global"}
	if err := d.RecordCredentialAttemptDetail(task.ID, cred.ID, host, port, protocol, key,
		AttemptFail, AttemptErrorAuthRejected, "denied"); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := d.QueryRow(`SELECT identity FROM credential_attempts WHERE task_id=$1 AND credential_id=$2`,
		task.ID, cred.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if got := utf8.RuneCountInString(stored); got != credentialCellIdentityLimit {
		t.Fatalf("stored identity runes = %d, want %d", got, credentialCellIdentityLimit)
	}
	for name, lookup := range map[string]CredentialCellKey{
		"explicit long identity": {Identity: longIdentity, Zone: "global"},
		"credential username":    {Zone: "global"},
	} {
		used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, lookup)
		if err != nil || used != 1 {
			t.Fatalf("%s counted %d (err=%v), want 1", name, used, err)
		}
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: longIdentity, Zone: "global"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Used != 2 || res.Identity != stored {
		t.Fatalf("reservation with long identity = %+v, want same cell used=2 identity=%q", res, stored)
	}
	if rows, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Zone: "global"}); err != nil || rows != 2 {
		t.Fatalf("resolved-username lookup after reservation = %d (err=%v), want 2", rows, err)
	}
}

// 升级前的认证记录没有 identity。回填必须与运行时一样截断到 200 个 Unicode
// 字符；整串回填会让长用户名的历史尝试落在另一行，预留看不到已用预算。
func TestSchemaBackfillsLongCredentialIdentityAtCellLimit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credlongbackfill")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	longIdentity := strings.Repeat("u", credentialCellIdentityLimit+80)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: longIdentity,
		SecretCipher: []byte{1, 2, 3}, SecretHash: "longbackfill-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.9.4.8", 22, "ssh"
	if _, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'','','auth_fail','auth_rejected','denied',2)`,
		task.ID, cred.ID, host, port, protocol); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("schema migration over legacy identity: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT identity FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND target_port=$4 AND protocol=$5`,
		task.ID, cred.ID, host, port, protocol).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if want := normalizeCredentialIdentity(longIdentity); stored != want {
		t.Fatalf("backfilled identity does not address the runtime cell")
	}
	if got := utf8.RuneCountInString(stored); got != credentialCellIdentityLimit {
		t.Fatalf("backfilled identity runes = %d, want %d", got, credentialCellIdentityLimit)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Zone: "global"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Used != 3 {
		t.Fatalf("reservation ignored historical attempts: %+v", res)
	}
	next, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Zone: "global"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if next.Allowed || next.Used != 3 {
		t.Fatalf("budget admitted an attempt past the limit: %+v", next)
	}
}

// 已经按整串回填过的库在升级后可能同时存在整串身份行和运行时截断行。校正要把
// 尝试次数与预留并入截断行，避免唯一索引拒绝启动或历史预算被拆开。
func TestSchemaMergesOverlongCredentialIdentityIntoCell(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credlongrepair")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	longIdentity := strings.Repeat("w", credentialCellIdentityLimit+80)
	truncated := normalizeCredentialIdentity(longIdentity)
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: longIdentity,
		SecretCipher: []byte{1, 2, 3}, SecretHash: "longrepair-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.9.4.9", 22, "ssh"
	var legacyID int64
	if err := d.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'',$6,'auth_fail','auth_rejected','denied',3) RETURNING id`,
		task.ID, cred.ID, host, port, protocol, longIdentity).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	var cellID int64
	if err := d.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'',$6,'untested','','',0) RETURNING id`,
		task.ID, cred.ID, host, port, protocol, truncated).Scan(&cellID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO credential_attempt_reservations(
 attempt_id, task_id, credential_id, state, status, lease_expires_at)
VALUES ($1,$2,$3,'settled','auth_fail',now())`, legacyID, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("schema migration over overlong identity: %v", err)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND target_port=$4 AND protocol=$5`,
		task.ID, cred.ID, host, port, protocol).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("identity repair left %d rows, want one merged cell", rows)
	}
	var stored, status string
	var attempts int
	if err := d.QueryRow(`SELECT identity, attempt_count, status FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND target_port=$4 AND protocol=$5`,
		task.ID, cred.ID, host, port, protocol).Scan(&stored, &attempts, &status); err != nil {
		t.Fatal(err)
	}
	if stored != truncated || attempts != 3 || status != AttemptFail {
		t.Fatalf("merged cell = identity %q, attempts %d, status %q", stored, attempts, status)
	}
	var linkedID int64
	if err := d.QueryRow(`SELECT attempt_id FROM credential_attempt_reservations
WHERE task_id=$1 AND credential_id=$2`, task.ID, cred.ID).Scan(&linkedID); err != nil {
		t.Fatal(err)
	}
	if linkedID != cellID {
		t.Fatalf("reservation still points at the removed attempt: got %d, want %d", linkedID, cellID)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Zone: "global"}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Used != 4 {
		t.Fatalf("reservation ignored merged attempts: %+v", res)
	}
	next, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Zone: "global"}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if next.Allowed || next.Used != 4 {
		t.Fatalf("budget admitted an attempt past the limit: %+v", next)
	}
}

// 空 identity 回填和旧超长身份校正都可能与已规范化行撞上单元唯一索引。合并必须
// 保留两边尝试次数与预留引用；结果和 updated_at 取自同一条记录：有尝试次数的
// 行优先于待验证行，都可能尝试时 updated_at 较新者胜出。
func TestSchemaMergesCredentialIdentityCollisionsWithNewestResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credidentitycollision")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "web", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "identity-collision-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	port, protocol := 443, "https"
	insertAttempt := func(host, identity, status, errorKind, lastError string, count int, updated time.Time) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count, updated_at)
VALUES ($1,$2,$3,$4,$5,'',$6,$7,$8,$9,$10,$11) RETURNING id`,
			task.ID, cred.ID, host, port, protocol, identity, status, errorKind,
			lastError, count, updated).Scan(&id); err != nil {
			t.Fatalf("insert attempt %s/%q: %v", host, identity, err)
		}
		return id
	}
	insertReservation := func(attemptID int64, status string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO credential_attempt_reservations(
 attempt_id, task_id, credential_id, state, status, lease_expires_at)
VALUES ($1,$2,$3,'settled',$4,now())`, attemptID, task.ID, cred.ID, status); err != nil {
			t.Fatalf("insert reservation for attempt %d: %v", attemptID, err)
		}
	}

	// 空 identity 行较新：回填撞上旧结果行时，新结果必须胜出。
	newerLegacyHost := "10.9.5.1"
	olderCanonicalID := insertAttempt(newerLegacyHost, "app", AttemptOK, "", "", 2,
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC))
	newerLegacyID := insertAttempt(newerLegacyHost, "", AttemptFail, AttemptErrorAuthRejected,
		"denied late", 3, time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC))
	insertReservation(olderCanonicalID, AttemptOK)
	insertReservation(newerLegacyID, AttemptFail)

	// 已规范化行较新：旧空 identity 行并入后，保留较新的成功结果。
	newerCanonicalHost := "10.9.5.2"
	olderLegacyID := insertAttempt(newerCanonicalHost, "", AttemptFail, AttemptErrorAuthRejected,
		"denied early", 1, time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC))
	newerCanonicalID := insertAttempt(newerCanonicalHost, "app", AttemptOK, "", "", 4,
		time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC))
	insertReservation(olderLegacyID, AttemptFail)
	insertReservation(newerCanonicalID, AttemptOK)

	for run := 1; run <= 2; run++ {
		if _, err := d.Exec(schemaSQL); err != nil {
			t.Fatalf("schema run %d over identity collision: %v", run, err)
		}
	}

	type cellState struct {
		id        int64
		identity  string
		status    string
		errorKind string
		lastError string
		count     int
		updatedAt time.Time
	}
	readCell := func(host string) cellState {
		t.Helper()
		var rows int
		if err := d.QueryRow(`SELECT count(*) FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`, task.ID, cred.ID, host).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 1 {
			t.Fatalf("identity collision for %s left %d rows, want one", host, rows)
		}
		var got cellState
		if err := d.QueryRow(`SELECT id, identity, status, error_kind, last_error, attempt_count, updated_at
FROM credential_attempts WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`,
			task.ID, cred.ID, host).Scan(&got.id, &got.identity, &got.status, &got.errorKind,
			&got.lastError, &got.count, &got.updatedAt); err != nil {
			t.Fatal(err)
		}
		return got
	}
	readReservations := func(host string) (int, int) {
		t.Helper()
		var total, attempts int
		if err := d.QueryRow(`SELECT count(*), count(DISTINCT r.attempt_id)
FROM credential_attempt_reservations r
JOIN credential_attempts a ON a.id=r.attempt_id
WHERE a.task_id=$1 AND a.credential_id=$2 AND a.target_host=$3`,
			task.ID, cred.ID, host).Scan(&total, &attempts); err != nil {
			t.Fatal(err)
		}
		return total, attempts
	}

	newerLegacyCell := readCell(newerLegacyHost)
	if newerLegacyCell.identity != "app" || newerLegacyCell.count != 5 ||
		newerLegacyCell.status != AttemptFail ||
		newerLegacyCell.errorKind != AttemptErrorAuthRejected ||
		newerLegacyCell.lastError != "denied late" ||
		!newerLegacyCell.updatedAt.Equal(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("newer legacy result was not retained: %+v", newerLegacyCell)
	}
	if total, attempts := readReservations(newerLegacyHost); total != 2 || attempts != 1 {
		t.Fatalf("reservations for %s = total %d, attempts %d", newerLegacyHost, total, attempts)
	}
	newerCanonicalCell := readCell(newerCanonicalHost)
	if newerCanonicalCell.identity != "app" || newerCanonicalCell.count != 5 ||
		newerCanonicalCell.status != AttemptOK ||
		!newerCanonicalCell.updatedAt.Equal(time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("newer canonical result was not retained: %+v", newerCanonicalCell)
	}
	if total, attempts := readReservations(newerCanonicalHost); total != 2 || attempts != 1 {
		t.Fatalf("reservations for %s = total %d, attempts %d", newerCanonicalHost, total, attempts)
	}
	var allReservations int
	if err := d.QueryRow(`SELECT count(*) FROM credential_attempt_reservations
WHERE task_id=$1 AND credential_id=$2`, task.ID, cred.ID).Scan(&allReservations); err != nil {
		t.Fatal(err)
	}
	if allReservations != 4 {
		t.Fatalf("merged reservations = %d, want 4", allReservations)
	}

	// 合并后的次数必须计入预算，不能在较小的一行上重新发放尝试。
	for _, host := range []string{newerLegacyHost, newerCanonicalHost} {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
			CredentialCellKey{Identity: "app"}, 5)
		if err != nil {
			t.Fatal(err)
		}
		if res.Allowed || res.Used != 5 {
			t.Fatalf("budget bypassed on %s: %+v", host, res)
		}
	}
}

// 用户名和旧身份里的制表符、不换行空格、全角空格必须与运行时去空白规则一致，
// 并同样按 Unicode 码点截断到 200；否则迁移后的行与运行时预算查询指向不同
// 单元格。这里同时验证空白回填、长度截断、合并和第二次迁移的幂等性。
func TestSchemaNormalizesCredentialIdentityWhitespaceAndUnicodeLength(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credidentityspace")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	username := "\u00a0\t" + strings.Repeat("界", credentialCellIdentityLimit) + "x" + "\u3000\n"
	want := normalizeCredentialIdentity(username)
	if want != strings.Repeat("界", credentialCellIdentityLimit) {
		t.Fatalf("runtime normalization = %q", want)
	}
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: username,
		SecretCipher: []byte{1, 2, 3}, SecretHash: "identity-space-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.9.5.3", 22, "ssh"
	insert := func(identity, status, errorKind string, count int, updated time.Time) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count, updated_at)
VALUES ($1,$2,$3,$4,$5,'',$6,$7,$8,'', $9,$10)`,
			task.ID, cred.ID, host, port, protocol, identity, status, errorKind,
			count, updated); err != nil {
			t.Fatalf("insert attempt %q: %v", identity, err)
		}
	}
	insert("", AttemptOK, "", 2, time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC))
	variant := "\u3000\t" + strings.Repeat("界", credentialCellIdentityLimit) + "x" + "\u00a0"
	if normalizeCredentialIdentity(variant) != want {
		t.Fatalf("variant normalization = %q, want %q", normalizeCredentialIdentity(variant), want)
	}
	insert(variant, AttemptFail, AttemptErrorAuthRejected, 1, time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC))

	for run := 1; run <= 2; run++ {
		if _, err := d.Exec(schemaSQL); err != nil {
			t.Fatalf("schema run %d over whitespace identity: %v", run, err)
		}
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`, task.ID, cred.ID, host).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("whitespace normalization left %d rows, want one", rows)
	}
	var stored, status string
	var attempts int
	if err := d.QueryRow(`SELECT identity, status, attempt_count FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`, task.ID, cred.ID, host).
		Scan(&stored, &status, &attempts); err != nil {
		t.Fatal(err)
	}
	if stored != want || utf8.RuneCountInString(stored) != credentialCellIdentityLimit {
		t.Fatalf("stored identity = %q (%d runes), want %q", stored, utf8.RuneCountInString(stored), want)
	}
	if attempts != 3 || status != AttemptOK {
		t.Fatalf("merged whitespace cell = attempts %d status %q", attempts, status)
	}

	// 未显式指定身份时，预算查询按凭据用户名规范化；显式身份也必须落到同一格。
	for _, key := range []CredentialCellKey{{}, {Identity: username}} {
		used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key)
		if err != nil {
			t.Fatal(err)
		}
		if used != 3 {
			t.Fatalf("count for key %+v = %d, want 3", key, used)
		}
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: username}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.Used != 3 {
		t.Fatalf("whitespace identity bypassed budget: %+v", res)
	}
}

// C locale 下 PostgreSQL 的内置 lower() 不折叠非 ASCII 大写；运行时却按 root
// Unicode 规则折叠。数据库函数、用户名回填、显式身份写入、预算读取和预留
// 必须仍指向同一单元格，否则同一个凭据会因为调用路径不同获得不同预算。
func TestCredentialIdentityCaseFoldIgnoresLocale(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, _ := newFootholdCredentialTestTask(t, d, "credidentitycase")
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	username := "  ÄDMİN\u3000" // 非 ASCII 大小写加首尾空白
	want := normalizeCredentialIdentity(username)
	if want != "ädmi̇n" {
		t.Fatalf("runtime normalization = %q, want %q", want, "ädmi̇n")
	}
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: username,
		SecretCipher: []byte{1, 2, 3}, SecretHash: "identity-case-hash",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 显式指定 C 排序规则复现 C locale：函数必须忽略输入排序规则，仍按 Go
	// 使用的 root Unicode 小写映射返回同一个值。
	for _, raw := range []string{username, "ÄDMİN", "ΟΣ"} {
		var folded string
		if err := d.QueryRow(`SELECT credential_cell_identity($1::text COLLATE "C")`, raw).Scan(&folded); err != nil {
			t.Fatal(err)
		}
		if got := normalizeCredentialIdentity(raw); folded != got {
			t.Fatalf("C-locale fold of %q = %q, Go = %q", raw, folded, got)
		}
	}

	host, port, protocol := "10.9.5.7", 22, "ssh"
	// 一次按凭据用户名解析身份，一次按显式身份写入；两条路径必须合并到同一格。
	if err := d.RecordCredentialAttemptDetail(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{}, AttemptFail, AttemptErrorAuthRejected, "username path"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordCredentialAttemptDetail(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: "  Ädmİn\u3000"}, AttemptFail, AttemptErrorAuthRejected, "explicit path"); err != nil {
		t.Fatal(err)
	}
	var rows, attempts int
	var stored string
	if err := d.QueryRow(`SELECT count(*), COALESCE(SUM(attempt_count),0), COALESCE(MAX(identity),'')
FROM credential_attempts WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`,
		task.ID, cred.ID, host).Scan(&rows, &attempts, &stored); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || attempts != 2 || stored != want {
		t.Fatalf("identity split rows=%d attempts=%d identity=%q, want one row, 2 attempts, %q",
			rows, attempts, stored, want)
	}

	for _, key := range []CredentialCellKey{{}, {Identity: username}, {Identity: "ÄDMİN"}, {Identity: "ädmi̇n"}} {
		used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key)
		if err != nil {
			t.Fatal(err)
		}
		if used != 2 {
			t.Fatalf("count for key %+v = %d, want 2", key, used)
		}
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol,
		CredentialCellKey{Identity: "ÄDMİN"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.Used != 2 || res.Identity != want {
		t.Fatalf("reservation bypassed shared budget: %+v", res)
	}
}

// 合并后的尝试次数超出 INTEGER 时无法无损保留全部预算，迁移必须中止而不是
// 截断、覆盖或删除其中一行；回滚到迁移前保存点后两行与计数原样保留。
func TestSchemaAbortsCredentialIdentityMergeThatWouldLoseCounts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credidentityoverflow")
	host, port, protocol := "10.9.5.4", 443, "https"

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // 测试不提交
	insert := func(identity string, count int) {
		t.Helper()
		if _, err := tx.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'',$6,'auth_ok','','',$7)`,
			task.ID, cred.ID, host, port, protocol, identity, count); err != nil {
			t.Fatalf("insert attempt %q: %v", identity, err)
		}
	}
	insert("app", 2147483647)
	insert("", 1)
	if _, err := tx.Exec(`SAVEPOINT before_identity_migration`); err != nil {
		t.Fatal(err)
	}

	_, err = tx.Exec(schemaSQL)
	if err == nil {
		t.Fatal("identity merge must abort when attempt_count cannot be summed losslessly")
	}
	if !strings.Contains(err.Error(), "would overflow attempt_count") {
		t.Fatalf("unexpected migration error: %v", err)
	}
	// 迁移报错后事务进入 aborted 状态；回到保存点即可检查它没有留下部分合并。
	if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT before_identity_migration`); err != nil {
		t.Fatal(err)
	}
	var rows, counts int64
	if err := tx.QueryRow(`SELECT count(*), COALESCE(SUM(attempt_count),0)
FROM credential_attempts WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`,
		task.ID, cred.ID, host).Scan(&rows, &counts); err != nil {
		t.Fatal(err)
	}
	if rows != 2 || counts != 2147483648 {
		t.Fatalf("aborted migration changed history: rows=%d counts=%d", rows, counts)
	}
}

// Identity cells keep independent atomic budgets.
func TestReserveCredentialAttemptKeepsCellsIndependent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credcellreserve")
	host, port, protocol := "10.9.0.10", 443, "https"
	alice := CredentialCellKey{Identity: "alice", Zone: "task:direct"}
	bob := CredentialCellKey{Identity: "bob", Zone: "task:direct"}
	for _, key := range []CredentialCellKey{alice, bob} {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, key, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allowed || res.Used != 1 {
			t.Fatalf("cell %+v reservation = %+v", key, res)
		}
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, alice, 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed {
		t.Fatalf("alice budget was shared with bob: %+v", res)
	}
	for key, want := range map[CredentialCellKey]int{alice: 1, bob: 1} {
		if used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, key); err != nil || used != want {
			t.Fatalf("cell %+v used=%d err=%v, want %d", key, used, err, want)
		}
	}
}

// The matrix settlement and the credential health update commit together. When
// the health row cannot be updated, the settled cell must roll back instead of
// reporting an attempt whose health write was lost.
func TestReservedSettlementRollsBackMatrixWhenHealthFails(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credrollback")
	otherTask, _ := newFootholdCredentialTestTask(t, d, "credrollback-other")
	t.Cleanup(func() { _ = d.DeleteTask(otherTask.ID) })
	otherCred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: otherTask.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "credrollback-other-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	host, port, protocol := "10.9.5.7", 5432, "postgres"
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 1)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	// Point the reserved cell at a credential from another task: the matrix row
	// matches, while the health update for this task finds no credential.
	if _, err := d.Exec(`UPDATE credential_attempts SET credential_id=$1
WHERE task_id=$2 AND credential_id=$3`, otherCred.ID, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE credential_attempt_reservations SET credential_id=$1 WHERE id=$2`,
		otherCred.ID, res.ReservationID); err != nil {
		t.Fatal(err)
	}
	err = d.RecordReservedCredentialOutcomeDetail(task.ID, otherCred.ID, res.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy)
	if err == nil {
		t.Fatal("settlement with an unresolvable health row succeeded")
	}
	var status string
	var count int
	if err := d.QueryRow(`SELECT status, attempt_count FROM credential_attempts
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3 AND target_port=$4 AND protocol=$5`,
		task.ID, otherCred.ID, host, port, protocol).Scan(&status, &count); err != nil {
		t.Fatal(err)
	}
	if status != AttemptUntested || count != 1 {
		t.Fatalf("matrix update survived the failed health write: status=%q count=%d", status, count)
	}
}

// Concurrent settlements for one cell must leave the attempt count and the
// credential breaker consistent: only consumed outcomes remain counted.
func TestConcurrentReservedSettlementsKeepHealthConsistent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credsettlerace")
	host, port, protocol := "10.9.6.7", 5432, "postgres"
	const workers = 12
	reservationIDs := make([]int64, 0, workers)
	for range workers {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, workers)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allowed {
			t.Fatalf("reservation refused before the cap: %+v", res)
		}
		reservationIDs = append(reservationIDs, res.ReservationID)
	}
	const consumed = workers / 2
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i, reservationID := range reservationIDs {
		wg.Add(1)
		go func(i int, reservationID int64) {
			defer wg.Done()
			if i%2 == 0 {
				errs <- d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, reservationID,
					AttemptFail, AttemptErrorAuthRejected, "denied", time.Now(), true, DefaultCredentialPolicy)
				return
			}
			errs <- d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, reservationID,
				AttemptNetErr, AttemptErrorTransport, "reset", time.Now(), false, DefaultCredentialPolicy)
		}(i, reservationID)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent settlement failed: %v", err)
		}
	}
	used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{})
	if err != nil || used != consumed {
		t.Fatalf("recorded attempts = %d (err=%v), want %d", used, err, consumed)
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FailCount != consumed || got.Health != "failed" {
		t.Fatalf("credential health = %+v, want fail_count=%d failed", got, consumed)
	}
}

// An unknown trust zone must count every zone's history for the target, so a
// caller that cannot name its zone cannot probe past the cap.
func TestReserveCredentialAttemptCountsAllZonesWhenZoneUnknown(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credunknownzone")
	host, port, protocol := "10.9.21.4", 5432, "postgres"
	for _, zone := range []string{"task:alpha", "task:beta"} {
		if err := d.RecordCredentialAttemptDetail(task.ID, cred.ID, host, port, protocol,
			CredentialCellKey{Zone: zone}, AttemptFail, AttemptErrorAuthRejected, "denied"); err != nil {
			t.Fatal(err)
		}
	}
	used, err := d.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{})
	if err != nil || used != 2 {
		t.Fatalf("unknown-zone count = %d (err=%v), want 2 across zones", used, err)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed {
		t.Fatalf("unknown zone reserved past the cap: %+v", res)
	}
	if res.Used != 2 || res.Limit != 2 {
		t.Fatalf("refusal = %+v, want used=2 limit=2", res)
	}
}

func TestReserveCredentialAttemptSharesBudgetAcrossZones(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credzonebudget")
	host, port, protocol := "10.9.21.5", 5432, "postgres"
	first, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{Zone: "task:alpha"}, 1)
	if err != nil || !first.Allowed {
		t.Fatalf("first reservation = %+v err=%v", first, err)
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{Zone: "task:beta"}, 1)
	if err != nil || blocked.Allowed || blocked.Used != 1 {
		t.Fatalf("other zone reservation = %+v err=%v, want blocked with used=1", blocked, err)
	}
	other, err := d.ReserveCredentialAttempt(task.ID, cred.ID, "10.9.21.6", port, protocol, CredentialCellKey{Zone: "task:beta"}, 1)
	if err != nil || !other.Allowed || other.Used != 1 {
		t.Fatalf("other target reservation = %+v err=%v, want allowed with used=1", other, err)
	}
}

// A settlement that could not be recorded leaves the breaker state unknown.
// The credential must refuse every later reservation until the row is settled.
func TestUnsettledSettlementBlocksReservationUntilSettled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credunsettled")
	host, port, protocol := "10.9.22.8", 5432, "postgres"
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 2)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	key := CredentialCellKey{Identity: res.Identity, Zone: res.NetworkZone}
	if err := d.MarkCredentialAttemptUnsettled(task.ID, cred.ID, res.ReservationID, "writeback failed"); err != nil {
		t.Fatal(err)
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, key, 2)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != res.ReservationID {
		t.Fatalf("unsettled credential reserved again: %+v", blocked)
	}
	rows, err := d.ListCredentialAttempts(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !rows[0].SettlementFailed {
		t.Fatalf("matrix does not expose the unsettled cell: %+v", rows)
	}
	// Settling the flagged reservation records the missing outcome and clears
	// only that reservation's block.
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptNetErr, AttemptErrorTransport, "reset", time.Now(), false, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	reopened, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, key, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("settled credential still refused: %+v", reopened)
	}
}

// One reservation's success must not erase another in-flight attempt's
// unresolved marker. Only reviewing that exact reservation reopens the
// credential.
func TestSettlementSuccessKeepsOtherUnsettledReservationBlocked(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credindependent")
	host, port, protocol := "10.9.30.7", 5432, "postgres"

	first, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !first.Allowed {
		t.Fatalf("first reservation = %+v err=%v", first, err)
	}
	second, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !second.Allowed {
		t.Fatalf("second reservation = %+v err=%v", second, err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, first.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if err := d.MarkCredentialAttemptUnsettled(task.ID, cred.ID, second.ReservationID, "write failed"); err != nil {
		t.Fatal(err)
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != second.ReservationID {
		t.Fatalf("success of the first reservation cleared the second: %+v", blocked)
	}
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, second.ReservationID,
		"alice", "确认该次认证结果不可得，已复核", time.Now()); err != nil {
		t.Fatal(err)
	}
	reopened, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("reviewed reservation still blocked authentication: %+v", reopened)
	}
}

// Concurrent settlements and unresolved markers on one credential all commit,
// and each marker keeps blocking after the successful settlements finish.
func TestConcurrentSettlementKeepsIndependentUnresolvedReservations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credsetmix")
	host, port, protocol := "10.9.31.7", 5432, "postgres"
	const workers = 10
	ids := make([]int64, 0, workers)
	const spendLimit = workers + 1
	for range workers {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, spendLimit)
		if err != nil || !res.Allowed {
			t.Fatalf("reservation = %+v err=%v", res, err)
		}
		ids = append(ids, res.ReservationID)
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id int64) {
			defer wg.Done()
			if i%2 == 0 {
				errs <- d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, id,
					AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy)
				return
			}
			errs <- d.MarkCredentialAttemptUnsettled(task.ID, cred.ID, id, "write failed")
		}(i, id)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent settlement failed: %v", err)
		}
	}
	open, err := d.ListOpenCredentialAttemptReservations(task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != workers/2 {
		t.Fatalf("open reservations = %d, want %d", len(open), workers/2)
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, spendLimit)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed {
		t.Fatalf("successful settlements cleared unresolved reservations: %+v", blocked)
	}
	for _, row := range open {
		if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, row.ID,
			"alice", "复核未结算预留", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, spendLimit)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("reviewed reservations still blocked authentication: %+v", reopened)
	}
}

// A reservation that is still in flight in one process blocks another process
// immediately, while the owning process keeps its independent concurrent
// attempts.
func TestInFlightReservationBlocksAnotherProcess(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, cred := reservationTestCredential(t, first, "credotherproc")
	t.Cleanup(func() { _ = first.Close() })
	second, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	host, port, protocol := "10.9.44.7", 5432, "postgres"

	res, err := first.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("first process reservation = %+v err=%v", res, err)
	}
	blocked, err := second.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != res.ReservationID {
		t.Fatalf("other process ignored the in-flight reservation: %+v", blocked)
	}
	next, err := first.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !next.Allowed {
		t.Fatalf("owning process refused its concurrent in-flight attempt: %+v", next)
	}
}

// A process that exits after reserving leaves a pending reservation. A rebuilt
// process sees it, and once the lease elapses the attempt blocks new
// authentication until the reservation is reviewed.
func TestCredentialReservationProcessRebuildRecovery(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, cred := reservationTestCredential(t, first, "credrebuild")
	host, port, protocol := "10.9.32.7", 5432, "postgres"
	res, err := first.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	reservationID := res.ReservationID
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	rebuilt, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = rebuilt.DeleteTask(task.ID)
		_ = rebuilt.Close()
	})
	var state string
	var count int
	if err := rebuilt.QueryRow(`SELECT r.state, a.attempt_count
FROM credential_attempt_reservations r JOIN credential_attempts a ON a.id=r.attempt_id
WHERE r.id=$1`, reservationID).Scan(&state, &count); err != nil {
		t.Fatal(err)
	}
	if state != CredentialReservationPending || count != 1 {
		t.Fatalf("rebuilt process saw state=%q count=%d, want pending/1", state, count)
	}
	// The rebuilt process sees a pending reservation owned by the earlier run.
	// It cannot prove the authentication was not issued, so it blocks at once.
	if unresolved, err := rebuilt.CredentialReservationUnresolved(task.ID, cred.ID, reservationID); err != nil || !unresolved {
		t.Fatalf("rebuilt process lost the pending reservation: unresolved=%v err=%v", unresolved, err)
	}
	blocked, err := rebuilt.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != reservationID {
		t.Fatalf("abandoned reservation did not block after rebuild: %+v", blocked)
	}
	if _, err := rebuilt.Exec(`UPDATE credential_attempt_reservations
SET lease_expires_at=now() - interval '1 second' WHERE id=$1`, reservationID); err != nil {
		t.Fatal(err)
	}
	if n, err := rebuilt.ExpireStaleCredentialAttemptReservations(time.Now()); err != nil {
		t.Fatal(err)
	} else if n != 1 {
		t.Fatalf("expired reservations = %d, want 1", n)
	}
	if err := rebuilt.ResolveCredentialAttemptReservation(task.ID, cred.ID, reservationID,
		"alice", "确认进程退出前未发出认证", time.Now()); err != nil {
		t.Fatal(err)
	}
	reopened, err := rebuilt.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("reviewed reservation still blocked: %+v", reopened)
	}
}

// A database outage during settlement is reported and leaves the pending
// reservation as the auditable recovery state. Once the database returns, the
// lease sweep blocks the credential until review.
func TestCredentialReservationDatabaseFailureKeepsRecoveryState(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, cred := reservationTestCredential(t, first, "creddbfail")
	host, port, protocol := "10.9.33.7", 5432, "postgres"
	res, err := first.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	reservationID := res.ReservationID
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, reservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err == nil {
		t.Fatal("settlement on a closed database did not report a failure")
	}

	reopenedDB, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reopenedDB.DeleteTask(task.ID)
		_ = reopenedDB.Close()
	})
	var state string
	if err := reopenedDB.QueryRow(`SELECT state FROM credential_attempt_reservations WHERE id=$1`,
		reservationID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != CredentialReservationPending {
		t.Fatalf("failed settlement changed the reservation to %q, want pending", state)
	}
	blocked, err := reopenedDB.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != reservationID {
		t.Fatalf("recovered database did not block the abandoned reservation: %+v", blocked)
	}
	if _, err := reopenedDB.Exec(`UPDATE credential_attempt_reservations
SET lease_expires_at=now() - interval '1 second' WHERE id=$1`, reservationID); err != nil {
		t.Fatal(err)
	}
	if _, err := reopenedDB.ExpireStaleCredentialAttemptReservations(time.Now()); err != nil {
		t.Fatal(err)
	}
	if unresolved, err := reopenedDB.CredentialReservationUnresolved(task.ID, cred.ID, reservationID); err != nil || !unresolved {
		t.Fatalf("expired reservation is not reviewable: unresolved=%v err=%v", unresolved, err)
	}
}

// A refund that fails is reported and leaves the reservation recoverable. A
// terminal reservation cannot be refunded again.
func TestCredentialReservationRefundFailureIsReportedAndRecoverable(t *testing.T) {
	dsn := testDSN(t)
	first, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, cred := reservationTestCredential(t, first, "credreffail")
	host, port, protocol := "10.9.34.7", 5432, "postgres"
	res, err := first.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	reservationID := res.ReservationID
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.ReleaseCredentialAttempt(task.ID, cred.ID, reservationID); err == nil {
		t.Fatal("refund on a closed database did not report a failure")
	}

	reopenedDB, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reopenedDB.DeleteTask(task.ID)
		_ = reopenedDB.Close()
	})
	var state string
	var count int
	if err := reopenedDB.QueryRow(`SELECT r.state, a.attempt_count
FROM credential_attempt_reservations r JOIN credential_attempts a ON a.id=r.attempt_id
WHERE r.id=$1`, reservationID).Scan(&state, &count); err != nil {
		t.Fatal(err)
	}
	if state != CredentialReservationPending || count != 1 {
		t.Fatalf("failed refund left state=%q count=%d, want pending/1", state, count)
	}
	if err := reopenedDB.ReleaseCredentialAttempt(task.ID, cred.ID, reservationID); err != nil {
		t.Fatalf("retried refund failed: %v", err)
	}
	if err := reopenedDB.ReleaseCredentialAttempt(task.ID, cred.ID, reservationID); !errors.Is(err, ErrCredentialReservationSettled) {
		t.Fatalf("second refund error = %v, want ErrCredentialReservationSettled", err)
	}
	if used, err := reopenedDB.CredentialAttemptCountCell(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}); err != nil || used != 0 {
		t.Fatalf("refunded reservation left %d attempts (err=%v)", used, err)
	}
	if unresolved, err := reopenedDB.CredentialReservationUnresolved(task.ID, cred.ID, reservationID); err != nil || unresolved {
		t.Fatalf("refunded reservation still unresolved: unresolved=%v err=%v", unresolved, err)
	}
}

// The persisted breaker state is re-read inside the credential lock, so an
// operator lock or an active cooldown refuses the reservation even when the
// caller checked the credential before.
func TestReserveCredentialAttemptRechecksPersistedBreaker(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credbreaker")
	host, port, protocol := "10.9.40.7", 5432, "postgres"

	if _, err := d.Exec(`UPDATE task_credentials SET health='locked'
WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.BreakerReason == "" {
		t.Fatalf("locked credential reserved: %+v", res)
	}

	if _, err := d.Exec(`UPDATE task_credentials SET health='failed',
cooldown_until=now() + interval '10 minutes' WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	res, err = d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || !strings.Contains(res.BreakerReason, "cooldown") {
		t.Fatalf("cooling credential reserved: %+v", res)
	}

	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=now() - interval '1 second'
WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	res, err = d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed {
		t.Fatalf("credential with elapsed cooldown was refused: %+v", res)
	}
}

// A settlement that locks the credential while a reservation is waiting must be
// honored: the reservation re-reads the breaker after the lock is released
// instead of trusting its pre-lock check.
func TestReserveCredentialAttemptRechecksBreakerAfterLockWait(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credlockwait")
	host, port, protocol := "10.9.41.7", 5432, "postgres"

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // committed below before the assertion
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		fmt.Sprintf("credential-attempts:%d:%d", task.ID, cred.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE task_credentials SET health='failed',
cooldown_until=now() + interval '10 minutes' WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}

	type claim struct {
		res CredentialAttemptReservation
		err error
	}
	done := make(chan claim, 1)
	go func() {
		res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
		done <- claim{res: res, err: err}
	}()
	waitForAdvisoryLockWaiter(t, d, fmt.Sprintf("credential-attempts:%d:%d", task.ID, cred.ID))
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	got := <-done
	if got.err != nil {
		t.Fatal(got.err)
	}
	if got.res.Allowed || got.res.BreakerReason == "" {
		t.Fatalf("reservation ignored the breaker committed while it waited: %+v", got.res)
	}
}

func waitForAdvisoryLockWaiter(t *testing.T, d *DB, key string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := d.QueryRow(`SELECT count(*) FROM pg_locks
WHERE locktype='advisory' AND NOT granted
  AND classid::bigint = ((hashtextextended($1, 0) >> 32) & 4294967295)
  AND objid::bigint = (hashtextextended($1, 0) & 4294967295)`, key).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("reservation did not wait for the credential lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A settlement write that the database rejects leaves the pending reservation
// blocking, including for a later reservation of the same process. Retrying the
// settlement after the database recovers records the outcome and reopens the
// credential.
func TestFailedSettlementLeavesReservationBlockingUntilSettled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credfailsettle")
	host, port, protocol := "10.9.42.7", 5432, "postgres"
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	fn := fmt.Sprintf("cred_fail_res_%d", res.ReservationID)
	if _, err := d.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'forced settlement failure'; END $$`, fn)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec("DROP FUNCTION IF EXISTS " + fn + "() CASCADE") })
	if _, err := d.Exec(fmt.Sprintf(`CREATE TRIGGER cred_fail_res BEFORE UPDATE ON credential_attempt_reservations
FOR EACH ROW WHEN (OLD.id = %d) EXECUTE FUNCTION %s()`, res.ReservationID, fn)); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err == nil {
		t.Fatal("settlement that the database rejected reported success")
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || !blocked.SettlementFailed || blocked.BlockedReservationID != res.ReservationID {
		t.Fatalf("failed settlement did not block the same process: %+v", blocked)
	}

	if _, err := d.Exec(`DROP TRIGGER cred_fail_res ON credential_attempt_reservations`); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, res.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatalf("retried settlement failed: %v", err)
	}
	reopened, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("settled reservation still blocked: %+v", reopened)
	}
}

// Concurrent settlements that open the breaker must be visible to the next
// reservation, which then refuses instead of spending the cell budget.
func TestReserveCredentialAttemptAfterConcurrentBreakerTrips(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credsettletrip")
	host, port, protocol := "10.9.43.7", 5432, "postgres"
	const limit = 3
	first, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, limit)
	if err != nil || !first.Allowed {
		t.Fatalf("first reservation = %+v err=%v", first, err)
	}
	second, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, limit)
	if err != nil || !second.Allowed {
		t.Fatalf("second reservation = %+v err=%v", second, err)
	}
	policy := CredentialPolicy{
		LockoutThreshold: 1, Cooldown: 30 * time.Minute, MaxAttemptsPerTarget: limit,
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, reservationID := range []int64{first.ReservationID, second.ReservationID} {
		wg.Add(1)
		go func(reservationID int64) {
			defer wg.Done()
			errs <- d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, reservationID,
				AttemptFail, AttemptErrorAuthRejected, "denied", time.Now(), true, policy)
		}(reservationID)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent settlement failed: %v", err)
		}
	}
	blocked, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, limit)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Allowed || blocked.BreakerReason == "" {
		t.Fatalf("reservation ignored the breaker opened by concurrent settlements: %+v", blocked)
	}

	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=now() - interval '1 second'
WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	reopened, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, limit)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Allowed {
		t.Fatalf("elapsed cooldown did not reopen the credential: %+v", reopened)
	}
}

// Human review requires an elapsed lease or a persisted unresolved marker and
// a written reason; it never rewrites a settled reservation.
func TestResolveCredentialAttemptReservationRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credresolve")
	host, port, protocol := "10.9.35.7", 5432, "postgres"
	res, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !res.Allowed {
		t.Fatalf("reservation = %+v err=%v", res, err)
	}
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, res.ReservationID,
		"alice", "提前复核", time.Now()); err == nil {
		t.Fatal("resolved a reservation that is still inside its lease")
	}
	if _, err := d.Exec(`UPDATE credential_attempt_reservations
SET lease_expires_at=now() - interval '1 second' WHERE id=$1`, res.ReservationID); err != nil {
		t.Fatal(err)
	}
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, res.ReservationID,
		"alice", "", time.Now()); err == nil {
		t.Fatal("resolved an unresolved reservation without a reason")
	}
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, res.ReservationID,
		"alice", "确认未发出认证", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Idempotent review retry.
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, res.ReservationID,
		"alice", "确认未发出认证", time.Now()); err != nil {
		t.Fatalf("repeated review failed: %v", err)
	}
	var resolvedBy, reason string
	if err := d.QueryRow(`SELECT resolved_by, resolved_reason FROM credential_attempt_reservations WHERE id=$1`,
		res.ReservationID).Scan(&resolvedBy, &reason); err != nil {
		t.Fatal(err)
	}
	if resolvedBy != "alice" || reason != "确认未发出认证" {
		t.Fatalf("review audit = %q/%q", resolvedBy, reason)
	}
	// A settled reservation cannot be turned into a review row.
	second, err := d.ReserveCredentialAttempt(task.ID, cred.ID, host, port, protocol, CredentialCellKey{}, 3)
	if err != nil || !second.Allowed {
		t.Fatalf("second reservation = %+v err=%v", second, err)
	}
	if err := d.RecordReservedCredentialOutcomeDetail(task.ID, cred.ID, second.ReservationID,
		AttemptOK, "", "", time.Now(), true, DefaultCredentialPolicy); err != nil {
		t.Fatal(err)
	}
	if err := d.ResolveCredentialAttemptReservation(task.ID, cred.ID, second.ReservationID,
		"alice", "尝试改写", time.Now()); !errors.Is(err, ErrCredentialReservationSettled) {
		t.Fatalf("resolve settled reservation error = %v", err)
	}
}

// Upgrading a database that already marked a cell settlement_failed must move
// the block into an independent unsettled reservation and drop the ambiguous
// boolean.
func TestSchemaMigratesSettlementFailedIntoReservation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credmigrateflag")
	host, port, protocol := "10.9.36.7", 5432, "postgres"
	if _, err := d.Exec(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count)
VALUES ($1,$2,$3,$4,$5,'','app','auth_unknown','','outcome missing',1)`,
		task.ID, cred.ID, host, port, protocol); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // test rolls back the simulated migration
	if _, err := tx.Exec(`ALTER TABLE credential_attempts
ADD COLUMN IF NOT EXISTS settlement_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE credential_attempts SET settlement_failed=true
WHERE task_id=$1 AND credential_id=$2 AND target_host=$3`, task.ID, cred.ID, host); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("apply schema to pre-upgrade flag: %v", err)
	}
	var columns int
	if err := tx.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='credential_attempts'
  AND column_name='settlement_failed'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatal("settlement_failed column survived the migration")
	}
	var state, detail string
	if err := tx.QueryRow(`SELECT r.state, r.detail
FROM credential_attempt_reservations r JOIN credential_attempts a ON a.id=r.attempt_id
WHERE a.task_id=$1 AND a.credential_id=$2 AND a.target_host=$3`, task.ID, cred.ID, host).
		Scan(&state, &detail); err != nil {
		t.Fatal(err)
	}
	if state != CredentialReservationUnsettled || detail == "" {
		t.Fatalf("migrated reservation = %q/%q", state, detail)
	}
}

// 旧 settlement_failed 标记描述的是最近一次无法写回的认证；同一单元格可能
// 还保留更早的 settled/refunded 终态、另一次仍在进行的 pending、已人工复核
// 的 resolved，甚至来自旧迁移的 unsettled 预留。迁移不能把这些历史当成本次
// 失败的结果，必须为每个标记单独建立 unsettled 阻断，直到人工复核。
func TestSchemaSettlementFailedKeepsBlockWithOtherReservations(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credmigratehistory")
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // 测试回滚模拟迁移

	if _, err := tx.Exec(`ALTER TABLE credential_attempts
ADD COLUMN IF NOT EXISTS settlement_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatal(err)
	}
	var attemptIDs []int64
	for i, state := range []string{
		CredentialReservationSettled,
		CredentialReservationRefunded,
		CredentialReservationResolved,
		CredentialReservationPending,
		CredentialReservationUnsettled,
	} {
		host := fmt.Sprintf("10.9.36.%d", 8+i)
		var attemptID int64
		if err := tx.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count, settlement_failed)
VALUES ($1,$2,$3,5432,'postgres','','app','auth_unknown','','outcome missing',1,true)
RETURNING id`, task.ID, cred.ID, host).Scan(&attemptID); err != nil {
			t.Fatal(err)
		}
		attemptIDs = append(attemptIDs, attemptID)
		detail := "historical result"
		if state == CredentialReservationUnsettled {
			detail = ""
		}
		if _, err := tx.Exec(`INSERT INTO credential_attempt_reservations(
 attempt_id, task_id, credential_id, owner_id, state, consume, status, error_kind,
 detail, lease_expires_at, resolved_by, resolved_reason, resolved_at, created_at, updated_at)
VALUES ($1,$2,$3,'old-process',$4,
        CASE WHEN $4 IN ('settled','refunded') THEN true ELSE NULL END,
        'auth_fail','',$5,
        CASE WHEN $4='pending' THEN now()+interval '1 hour' ELSE now()-interval '1 hour' END,
        CASE WHEN $4='resolved' THEN 'reviewer' ELSE '' END,
        CASE WHEN $4='resolved' THEN 'checked earlier attempt' ELSE '' END,
        CASE WHEN $4='resolved' THEN now()-interval '30 minutes' ELSE NULL END,
        now()-interval '2 hours', now()-interval '1 hour')`,
			attemptID, task.ID, cred.ID, state, detail); err != nil {
			t.Fatal(err)
		}
	}

	// 连跑两次验证迁移幂等；第二次没有 settlement_failed 列，不能重复插入。
	for run := 1; run <= 2; run++ {
		if _, err := tx.Exec(schemaSQL); err != nil {
			t.Fatalf("schema run %d over reservation history: %v", run, err)
		}
	}

	var unsettled, settled, refunded, resolved, pending, withDetail int
	if err := tx.QueryRow(`SELECT
  count(*) FILTER (WHERE state='unsettled'),
  count(*) FILTER (WHERE state='settled'),
  count(*) FILTER (WHERE state='refunded'),
  count(*) FILTER (WHERE state='resolved'),
  count(*) FILTER (WHERE state='pending'),
  count(*) FILTER (WHERE state='unsettled' AND detail<>'')
FROM credential_attempt_reservations
WHERE task_id=$1 AND credential_id=$2`, task.ID, cred.ID).
		Scan(&unsettled, &settled, &refunded, &resolved, &pending, &withDetail); err != nil {
		t.Fatal(err)
	}
	if unsettled != 6 || settled != 1 || refunded != 1 || resolved != 1 || pending != 1 || withDetail != 5 {
		t.Fatalf("reservations unsettled=%d settled=%d refunded=%d resolved=%d pending=%d detailed=%d",
			unsettled, settled, refunded, resolved, pending, withDetail)
	}
	var blocked int
	if err := tx.QueryRow(`SELECT count(*) FROM (
  SELECT attempt_id FROM credential_attempt_reservations
  WHERE task_id=$1 AND credential_id=$2 AND state='unsettled' GROUP BY attempt_id
) blocked`, task.ID, cred.ID).Scan(&blocked); err != nil {
		t.Fatal(err)
	}
	if blocked != len(attemptIDs) {
		t.Fatalf("attempts with migrated unsettled block = %d, want %d", blocked, len(attemptIDs))
	}
}

// 迁移与删列必须同进同退：事务回滚后旧标记和原行保留，不能留下已插入的
// unsettled 预留或丢掉 settlement_failed 列。
func TestSchemaSettlementFailedMigrationRollsBack(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, cred := reservationTestCredential(t, d, "credmigraterollback")
	if _, err := d.Exec(`ALTER TABLE credential_attempts
ADD COLUMN IF NOT EXISTS settlement_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`ALTER TABLE credential_attempts DROP COLUMN IF EXISTS settlement_failed`)
	})
	var attemptID int64
	if err := d.QueryRow(`INSERT INTO credential_attempts(
 task_id, credential_id, target_host, target_port, protocol, network_zone, identity,
 status, error_kind, last_error, attempt_count, settlement_failed)
VALUES ($1,$2,'10.9.37.8',5432,'postgres','','app','auth_unknown','','outcome missing',1,true)
RETURNING id`, task.ID, cred.ID).Scan(&attemptID); err != nil {
		t.Fatal(err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // 显式回滚后再次调用只返回 ErrTxDone
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("apply schema in transaction: %v", err)
	}
	var columns, migrated int
	if err := tx.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='credential_attempts'
  AND column_name='settlement_failed'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatal("settlement_failed column survived the migration inside the transaction")
	}
	if err := tx.QueryRow(`SELECT count(*) FROM credential_attempt_reservations
WHERE attempt_id=$1 AND state='unsettled'`, attemptID).Scan(&migrated); err != nil {
		t.Fatal(err)
	}
	if migrated != 1 {
		t.Fatalf("migrated unsettled reservations = %d, want 1", migrated)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
WHERE table_schema=current_schema() AND table_name='credential_attempts'
  AND column_name='settlement_failed'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 1 {
		t.Fatal("rollback did not restore the settlement_failed column")
	}
	var flagged int
	if err := d.QueryRow(`SELECT count(*) FROM credential_attempts
WHERE id=$1 AND settlement_failed`, attemptID).Scan(&flagged); err != nil {
		t.Fatal(err)
	}
	if flagged != 1 {
		t.Fatalf("rollback lost the legacy settlement_failed marker: %d", flagged)
	}
	if err := d.QueryRow(`SELECT count(*) FROM credential_attempt_reservations
WHERE attempt_id=$1`, attemptID).Scan(&migrated); err != nil {
		t.Fatal(err)
	}
	if migrated != 0 {
		t.Fatalf("rollback left %d migrated reservations", migrated)
	}
}
