package db

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestCredentialReservationOperationsRaceCredentialDeletion(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	operations := []struct {
		name string
		run  func(*DB, int64, int64, int64) error
	}{
		{"settlement", func(db *DB, taskID, credID, reservationID int64) error {
			return db.RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID, AttemptUnknown, AttemptErrorTargetDenied, "outcome", time.Now(), true, DefaultCredentialPolicy)
		}},
		{"refund", func(db *DB, taskID, credID, reservationID int64) error {
			return db.RecordReservedCredentialOutcomeDetail(taskID, credID, reservationID, AttemptNetErr, AttemptErrorTransport, "connection refused", time.Now(), false, DefaultCredentialPolicy)
		}},
		{"release", func(db *DB, taskID, credID, reservationID int64) error {
			return db.ReleaseCredentialAttempt(taskID, credID, reservationID)
		}},
	}
	for _, operation := range operations {
		for _, deletionFirst := range []bool{false, true} {
			name := operation.name + "/operation-first"
			if deletionFirst {
				name = operation.name + "/deletion-first"
			}
			t.Run(name, func(t *testing.T) {
				task, cred := reservationTestCredential(t, d, "delete-race-"+name)
				reservation, err := d.ReserveCredentialAttempt(task.ID, cred.ID, "10.9.0.8", 5432, "postgres", CredentialCellKey{}, 1)
				if err != nil || !reservation.Allowed {
					t.Fatalf("reserve=%+v err=%v", reservation, err)
				}
				barrier, _ := openTaskDeleteTestDB(t, dsn)
				tx, err := barrier.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if deletionFirst {
					if _, err := tx.Exec(`DELETE FROM task_credentials WHERE task_id=$1 AND id=$2`, task.ID, cred.ID); err != nil {
						t.Fatal(err)
					}
				} else {
					var attemptID int64
					if err := tx.QueryRow(`SELECT a.id FROM credential_attempts a JOIN credential_attempt_reservations r ON r.attempt_id=a.id WHERE r.id=$1 FOR UPDATE OF a`, reservation.ReservationID).Scan(&attemptID); err != nil {
						t.Fatal(err)
					}
				}

				worker, workerPID := openTaskDeleteTestDB(t, dsn)
				operationDone := make(chan error, 1)
				go func() { operationDone <- operation.run(worker, task.ID, cred.ID, reservation.ReservationID) }()
				if err := waitForTaskDeleteBlock(d, workerPID, operationDone); err != nil {
					t.Fatal(err)
				}
				var deleteDone chan error
				if !deletionFirst {
					deleter, deleterPID := openTaskDeleteTestDB(t, dsn)
					deleteDone = make(chan error, 1)
					go func() {
						deleted, err := deleter.DeleteTaskCredential(task.ID, cred.ID)
						if err == nil && !deleted {
							err = fmt.Errorf("credential was not deleted")
						}
						deleteDone <- err
					}()
					if err := waitForTaskDeleteBlock(d, deleterPID, deleteDone); err != nil {
						t.Fatal(err)
					}
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				err = waitForTaskDeleteResult(operationDone)
				if deletionFirst {
					if !errors.Is(err, ErrCredentialReservationNotFound) {
						t.Fatalf("operation after deletion: got %v, want reservation not found", err)
					}
				} else {
					if err != nil {
						t.Fatalf("operation during deletion: %v", err)
					}
					if err := waitForTaskDeleteResult(deleteDone); err != nil {
						t.Fatalf("delete credential: %v", err)
					}
				}
				if err := operation.run(worker, task.ID, cred.ID, reservation.ReservationID); !errors.Is(err, ErrCredentialReservationNotFound) {
					t.Fatalf("operation after deletion: got %v, want reservation not found", err)
				}
				var attempts, reservations int
				if err := d.QueryRow(`SELECT (SELECT count(*) FROM credential_attempts WHERE credential_id=$1), (SELECT count(*) FROM credential_attempt_reservations WHERE credential_id=$1)`, cred.ID).Scan(&attempts, &reservations); err != nil {
					t.Fatal(err)
				}
				if attempts != 0 || reservations != 0 {
					t.Fatalf("after deletion: attempts=%d reservations=%d", attempts, reservations)
				}
			})
		}
	}
}
