package agent

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

type c5StubResult struct{}

func (c5StubResult) LastInsertId() (int64, error) { return 0, nil }
func (c5StubResult) RowsAffected() (int64, error) { return 0, nil }

// c5StubSession records every statement without a network connection. A nil
// *sql.Row makes runSQLInspect skip the optional version probe.
type c5StubSession struct {
	execs      []string
	rowQueries int
}

func (s *c5StubSession) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errors.New("unexpected QueryContext")
}

func (s *c5StubSession) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	s.execs = append(s.execs, query)
	return c5StubResult{}, nil
}

func (s *c5StubSession) QueryRowContext(context.Context, string, ...any) *sql.Row {
	s.rowQueries++
	return nil
}

func c5HasExec(session *c5StubSession, want string) bool {
	for _, query := range session.execs {
		if query == want {
			return true
		}
	}
	return false
}

// MSSQL query mode without the explicit declaration must fail before any
// connection attempt, with an error that names the declaration and the
// alternative.
func TestDBInspectMSSQLQueryRequiresAllowWrite(t *testing.T) {
	ts := NewToolSet(nil, "")
	raw := []byte(`{"kind":"mssql","host":"127.0.0.1","port":1433,"mode":"query","query":"SELECT 1"}`)
	res, err := ts.dbInspect().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("MSSQL query without allow_write succeeded: %s", res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{"SQL Server没有只读事务", "allow_write=true", "写动作", "PostgreSQL", "MySQL"} {
		if !strings.Contains(text, want) {
			t.Fatalf("rejection %q is missing %q", text, want)
		}
	}

	if err := validateDBInspectRequest("mssql", "query", "SELECT 1", true); err != nil {
		t.Fatalf("allow_write=true was rejected locally: %v", err)
	}
	for _, mode := range []string{"ping", "schema", "secrets"} {
		if err := validateDBInspectRequest("mssql", mode, "", false); err != nil {
			t.Fatalf("%s mode changed under allow_write=false: %v", mode, err)
		}
	}
	for _, kind := range []string{"postgres", "mysql"} {
		if err := validateDBInspectRequest(kind, "query", "DELETE FROM users", true); err == nil ||
			!strings.Contains(err.Error(), "只允许单条只读查询") {
			t.Fatalf("%s write query accepted with allow_write=true: %v", kind, err)
		}
	}
}

// The deeper check in runSQLInspect executes no statement at all when MSSQL
// query mode is undeclared, including the version probe.
func TestRunSQLInspectMSSQLRejectsBeforeAnyStatement(t *testing.T) {
	ts := NewToolSet(nil, "")
	session := &c5StubSession{}
	_, err := ts.runSQLInspect(context.Background(), session, "mssql", "query", "SELECT 1", false, 20, "db:c5", "",
		func(context.Context, string) ([]string, [][]any, error) {
			t.Fatal("query executed despite the missing allow_write declaration")
			return nil, nil, nil
		})
	if err == nil || !strings.Contains(err.Error(), "allow_write=true") {
		t.Fatalf("runSQLInspect error = %v", err)
	}
	var local *dbLocalError
	if !errors.As(err, &local) {
		t.Fatalf("rejection is not a local error: %T %v", err, err)
	}
	if len(session.execs) != 0 || session.rowQueries != 0 {
		t.Fatalf("rejection touched the session: execs=%v row_queries=%d", session.execs, session.rowQueries)
	}
}

// PostgreSQL and MySQL keep their database-enforced read-only transaction even
// when the caller declares allow_write.
func TestDatabaseReadOnlyTransactionIgnoresAllowWrite(t *testing.T) {
	cases := []struct {
		kind  string
		begin string
	}{
		{"postgres", "BEGIN READ ONLY"},
		{"mysql", "START TRANSACTION READ ONLY"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			session := &c5StubSession{}
			ts := NewToolSet(nil, "")
			out, err := ts.runSQLInspect(context.Background(), session, tc.kind, "query", "SELECT 1 AS one", true, 20,
				"db:c5", "", func(context.Context, string) ([]string, [][]any, error) {
					return []string{"one"}, [][]any{{int64(1)}}, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			if out["row_count"] != 1 {
				t.Fatalf("row_count = %v, want1", out["row_count"])
			}
			if !c5HasExec(session, tc.begin) {
				t.Fatalf("allow_write=true skipped %q: execs=%v", tc.begin, session.execs)
			}
			if !c5HasExec(session, "ROLLBACK") {
				t.Fatalf("read-only transaction not rolled back: execs=%v", session.execs)
			}
		})
	}
}

// c5RecordingConn records the transaction statements runSQLInspect issues while
// executing them on a real PostgreSQL connection.
type c5RecordingConn struct {
	*sql.Conn
	execs []string
}

func (c *c5RecordingConn) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	c.execs = append(c.execs, query)
	return c.Conn.ExecContext(ctx, query, args...)
}

// A real PostgreSQL server proves the read-only transaction still wraps the
// query when allow_write is declared, and that a write inside it is rejected by
// the database.
func TestPostgresReadOnlyTransactionWithAllowWrite(t *testing.T) {
	target := c1PostgresTargetFromTestDSN(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	conn, sqlDB, err := openPostgresSession(ctx, c1DirectDial, target.host, target.port,
		target.database, target.user, target.password)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	defer conn.Close()

	recorder := &c5RecordingConn{Conn: conn}
	ts := NewToolSet(nil, "")
	out, err := ts.runSQLInspect(ctx, recorder, "postgres", "query", "SELECT 1 AS one", true, 20, "db:c5", "",
		func(ctx context.Context, query string) ([]string, [][]any, error) {
			return queryRows(ctx, conn, query)
		})
	if err != nil {
		t.Fatalf("allow_write=true broke the PostgreSQL query: %v", err)
	}
	if out["row_count"] != 1 {
		t.Fatalf("row_count = %v, want1", out["row_count"])
	}
	if !hasRecordedExec(recorder.execs, "BEGIN READ ONLY") {
		t.Fatalf("allow_write=true skipped BEGIN READ ONLY: %v", recorder.execs)
	}

	if err := beginReadOnly(ctx, conn, "postgres"); err != nil {
		t.Fatalf("opening a read-only transaction failed: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "CREATE TABLE c5_read_only_probe (id integer)"); err == nil {
		t.Fatal("CREATE TABLE succeeded in a read-only transaction")
	} else if !strings.Contains(strings.ToLower(err.Error()), "read-only") {
		t.Fatalf("write failed for another reason: %v", err)
	}
}

func hasRecordedExec(execs []string, want string) bool {
	for _, query := range execs {
		if query == want {
			return true
		}
	}
	return false
}
