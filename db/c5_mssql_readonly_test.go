package db

import (
	"strings"
	"testing"
)

// The enforcement matrix must describe the database channels as implemented:
// PostgreSQL and MySQL force a read-only transaction, while SQL Server query
// mode has no server-enforced read-only state.
func TestEnforcementDeclaresDatabaseReadOnlyCapability(t *testing.T) {
	enforcement := ProgramProfile{}.Enforcement()

	for _, key := range []string{"database_postgres", "database_mysql"} {
		entry, ok := enforcement[key]
		if !ok {
			t.Fatalf("enforcement is missing %s", key)
		}
		if entry.Status != "enforced" {
			t.Fatalf("%s status = %q, want enforced", key, entry.Status)
		}
		if !hasEnforcementControl(entry.Controls, "read_only_transaction") {
			t.Fatalf("%s controls = %v, want read_only_transaction", key, entry.Controls)
		}
	}

	mssql, ok := enforcement["database_mssql"]
	if !ok {
		t.Fatal("enforcement is missing database_mssql")
	}
	if mssql.Status != "unavailable" {
		t.Fatalf("database_mssql status = %q, want unavailable", mssql.Status)
	}
	if mssql.Note != "SQL Server无只读事务，query模式需显式 allow_write并按写动作审批" {
		t.Fatalf("database_mssql note = %q", mssql.Note)
	}
	if hasEnforcementControl(mssql.Controls, "read_only_transaction") {
		t.Fatalf("database_mssql claims a read-only transaction: %v", mssql.Controls)
	}
	for _, control := range []string{"allowed_actions", "approval_required"} {
		if !hasEnforcementControl(mssql.Controls, control) {
			t.Fatalf("database_mssql controls = %v, want %s", mssql.Controls, control)
		}
	}

	// No other channel may claim a read-only transaction it does not implement.
	for key, entry := range enforcement {
		if key == "database_postgres" || key == "database_mysql" {
			continue
		}
		if hasEnforcementControl(entry.Controls, "read_only_transaction") {
			t.Fatalf("%s claims read_only_transaction: %v", key, entry.Controls)
		}
	}
}

func hasEnforcementControl(controls []string, want string) bool {
	for _, control := range controls {
		if strings.EqualFold(strings.TrimSpace(control), want) {
			return true
		}
	}
	return false
}
