package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestDBInspectAllowWriteActionCategory(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"mssql query default", `{"kind":"mssql","mode":"query"}`, db.ProgramActionIntrusive},
		{"mssql query allow_write", `{"kind":"mssql","mode":"query","allow_write":true}`, db.ProgramActionWrite},
		{"plaintext password stays auth", `{"kind":"mssql","mode":"query","allow_write":true,"password":"secret"}`, db.ProgramActionAuth},
		{"ping default", `{"kind":"mssql","mode":"ping"}`, db.ProgramActionIntrusive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := programActionForTool("db_inspect", json.RawMessage(tc.input), false); got != tc.want {
				t.Fatalf("programActionForTool = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDBInspectAllowWriteEntersWriteApproval(t *testing.T) {
	input := json.RawMessage(`{"kind":"mssql","host":"10.20.30.40","mode":"query","query":"SELECT 1","allow_write":true}`)
	block := func(g *Guard) (bool, string) {
		t.Helper()
		blocked, message, err := g.Hooks().PreToolUse(context.Background(), "db_inspect", input)
		if err != nil {
			t.Fatal(err)
		}
		return blocked, message
	}

	allowlisted := New()
	allowlisted.SetProgramProfile(db.ProgramProfile{
		AllowedActions: []string{db.ProgramActionRead, db.ProgramActionIntrusive, db.ProgramActionWrite},
	})
	if blocked, message := block(allowlisted); blocked {
		t.Fatalf("db_inspect with allow_write was blocked without an approval requirement: %s", message)
	}

	noWrite := New()
	noWrite.SetProgramProfile(db.ProgramProfile{
		AllowedActions: []string{db.ProgramActionRead, db.ProgramActionIntrusive},
	})
	if blocked, message := block(noWrite); !blocked || !strings.Contains(message, "write") {
		t.Fatalf("db_inspect with allow_write bypassed the write allowlist: blocked=%v message=%q", blocked, message)
	}

	approval := New()
	approval.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionIntrusive, db.ProgramActionWrite},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	if blocked, message := block(approval); !blocked ||
		!strings.Contains(message, "write") || !strings.Contains(message, "人工审批") {
		t.Fatalf("db_inspect with allow_write skipped the write approval: blocked=%v message=%q", blocked, message)
	}

	// Without the declaration the call keeps the intrusive category and the
	// existing policy result; the tool itself rejects MSSQL query mode locally.
	declared := New()
	declared.SetProgramProfile(db.ProgramProfile{
		AllowedActions:   []string{db.ProgramActionRead, db.ProgramActionIntrusive},
		ApprovalRequired: []string{db.ProgramActionWrite},
	})
	plain := json.RawMessage(`{"kind":"mssql","host":"10.20.30.40","mode":"query","query":"SELECT 1"}`)
	blocked, message, err := declared.Hooks().PreToolUse(context.Background(), "db_inspect", plain)
	if err != nil {
		t.Fatal(err)
	}
	if blocked {
		t.Fatalf("db_inspect without allow_write was blocked as a write action: %s", message)
	}
}
