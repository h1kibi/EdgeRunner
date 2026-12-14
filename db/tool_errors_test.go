package db

import (
	"encoding/json"
	"testing"
)

func TestNormalizeToolErrorKind(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"auth_rejected", ToolErrorAuthRejected},
		{"permission_denied", ToolErrorPermissionDenied},
		{"target_denied", ToolErrorTargetDenied},
		{"not_found", ToolErrorNotFound},
		{"transport", ToolErrorTransport},
		{"timeout", ToolErrorTimeout},
		{"parameter", ToolErrorParameter},
		{"method_unsupported", ToolErrorMethodUnsupported},
		{"tool_defect", ToolErrorDefect},
		{"policy_denied", ToolErrorPolicyDenied},
		{"unknown", ToolErrorUnknown},
		{"  Timeout ", ToolErrorTimeout},
		{"auth_fail", ToolErrorAuthRejected},
		{"network", ToolErrorTransport},
		{"net_err", ToolErrorTransport},
		{"protocol", ToolErrorTargetDenied},
		{"query_err", ToolErrorDefect},
		{"auth_method_unsupported", ToolErrorMethodUnsupported},
		{"", ToolErrorUnknown},
		{"target pushback", ToolErrorUnknown},
	}
	for _, tc := range cases {
		if got := NormalizeToolErrorKind(tc.in); got != tc.want {
			t.Fatalf("NormalizeToolErrorKind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Rows written before the vocabulary (or by an older classifier) stay visible:
// they count as unknown and keep their stored value in LegacyKinds.
func TestToolErrorKindCountsFoldsLegacyKinds(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("tool error kind vocabulary", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	const (
		dbTool     = "test_b8_db_inspect"
		httpTool   = "test_b8_http_request"
		legacyKind = "net_err"
	)
	store := d.Exploration(task.ExplorationID)
	appendKind := func(tool, kind string) {
		t.Helper()
		metadata := json.RawMessage(`{}`)
		if kind != "" {
			raw, err := json.Marshal(map[string]any{"error_kind": kind})
			if err != nil {
				t.Fatal(err)
			}
			metadata = raw
		}
		if _, err := store.AppendActivity(Activity{
			Kind: "tool_result", Tool: tool, IsError: true, Summary: "failed", Metadata: metadata,
		}); err != nil {
			t.Fatal(err)
		}
	}
	appendKind(dbTool, legacyKind)
	appendKind(dbTool, "transport")
	appendKind(httpTool, "policy_denied")
	appendKind(httpTool, "target pushback")
	appendKind(httpTool, "")

	report, err := d.ToolErrorKindCounts()
	if err != nil {
		t.Fatal(err)
	}
	if got := report.Counts[dbTool][ToolErrorTransport]; got != 2 {
		t.Fatalf("db tool transport count = %d, want 2 (legacy %s folded in)", got, legacyKind)
	}
	if got := report.Counts[httpTool][ToolErrorPolicyDenied]; got != 1 {
		t.Fatalf("http tool policy_denied count = %d, want 1", got)
	}
	if got := report.Counts[httpTool][ToolErrorUnknown]; got != 2 {
		t.Fatalf("http tool unknown count = %d, want 2 (out-of-vocabulary + missing)", got)
	}
	if got := report.LegacyKinds[dbTool][legacyKind]; got != 1 {
		t.Fatalf("db tool legacy kind %q = %d, want 1", legacyKind, got)
	}
	if got := report.LegacyKinds[httpTool]["target pushback"]; got != 1 {
		t.Fatalf("http tool legacy kind count = %d, want 1", got)
	}
	if _, ok := report.LegacyKinds[httpTool][ToolErrorUnknown]; ok {
		t.Fatalf("missing metadata must not be reported as a legacy kind: %+v", report.LegacyKinds[httpTool])
	}
}
