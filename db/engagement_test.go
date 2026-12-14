package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func newEngagementTestTask(t *testing.T, d *DB, opts TaskCreateOptions) *Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("engagement fixture", "fixture", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

func TestCreateTaskDefaultsToBenchmarkWithoutReadOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})

	if task.EngagementType != EngagementBenchmark || task.ReadOnly || task.ReadOnlyReason != "" {
		t.Fatalf("task engagement = %+v", task)
	}
	if !task.ProgramProfile.IsEmpty() {
		t.Fatalf("default benchmark profile = %+v, want empty", task.ProgramProfile)
	}
	stored, err := d.GetTask(task.ID)
	if err != nil || stored == nil {
		t.Fatalf("get task = %+v err=%v", stored, err)
	}
	if stored.EngagementType != EngagementBenchmark || stored.ReadOnly || !stored.ProgramProfile.IsEmpty() {
		t.Fatalf("reloaded engagement = %+v", stored)
	}
	var engagement, profile, reason string
	var readOnly bool
	if err := d.QueryRow(`SELECT engagement_type, program_profile::text, read_only, read_only_reason
FROM tasks WHERE id=$1`, task.ID).Scan(&engagement, &profile, &readOnly, &reason); err != nil {
		t.Fatal(err)
	}
	if engagement != "benchmark" || profile != "{}" || readOnly || reason != "" {
		t.Fatalf("raw task columns = %q %q %v %q", engagement, profile, readOnly, reason)
	}
}

func TestRealEngagementReadOnlyNeedsAuthorizationBoundary(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	noScope := newEngagementTestTask(t, d, TaskCreateOptions{EngagementType: EngagementSRC})
	if !noScope.ReadOnly || noScope.ReadOnlyReason != RealTaskReadOnlyReason {
		t.Fatalf("src without boundary = %+v", noScope)
	}

	withCIDR := newEngagementTestTask(t, d, TaskCreateOptions{
		EngagementType: EngagementSRC, AuthorizedCIDRs: []string{"10.0.0.0/8"},
	})
	if withCIDR.ReadOnly {
		t.Fatalf("src with CIDR is read-only: %+v", withCIDR)
	}

	withProfile := newEngagementTestTask(t, d, TaskCreateOptions{
		EngagementType: EngagementSRC,
		ProgramProfile: ProgramProfile{Scope: []string{"app.example.test"}},
	})
	if withProfile.ReadOnly {
		t.Fatalf("src with profile scope is read-only: %+v", withProfile)
	}

	internal := newEngagementTestTask(t, d, TaskCreateOptions{EngagementType: EngagementInternal})
	if !internal.ReadOnly || internal.ReadOnlyReason != RealTaskReadOnlyReason {
		t.Fatalf("internal without boundary = %+v", internal)
	}

	companyName := fmt.Sprintf("engagement-company-%d", time.Now().UnixNano())
	companyID, _, _, _, _, err := d.Companies().CreateCompanyWithScope(companyName, "", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	withCompany := newEngagementTestTask(t, d, TaskCreateOptions{
		EngagementType: EngagementSRC, CompanyIDs: []int64{companyID},
	})
	if withCompany.ReadOnly {
		t.Fatalf("src with company is read-only: %+v", withCompany)
	}
	if err := d.DeleteTask(withCompany.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.Companies().DeleteCompany(companyID); err != nil {
		t.Fatal(err)
	}
}

func TestProgramScopeAllows(t *testing.T) {
	profile := ProgramProfile{
		Scope:    []string{"app.example", "*.api.example", "10.0.0.0/8"},
		Excluded: []string{"admin.app.example"},
	}
	allowed := []string{"app.example", "x.api.example", "10.2.3.4"}
	for _, host := range allowed {
		if ok, reason := ProgramScopeAllows(profile, host, ""); !ok {
			t.Fatalf("%s rejected: %s", host, reason)
		}
	}
	// A plain domain entry authorizes exactly that host. Subdomains require an
	// explicit wildcard or leading-dot entry.
	denied := []string{"evil.example", "sub.app.example", "admin.app.example", "api.example", "11.0.0.1"}
	for _, host := range denied {
		if ok, _ := ProgramScopeAllows(profile, host, ""); ok {
			t.Fatalf("%s should be denied", host)
		}
	}
	for _, tc := range []struct {
		entry, host string
		allow       bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "api.example.com", false},
		{".example.com", "example.com", true},
		{".example.com", "api.example.com", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "example.com", false},
	} {
		ok, _ := ProgramScopeAllows(ProgramProfile{Scope: []string{tc.entry}}, tc.host, "")
		if ok != tc.allow {
			t.Fatalf("scope %q host %q allow=%v want %v", tc.entry, tc.host, ok, tc.allow)
		}
	}
	// An exclusion must stay at least as broad as before: narrowing it would
	// authorize hosts an operator had explicitly excluded.
	excluded := ProgramProfile{Scope: []string{"*.example.com"}, Excluded: []string{"admin.example.com"}}
	if ok, _ := ProgramScopeAllows(excluded, "x.admin.example.com", ""); ok {
		t.Fatal("plain excluded domain stopped covering its subdomains")
	}
	if ok, reason := ProgramScopeAllows(ProgramProfile{}, "anything.example", ""); !ok {
		t.Fatalf("empty profile rejected: %s", reason)
	}
	if ok, _ := ProgramScopeAllows(ProgramProfile{Scope: []string{"app.example"}}, "", "https://evil.example/x"); ok {
		t.Fatal("raw URL host outside scope was allowed")
	}
}

func TestProgramProfileNormalization(t *testing.T) {
	profile, err := ValidateProgramProfile(ProgramProfile{})
	if err != nil {
		t.Fatal(err)
	}
	if profile.RPS != 1 || profile.MaxConcurrency != 2 {
		t.Fatalf("defaults = %+v", profile)
	}

	profile, err = ValidateProgramProfile(ProgramProfile{
		Platform: "  hackerone  ", Handle: "  test  ",
		Scope:    []string{" app.example ", "", "app.example", "api.example"},
		Excluded: []string{"admin.example", " admin.example "},
		RPS:      100, MaxConcurrency: 32,
		WindowStart: "09:00", WindowEnd: "17:30",
	})
	if err != nil {
		t.Fatal(err)
	}
	if profile.Platform != "hackerone" || profile.Handle != "test" {
		t.Fatalf("platform/handle = %+v", profile)
	}
	if len(profile.Scope) != 2 || profile.Scope[0] != "app.example" || profile.Scope[1] != "api.example" {
		t.Fatalf("scope = %+v", profile.Scope)
	}
	if len(profile.Excluded) != 1 || profile.Excluded[0] != "admin.example" {
		t.Fatalf("excluded = %+v", profile.Excluded)
	}
	if profile.RPS != 100 || profile.MaxConcurrency != 32 {
		t.Fatalf("pacing = %+v", profile)
	}

	tooManyScopes := make([]string, maxProgramScopeEntries+1)
	for i := range tooManyScopes {
		tooManyScopes[i] = fmt.Sprintf("scope-%d.example", i)
	}
	tooLongScope := strings.Repeat("a", maxProgramScopeValueRune+1) + ".example"
	for _, invalid := range []ProgramProfile{
		{RPS: 101},
		{RPS: -1},
		{MaxConcurrency: 33},
		{MaxConcurrency: -1},
		{WindowStart: "25:00"},
		{WindowStart: "9:04"},
		{WindowEnd: "9:5"},
		{WindowStart: "17:00", WindowEnd: "09:00"},
		{WindowStart: "09:00", WindowEnd: "09:00"},
		{Scope: tooManyScopes},
		{Scope: []string{tooLongScope}},
	} {
		if _, err := ValidateProgramProfile(invalid); err == nil {
			t.Fatalf("invalid profile accepted: %+v", invalid)
		}
	}

	oneSided, err := ValidateProgramProfile(ProgramProfile{WindowStart: "09:00"})
	if err != nil || oneSided.WindowStart != "09:00" {
		t.Fatalf("one-sided window = %+v err=%v", oneSided, err)
	}
	if !(ProgramProfile{Scope: []string{"x"}}).ScopeConfigured() ||
		(ProgramProfile{Handle: "x"}).ScopeConfigured() {
		t.Fatal("ScopeConfigured must use scope only")
	}
	if readOnly, _ := TaskReadOnly("", nil, nil, ProgramProfile{}); readOnly {
		t.Fatal("empty engagement type must behave as benchmark")
	}
}

func TestProgramPolicyNormalizationAndChecks(t *testing.T) {
	profile, err := ValidateProgramProfile(ProgramProfile{
		Services:         []string{"https", "22/tcp", "8080", "https"},
		AllowedActions:   []string{"read", " write ", "read"},
		ApprovalRequired: []string{"write"},
		EmergencyContact: "soc@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(profile.Services, ",") != "https,22/tcp,8080" {
		t.Fatalf("services = %v", profile.Services)
	}
	if strings.Join(profile.AllowedActions, ",") != "read,write" {
		t.Fatalf("allowed actions = %v", profile.AllowedActions)
	}
	if !ProgramActionNeedsApproval(profile, ProgramActionWrite) ||
		ProgramActionNeedsApproval(profile, ProgramActionRead) {
		t.Fatalf("approval actions = %v", profile.ApprovalRequired)
	}
	if allowed, reason := ProgramActionAllowed(profile, ProgramActionRead); !allowed {
		t.Fatalf("read rejected: %s", reason)
	}
	if allowed, _ := ProgramActionAllowed(profile, ProgramActionScript); allowed {
		t.Fatal("script was allowed by an allowlist without it")
	}
	if allowed, _ := ProgramActionAllowed(ProgramProfile{}, ProgramActionScript); !allowed {
		t.Fatal("empty allowlist must permit every action")
	}

	for _, invalid := range []ProgramProfile{
		{Services: []string{"99999"}},
		{Services: []string{"https/icmp"}},
		{AllowedActions: []string{"everything"}},
		{AllowedActions: []string{"read"}, ApprovalRequired: []string{"write"}},
	} {
		if _, err := ValidateProgramProfile(invalid); err == nil {
			t.Fatalf("invalid policy accepted: %+v", invalid)
		}
	}

	for _, tc := range []struct {
		port  int
		allow bool
	}{
		{443, true}, {22, true}, {8080, true}, {80, false}, {5432, false},
	} {
		if allowed, reason := ProgramServiceAllowed(profile, tc.port); allowed != tc.allow {
			t.Fatalf("port %d allowed=%v want %v (%s)", tc.port, allowed, tc.allow, reason)
		}
	}
	if allowed, _ := ProgramServiceAllowed(ProgramProfile{}, 5432); !allowed {
		t.Fatal("empty service list must leave the port unrestricted")
	}

	window := ProgramProfile{WindowStart: "09:00", WindowEnd: "17:30"}
	if allowed, _ := ProgramWindowAllows(window, time.Date(2026, 12, 9, 10, 0, 0, 0, time.Local)); !allowed {
		t.Fatal("inside window rejected")
	}
	if allowed, _ := ProgramWindowAllows(window, time.Date(2026, 12, 9, 18, 0, 0, 0, time.Local)); allowed {
		t.Fatal("after window accepted")
	}
	if allowed, _ := ProgramWindowAllows(ProgramProfile{WindowStart: "09:00"},
		time.Date(2026, 12, 9, 8, 59, 0, 0, time.Local)); allowed {
		t.Fatal("one-sided start not enforced")
	}
	if allowed, _ := ProgramWindowAllows(ProgramProfile{WindowEnd: "12:00"},
		time.Date(2026, 12, 9, 12, 0, 0, 0, time.Local)); allowed {
		t.Fatal("one-sided end not enforced")
	}
	if allowed, _ := ProgramWindowAllows(ProgramProfile{}, time.Now()); !allowed {
		t.Fatal("empty window rejected")
	}

	if got := ProgramWorkerLimit(ProgramProfile{MaxConcurrency: 2}, 8); got != 2 {
		t.Fatalf("worker limit = %d", got)
	}
	if got := ProgramWorkerLimit(ProgramProfile{MaxConcurrency: 9}, 8); got != 8 {
		t.Fatalf("worker limit above global changed = %d", got)
	}
}

func TestGetTaskProgramProfile(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{
		EngagementType: EngagementSRC,
		ProgramProfile: ProgramProfile{
			Scope: []string{"app.example"}, RPS: 5, Services: []string{"https"},
		},
	})
	profile, err := d.GetTaskProgramProfile(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if profile.RPS != 5 || len(profile.Scope) != 1 || len(profile.Services) != 1 {
		t.Fatalf("stored profile = %+v", profile)
	}
	missing, err := d.GetTaskProgramProfile(0)
	if err != nil || !missing.IsEmpty() {
		t.Fatalf("zero id profile = %+v err=%v", missing, err)
	}
}

func TestAuthorizedCIDRChangeUpdatesReadOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{EngagementType: EngagementSRC})
	if !task.ReadOnly {
		t.Fatal("src task without a boundary was not read-only")
	}
	if err := d.SetTaskAuthorizedCIDRsWithChange(task.ID, []string{"10.0.0.0/8"}, "console", "customer added scope"); err != nil {
		t.Fatal(err)
	}
	updated, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ReadOnly || updated.ReadOnlyReason != "" {
		t.Fatalf("task stayed read-only after its envelope was added: %+v", updated)
	}
	if err := d.SetTaskAuthorizedCIDRsWithChange(task.ID, nil, "console", "customer removed scope"); err != nil {
		t.Fatal(err)
	}
	updated, err = d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.ReadOnly || updated.ReadOnlyReason != RealTaskReadOnlyReason {
		t.Fatalf("task did not return to read-only after its envelope was cleared: %+v", updated)
	}
}

func TestValidateProgramProfileDryRunIsReadOnly(t *testing.T) {
	profile, err := ValidateProgramProfile(ProgramProfile{
		DryRun: true, AllowedActions: []string{ProgramActionWrite, ProgramActionRead},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !profile.DryRun || len(profile.AllowedActions) != 1 || profile.AllowedActions[0] != ProgramActionRead {
		t.Fatalf("dry_run profile = %+v", profile)
	}
	if ok, _ := ProgramActionAllowed(profile, ProgramActionRead); !ok {
		t.Fatal("dry_run blocked a read action")
	}
	for _, action := range []string{ProgramActionWrite, ProgramActionAuth, ProgramActionIntrusive,
		ProgramActionScript, ProgramActionMCP, ProgramActionPersistence, ProgramActionExfil, ProgramActionPivot} {
		if ok, reason := ProgramActionAllowed(profile, action); ok || !strings.Contains(reason, "dry_run") {
			t.Fatalf("dry_run allowed %q: ok=%v reason=%q", action, ok, reason)
		}
	}
	if ok, _ := ProgramActionAllowed(profile, ""); !ok {
		t.Fatal("dry_run blocked an unclassified local bookkeeping action")
	}
}
