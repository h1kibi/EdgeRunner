package db

import (
	"fmt"
	"testing"
	"time"
)

func TestTaskProgressSummaryNoProgress(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task progress none")
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens)
VALUES($1,'result',1,2,3,4)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	summary, err := d.TaskProgressSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.LastTrustedProgressAt != nil || summary.LastProgressEvent != "" ||
		summary.StalledMinutes != 0 || summary.PostProgressTokens != 10 {
		t.Fatalf("summary = %+v", summary)
	}
	if len(summary.RecentProgressEvents) != 0 || len(summary.ProviderHealth) != 0 {
		t.Fatalf("summary events/providers = %+v %+v", summary.RecentProgressEvents, summary.ProviderHealth)
	}
}

func TestTaskProgressSummaryTrustedEventsSpendAndRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "task progress events")
	store := d.Exploration(task.ExplorationID)
	now := time.Now().UTC()
	if _, err := d.Exec(`UPDATE tasks SET created_at=$2 WHERE id=$1`, task.ID, now.Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(KindFact, map[string]any{
		"progress_event": "auth_ok", "summary": "凭据认证成功",
	}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE exploration_nodes SET created_at=$2 WHERE id=$1`, factID, now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id,summary,created_at) VALUES($1,$2,$3)`,
		task.ID, "independent finding", now.Add(-90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	coverageAt := now.Add(-100 * time.Minute)
	if _, err := d.UpsertCoverageEntry(CoverageEntryInput{
		TaskID: task.ID, Surface: "https://app.example/x", Hypothesis: "idor",
		Status: CoverageVerified, EvidenceRefs: []string{"activity:1"}, LastAttemptAt: &coverageAt,
	}); err != nil {
		t.Fatal(err)
	}
	verifiedAt := now.Add(-time.Hour)
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "app-01",
		Status: CapabilityHeld, EvidenceRefs: []string{"activity:2"}, LastVerifiedAt: &verifiedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens,created_at)
VALUES($1,'result',100,0,0,0,$2),($1,'result',10,20,5,3,$3)`,
		task.ExplorationID, now.Add(-2*time.Hour), now.Add(-30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	intentID, err := store.AddIntent(map[string]any{"summary": "timing"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intent_phase_timing SET retry_wait_ms=$3, active_ms=$4
WHERE exploration_id=$1 AND intent_id=$2`, task.ExplorationID, intentID, int64(120000), int64(5000)); err != nil {
		t.Fatal(err)
	}
	openUntil := now.Add(30 * time.Minute)
	profileName := fmt.Sprintf("progress-profile-%d", now.UnixNano())
	var profileID int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','progress-model') RETURNING id`, profileName).Scan(&profileID); err != nil {
		t.Fatal(err)
	}
	defer d.DeleteProfile(profileID)
	if err := d.SaveLLMHealth(LLMHealth{
		ProfileID: profileID, Fails: 3, Trips: 2, OpenUntil: &openUntil, LastError: "429 rate limited",
	}); err != nil {
		t.Fatal(err)
	}

	summary, err := d.TaskProgressSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.LastTrustedProgressAt == nil ||
		summary.LastTrustedProgressAt.Sub(verifiedAt).Abs() > time.Millisecond {
		t.Fatalf("last progress = %+v, want %s", summary.LastTrustedProgressAt, verifiedAt)
	}
	if summary.LastProgressEvent != "capability" {
		t.Fatalf("last progress event = %q", summary.LastProgressEvent)
	}
	if summary.StalledMinutes < 59 || summary.StalledMinutes > 61 {
		t.Fatalf("stalled minutes = %d", summary.StalledMinutes)
	}
	if summary.PostProgressTokens != 38 {
		t.Fatalf("post progress tokens = %d, want 38", summary.PostProgressTokens)
	}
	if summary.PostProgressWorkerMS != 5000 || !summary.PostProgressWorkerMSApproximate {
		t.Fatalf("worker ms = %d approximate=%v", summary.PostProgressWorkerMS, summary.PostProgressWorkerMSApproximate)
	}
	if summary.RetryWaitMS != 120000 {
		t.Fatalf("retry wait = %d", summary.RetryWaitMS)
	}
	kinds := map[string]bool{}
	for _, event := range summary.RecentProgressEvents {
		kinds[event.Kind] = true
	}
	for _, want := range []string{"progress_event", "finding", "capability", "coverage"} {
		if !kinds[want] {
			t.Fatalf("recent events missing %s: %+v", want, summary.RecentProgressEvents)
		}
	}
	if len(summary.RecentProgressEvents) > 10 {
		t.Fatalf("recent events = %d", len(summary.RecentProgressEvents))
	}
	foundProvider := false
	for _, provider := range summary.ProviderHealth {
		if provider.ProfileID == profileID {
			foundProvider = provider.Name == profileName && provider.Model == "progress-model" &&
				provider.Fails == 3 && provider.OpenUntil != nil
		}
	}
	if !foundProvider {
		t.Fatalf("provider health = %+v", summary.ProviderHealth)
	}

	if err := d.ClearLLMHealth(profileID); err != nil {
		t.Fatal(err)
	}
	summary, err = d.TaskProgressSummary(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range summary.ProviderHealth {
		if provider.ProfileID == profileID {
			t.Fatalf("cleared provider still present: %+v", provider)
		}
	}
}
