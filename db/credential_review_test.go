package db

import (
	"strings"
	"testing"
	"time"
)

func TestCredentialFailureMarksDependentChannelAndFoothold(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "credreview")
	defer d.DeleteTask(task.ID)

	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh", Kind: "password", Username: "ops",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "review-hash",
		Endpoint: "10.6.0.8:22", Protocol: "ssh", SourceAssetID: &assetID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "ops-pivot", State: "verified",
		Location: "127.0.0.1:1080", CleanupRequired: true, CredentialID: &cred.ID,
	}); err != nil {
		t.Fatal(err)
	}
	other, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "ssh-other", Kind: "password", Username: "backup",
		SecretCipher: []byte{4, 5, 6}, SecretHash: "review-hash-other",
		Endpoint: "10.6.0.8:22", Protocol: "ssh", SourceAssetID: &assetID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The footholds share the credential's source asset. Only the one whose pivot
	// session names a channel bound to the failing credential may degrade.
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "backup-pivot", State: "verified",
		Location: "127.0.0.1:1081", CleanupRequired: true, CredentialID: &other.ID,
	}); err != nil {
		t.Fatal(err)
	}
	for _, pivot := range []string{"ops-pivot", "backup-pivot", ""} {
		if _, err := d.UpsertTaskFoothold(TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
			PivotName: pivot, State: "active",
		}); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC()
	for range 2 {
		if err := d.RecordCredentialOutcome(task.ID, cred.ID, "10.6.0.8", 22, "ssh",
			AttemptFail, "Permission denied", now); err != nil {
			t.Fatal(err)
		}
	}
	channel, err := d.GetTaskChannel(task.ID, "pivot", "ops-pivot")
	if err != nil || channel == nil || channel.State != "degraded" ||
		!strings.Contains(channel.CleanupNote, "凭据") {
		t.Fatalf("channel = %+v err=%v", channel, err)
	}
	backup, err := d.GetTaskChannel(task.ID, "pivot", "backup-pivot")
	if err != nil || backup == nil || backup.State != "verified" {
		t.Fatalf("unrelated channel = %+v err=%v", backup, err)
	}
	footholds, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(footholds) != 3 {
		t.Fatalf("footholds = %+v", footholds)
	}
	states := map[string]string{}
	for _, foothold := range footholds {
		states[foothold.PivotName] = foothold.State
	}
	if states["ops-pivot"] != "degraded" {
		t.Fatalf("credential foothold state = %q, want degraded: %+v", states["ops-pivot"], footholds)
	}
	for _, pivot := range []string{"backup-pivot", ""} {
		if states[pivot] != "active" {
			t.Fatalf("foothold %q state = %q, want active (same asset is not proof): %+v",
				pivot, states[pivot], footholds)
		}
	}
	caps, err := d.ListCapabilityEntries(task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, capability := range caps {
		if capability.Capability == "credential_reuse" && capability.Status == CapabilityRequired {
			found = true
		}
	}
	if !found {
		t.Fatalf("required credential capability missing: %+v", caps)
	}
	var worker, kind, detail string
	if err := d.QueryRow(`SELECT COALESCE(worker,''), COALESCE(kind,''), COALESCE(detail,'')
FROM activity WHERE exploration_id=$1 AND kind='credential_review' ORDER BY id DESC LIMIT 1`,
		task.ExplorationID).Scan(&worker, &kind, &detail); err != nil {
		t.Fatalf("credential review activity: %v", err)
	}
	if worker != "credential" || !strings.Contains(detail, `"channels_degraded":1`) ||
		!strings.Contains(detail, `"footholds_degraded":1`) ||
		!strings.Contains(detail, `"capability_required":true`) {
		t.Fatalf("credential review activity = worker %q kind %q detail %s", worker, kind, detail)
	}
}
