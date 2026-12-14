package db

import (
	"fmt"
	"strings"
	"testing"
)

func c2InstanceFoothold(t *testing.T, d *DB, assets *AssetStore, taskID int64, name, ip string, epoch int64, fingerprint string) TaskFoothold {
	t.Helper()
	assetID, err := assets.UpsertIP(UpsertIPReq{IP: ip, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", Privilege: "root",
		PivotName: name, State: "active", InstanceEpoch: epoch, EntryFingerprint: fingerprint,
	})
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// One pivot session registers a foothold row per target. A capability obtained
// on the first target must stay ready when a later target adds a newer row for
// the same session epoch; an epoch change still requires re-verification.
func TestCapabilityPathSameEpochKeepsOldTargetReady(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path same epoch", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	name := fmt.Sprintf("same-epoch-%d", task.ID)
	base := int64(96)
	firstIP := fmt.Sprintf("10.96.%d.10", task.ID%200)
	secondIP := fmt.Sprintf("10.96.%d.11", task.ID%200)
	first := c2InstanceFoothold(t, d, assets, task.ID, name, firstIP, base, "entry-first")
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: name, State: "verified", Location: firstIP,
	}); err != nil {
		t.Fatal(err)
	}
	subject := fmt.Sprintf("10.96.%d.20", task.ID%200)
	capability, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Privilege: "root",
		Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"},
		Channel: "pivot:" + name, Instance: fmt.Sprintf("foothold:%d", first.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if capability.ID == 0 {
		t.Fatal("capability fixture missing")
	}

	second := c2InstanceFoothold(t, d, assets, task.ID, name, secondIP, base, "entry-second")
	if second.ID <= first.ID {
		t.Fatalf("second target row id=%d, want newer than %d", second.ID, first.ID)
	}
	view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessReady || entry.Transport.State != CapabilityTransportAvailable {
		t.Fatalf("same-epoch old target was downgraded: %+v", entry)
	}
	if strings.Contains(entry.Transport.Reason, "旧实例未经复核") {
		t.Fatalf("same-epoch old target kept a stale-instance reason: %q", entry.Transport.Reason)
	}

	// The next session epoch supersedes the second target row. The capability
	// was recorded on the first row and now needs re-verification.
	if _, err := d.RegisterTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: second.AssetID, Kind: "ssh", Privilege: "root",
		PivotName: name, State: "active", InstanceEpoch: base + 1, EntryFingerprint: "entry-second-rebuilt",
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessUnknown || entry.Transport.State != CapabilityTransportUnknown {
		t.Fatalf("changed epoch did not require re-verification: %+v", entry)
	}
	if !strings.Contains(entry.Transport.Reason, "旧实例未经复核") {
		t.Fatalf("changed epoch reason = %q", entry.Transport.Reason)
	}
}

// channel:<id> and credential:<id> record where a capability came from, not the
// entry instance; they must not be compared with the entry fingerprint. A free
// text fingerprint keeps the existing comparison.
func TestCapabilityPathSourceRefsSkipEntryFingerprint(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path source refs", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	name := fmt.Sprintf("source-refs-%d", task.ID)
	ip := fmt.Sprintf("10.97.%d.10", task.ID%200)
	foothold := c2InstanceFoothold(t, d, assets, task.ID, name, ip, 7, "live-entry")
	channel, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: name, State: "verified", Location: ip,
	})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "user", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: ip,
		Protocol: "ssh", Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	add := func(subject, instance string) {
		t.Helper()
		if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: "web_session", Subject: subject, Privilege: "user",
			Status: CapabilityHeld, EvidenceRefs: []string{"activity:2"},
			Channel: "pivot:" + name, Instance: instance,
		}); err != nil {
			t.Fatal(err)
		}
	}
	channelSubject := "channel@host"
	credentialSubject := "credential@host"
	staleSubject := "stale@host"
	matchingSubject := "matching@host"
	add(channelSubject, fmt.Sprintf("channel:%d", channel.ID))
	add(credentialSubject, fmt.Sprintf("credential:%d", credential.ID))
	add(staleSubject, "stale-fingerprint")
	add(matchingSubject, "live-entry")

	view, err := d.CapabilityPath(task.ID, "", "", 50, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{channelSubject, credentialSubject, matchingSubject} {
		entry := capabilityPathEntryFor(t, view, "web_session", subject)
		if entry.Readiness != CapabilityReadinessReady || entry.Transport.State != CapabilityTransportAvailable {
			t.Fatalf("%s was downgraded: %+v", subject, entry)
		}
	}
	stale := capabilityPathEntryFor(t, view, "web_session", staleSubject)
	if stale.Readiness != CapabilityReadinessUnknown || stale.Transport.State != CapabilityTransportUnknown {
		t.Fatalf("free text fingerprint mismatch was not downgraded: %+v", stale)
	}
	if !strings.Contains(stale.Transport.Reason, "旧实例未经复核") {
		t.Fatalf("fingerprint mismatch reason = %q", stale.Transport.Reason)
	}
	if foothold.ID == 0 {
		t.Fatal("foothold fixture missing")
	}
}
