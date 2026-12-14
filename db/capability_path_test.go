package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func capabilityPathEntryFor(t *testing.T, view *CapabilityPathView, capability, subject string) CapabilityPathEntry {
	t.Helper()
	for _, list := range [][]CapabilityPathEntry{view.Held, view.Required, view.Closed} {
		for _, entry := range list {
			if entry.Capability == capability && entry.Subject == subject {
				return entry
			}
		}
	}
	t.Fatalf("capability %s@%s not in path view: %+v", capability, subject, view)
	return CapabilityPathEntry{}
}

func capabilityPreconditionState(entry CapabilityPathEntry, ref string) string {
	for _, precondition := range entry.Preconditions {
		if precondition.Ref == ref {
			return precondition.State
		}
	}
	return ""
}

func TestCapabilityPathKeepsHeldCapabilityAcrossTransportClosure(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path transport", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	entryIP := fmt.Sprintf("10.74.%d.10", task.ID%200)
	entryID, err := assets.UpsertIP(UpsertIPReq{IP: entryIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	pivotName := fmt.Sprintf("cp-pivot-%d", task.ID)
	foothold, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: entryID, Kind: "ssh", Privilege: "root", PivotName: pivotName,
		State: "active", InstanceEpoch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: pivotName, State: "verified", Location: entryIP,
	}); err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: entryIP,
		Protocol: "ssh", Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := fmt.Sprintf("10.75.%d.20", task.ID%200)
	channelRef := "channel:" + pivotName
	credentialRef := fmt.Sprintf("credential:%d", credential.ID)
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Privilege: "root",
		Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"},
		Channel: "pivot:" + pivotName, Instance: fmt.Sprintf("foothold:%d", foothold.ID),
		Preconditions: []string{channelRef, credentialRef},
	}); err != nil {
		t.Fatal(err)
	}

	view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Status != CapabilityHeld || entry.Readiness != CapabilityReadinessReady {
		t.Fatalf("live session readiness = %+v", entry)
	}
	if entry.Freshness != "verified" || entry.AgeSeconds < 0 {
		t.Fatalf("freshness = %q age=%d", entry.Freshness, entry.AgeSeconds)
	}
	if entry.Transport.State != CapabilityTransportAvailable {
		t.Fatalf("transport = %+v", entry.Transport)
	}
	if capState := capabilityPreconditionState(entry, channelRef); capState != PreconditionSatisfied {
		t.Fatalf("channel precondition = %q", capState)
	}

	// Manual close: the local transport is gone, the target-side capability is not.
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivotName, "closed", "人工关闭"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTaskFootholdState(task.ID, pivotName, 1, "lost", "会话已回收"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Status != CapabilityHeld {
		t.Fatalf("closed transport must not close the capability: %+v", entry)
	}
	if entry.Readiness != CapabilityReadinessTransportClosed {
		t.Fatalf("readiness = %q want transport_closed", entry.Readiness)
	}
	if !strings.Contains(entry.ReadinessReason, "目标侧能力") {
		t.Fatalf("closure reason must separate transport from capability: %q", entry.ReadinessReason)
	}
	if entry.Transport.Recovery == "" || entry.Transport.NeedsHuman {
		t.Fatalf("closed transport recovery = %+v", entry.Transport)
	}

	// Idle reclaim is a transport closure too, and it keeps its own reason; a
	// probe timeout or degraded session is not recorded as a revocation.
	if _, err := d.Exec(`UPDATE task_footholds SET state='active', health_note='', updated_at=now()
WHERE task_id=$1 AND pivot_name=$2`, task.ID, pivotName); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivotName, "active", "重新建立"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTaskFootholdState(task.ID, pivotName, 1, "expired", "会话已关闭：idle_timeout"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessTransportClosed || !strings.Contains(entry.ReadinessReason, "空闲回收") {
		t.Fatalf("idle closure = %q / %q", entry.Readiness, entry.ReadinessReason)
	}
	if entry.Status != CapabilityHeld {
		t.Fatalf("idle closure revoked the capability: %+v", entry)
	}

	// A degraded session (for example a probe timeout) leaves reachability
	// unknown instead of claiming either success or revocation.
	if _, err := d.Exec(`UPDATE task_footholds SET state='degraded', health_note='连续传输故障', updated_at=now()
WHERE task_id=$1 AND pivot_name=$2`, task.ID, pivotName); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivotName, "degraded", "连续故障"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessUnknown || entry.Transport.State != CapabilityTransportDegraded {
		t.Fatalf("degraded transport = %+v", entry)
	}

	// A rebuilt entry instance supersedes the old row. The capability still
	// holds, but it was recorded on the old instance: it must be re-verified
	// against the current entrance instead of reading as ready.
	if _, err := d.RegisterTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: entryID, Kind: "ssh", Privilege: "root", PivotName: pivotName,
		State: "active", InstanceEpoch: 2, EntryFingerprint: "rebuilt-instance",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivotName, "active", "新实例"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Status != CapabilityHeld {
		t.Fatalf("rebuilt instance closed the capability: %+v", entry)
	}
	if entry.Readiness != CapabilityReadinessUnknown || entry.Transport.State != CapabilityTransportUnknown {
		t.Fatalf("old instance must require re-verification: %+v", entry)
	}
	if !strings.Contains(entry.ReadinessReason, "旧实例未经复核") ||
		!strings.Contains(entry.ReadinessReason, fmt.Sprintf("foothold:%d", foothold.ID)) {
		t.Fatalf("old instance reason = %q", entry.ReadinessReason)
	}
	if entry.Transport.FootholdState != "active" {
		t.Fatalf("transport read the superseded instance: %+v", entry.Transport)
	}

	// A manager rebuild finds no live session for the old foothold and marks it
	// lost; the capability stays held while its transport becomes closed.
	if _, err := d.MarkTaskFootholdsLostExcept(task.ID, nil, "管理器重建"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Status != CapabilityHeld || entry.Readiness != CapabilityReadinessTransportClosed {
		t.Fatalf("manager rebuild state = %+v", entry)
	}
	if entry.Transport.FootholdState != "lost" {
		t.Fatalf("manager rebuild foothold state = %+v", entry.Transport)
	}
}

func TestCapabilityPathPreconditionsAndFilters(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path preconditions", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	host := fmt.Sprintf("10.76.%d.10", task.ID%200)
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "reader", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: host,
		Protocol: "ssh", Health: "failed", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := "app-01"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Privilege: "root",
		Status: CapabilityHeld, EvidenceRefs: []string{"activity:3"}, Channel: "pivot:missing-pivot",
		Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID), "channel:missing-pivot"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.0.0.8:5432", Privilege: "user",
		Status: CapabilityRequired, Reason: "需要数据库账号", Channel: "unknown",
		Preconditions: []string{"capability:ssh_shell@app-01"},
	}); err != nil {
		t.Fatal(err)
	}

	view, err := d.CapabilityPath(task.ID, "", "", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if view.Counts[CapabilityHeld] != 1 || view.Counts[CapabilityRequired] != 1 || view.Total != 2 {
		t.Fatalf("counts = %+v total=%d", view.Counts, view.Total)
	}
	held := capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if held.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("failed credential must block reuse: %+v", held)
	}
	if got := capabilityPreconditionState(held, fmt.Sprintf("credential:%d", credential.ID)); got != PreconditionExpired {
		t.Fatalf("credential precondition = %q", got)
	}
	if got := capabilityPreconditionState(held, "channel:missing-pivot"); got != PreconditionUnknown {
		t.Fatalf("missing channel precondition = %q", got)
	}
	if !held.Transport.NeedsHuman || held.Transport.Recovery == "" {
		t.Fatalf("unresolvable transport must ask for human review: %+v", held.Transport)
	}
	required := capabilityPathEntryFor(t, view, "db_read", "10.0.0.8:5432")
	// The referenced ssh_shell row is held but blocked by its failed credential,
	// so its full readiness cannot satisfy the dependent capability's condition.
	if required.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("unusable prerequisite must not read as ready: %+v", required)
	}
	if got := capabilityPreconditionState(required, "capability:ssh_shell@app-01"); got != PreconditionUnmet {
		t.Fatalf("blocked capability precondition = %q", got)
	}

	// Exact filters narrow the returned rows but keep the full counts visible.
	filtered, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if filtered.MatchedTotal != 1 || len(filtered.Held) != 1 || len(filtered.Required) != 0 {
		t.Fatalf("filtered view = %+v", filtered)
	}
	if filtered.Counts[CapabilityRequired] != 1 || filtered.Total != 2 {
		t.Fatalf("filtered view lost task-wide counts: %+v", filtered)
	}

	// Limits set the truncation flag instead of silently dropping rows.
	for i := range 2 {
		if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: "web_session", Subject: fmt.Sprintf("web-%d", i),
			Status: CapabilityHeld, EvidenceRefs: []string{"activity:4"}, Channel: "direct",
		}); err != nil {
			t.Fatal(err)
		}
	}
	limited, err := d.CapabilityPath(task.ID, "", "web_session", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited.Held) != 1 || !limited.Truncated || limited.MatchedTotal != 2 {
		t.Fatalf("limited view = %+v", limited)
	}
	if limited.Held[0].Readiness != CapabilityReadinessReady ||
		limited.Held[0].Transport.State != CapabilityTransportDirect {
		t.Fatalf("direct channel must use the capability ledger, not a missing session: %+v", limited.Held[0])
	}
}

// capabilityPathPivotFixture creates one active foothold plus its verified
// pivot channel so the resolver can report an available transport.
func capabilityPathPivotFixture(t *testing.T, d *DB, assets *AssetStore, taskID int64, suffix, name string) TaskFoothold {
	t.Helper()
	ip := fmt.Sprintf("10.79.%d.%s", taskID%200, suffix)
	assetID, err := assets.UpsertIP(UpsertIPReq{IP: ip, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	foothold, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "ssh", Privilege: "root", PivotName: name,
		State: "active", InstanceEpoch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: taskID, Kind: "pivot", Name: name, State: "verified", Location: ip,
	}); err != nil {
		t.Fatal(err)
	}
	return foothold
}

// 同一能力可以由不同通道或不同入口实例取得；路径必须按行保留来源并各自判定，
// 旧实例在重新验证前不能读作 ready。
func TestCapabilityPathKeepsChannelAndInstanceProvenance(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path provenance", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivotA := capabilityPathPivotFixture(t, d, assets, task.ID, "10", fmt.Sprintf("prov-a-%d", task.ID))
	pivotB := capabilityPathPivotFixture(t, d, assets, task.ID, "11", fmt.Sprintf("prov-b-%d", task.ID))

	subject := "svc@host-01"
	viaA, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:1"}, Channel: "pivot:" + pivotA.PivotName,
		Instance: fmt.Sprintf("foothold:%d", pivotA.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	viaB, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:2"}, Channel: "pivot:" + pivotB.PivotName,
		Instance: fmt.Sprintf("foothold:%d", pivotB.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if viaA.ID == viaB.ID {
		t.Fatalf("different channel/instance collapsed into one row: %+v", viaA)
	}

	view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Held) != 2 {
		t.Fatalf("held rows = %d, want 2: %+v", len(view.Held), view.Held)
	}
	for _, item := range view.Held {
		if item.Readiness != CapabilityReadinessReady {
			t.Fatalf("live channel row not ready: %+v", item)
		}
		if item.Transport.State != CapabilityTransportAvailable {
			t.Fatalf("live channel transport = %+v", item.Transport)
		}
	}

	// Closing one local transport leaves the other access path usable.
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivotA.PivotName, "closed", "人工关闭"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	byChannel := map[string]CapabilityPathEntry{}
	for _, item := range view.Held {
		byChannel[item.Channel] = item
	}
	closed := byChannel["pivot:"+pivotA.PivotName]
	if closed.Readiness != CapabilityReadinessTransportClosed {
		t.Fatalf("closed channel row = %+v", closed)
	}
	live := byChannel["pivot:"+pivotB.PivotName]
	if live.Readiness != CapabilityReadinessReady {
		t.Fatalf("independent channel was closed with the other row: %+v", live)
	}
}

// 入口实例被重建或替换后，旧实例上的能力仍为 held，但必须重新复核才能使用。
func TestCapabilityPathRebuiltInstanceNeedsReverification(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path rebuilt instance", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "12", fmt.Sprintf("rebuilt-%d", task.ID))
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "winrm_shell", Subject: "10.20.0.9", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:7"}, Channel: "pivot:" + pivot.PivotName,
		Instance: fmt.Sprintf("foothold:%d", pivot.ID),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: pivot.AssetID, Kind: "ssh", Privilege: "root",
		PivotName: pivot.PivotName, State: "active", InstanceEpoch: 2, EntryFingerprint: "rebuilt-2",
	}); err != nil {
		t.Fatal(err)
	}
	view, err := d.CapabilityPath(task.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "winrm_shell", "10.20.0.9")
	if entry.Readiness != CapabilityReadinessUnknown || entry.Transport.State != CapabilityTransportUnknown {
		t.Fatalf("old instance must need re-verification: %+v", entry)
	}
	if !strings.Contains(entry.Transport.Reason, "旧实例未经复核") {
		t.Fatalf("old instance reason = %q", entry.Transport.Reason)
	}
}

// 前置条件按被引用能力的完整就绪状态判定：自身通道关闭、凭据过期或再次引用
// 自身都不能读作 satisfied；循环依赖显式归为 unknown。
func TestCapabilityPathPreconditionsUseFullReadiness(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path readiness", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "13", fmt.Sprintf("ready-%d", task.ID))

	// The held row was recorded on an instance that no longer matches the live
	// entrance, so its own transport is unknown and it cannot satisfy a condition.
	base, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "old-entry", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:8"}, Channel: "pivot:" + pivot.PivotName,
		Instance: "foothold:999999",
	})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: "10.30.0.5:5432", Status: CapabilityRequired,
		Preconditions: []string{"capability:ssh_shell@old-entry"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if base.ID == 0 || dependent.ID == 0 {
		t.Fatal("fixture rows missing")
	}
	view, err := d.CapabilityPath(task.ID, "10.30.0.5:5432", "db_read", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "db_read", "10.30.0.5:5432")
	if got := capabilityPreconditionState(entry, "capability:ssh_shell@old-entry"); got == PreconditionSatisfied {
		t.Fatalf("unverifiable prerequisite still satisfied: %+v", entry)
	}
	if entry.Readiness == CapabilityReadinessReady {
		t.Fatalf("dependent capability reads ready on an unverified prerequisite: %+v", entry)
	}

	// A closed channel condition is transport_closed, never satisfied.
	channelDependent, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "port_forward", Subject: "10.30.0.6", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:10"}, Preconditions: []string{"channel:" + pivot.PivotName},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = channelDependent
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivot.PivotName, "closed", "人工关闭"); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, "10.30.0.6", "port_forward", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	forward := capabilityPathEntryFor(t, view, "port_forward", "10.30.0.6")
	if got := capabilityPreconditionState(forward, "channel:"+pivot.PivotName); got != PreconditionTransportClosed {
		t.Fatalf("closed channel condition = %q", got)
	}

	// An expired channel (expires_at passed while state is still verified) is
	// expired, not satisfied.
	expiring := capabilityPathPivotFixture(t, d, assets, task.ID, "14", fmt.Sprintf("expiring-%d", task.ID))
	past := time.Now().Add(-time.Hour)
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: expiring.PivotName, State: "verified",
		ExpiresAt: &past,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "tunnel", Subject: "10.30.0.7", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:11"}, Preconditions: []string{"channel:" + expiring.PivotName},
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, "10.30.0.7", "tunnel", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := capabilityPathEntryFor(t, view, "tunnel", "10.30.0.7")
	if got := capabilityPreconditionState(tunnel, "channel:"+expiring.PivotName); got != PreconditionExpired {
		t.Fatalf("expired channel condition = %q", got)
	}

	// A locked credential still inside its cooldown stays expired; cooldown must
	// not downgrade a revoked credential to merely unmet.
	future := time.Now().Add(time.Hour)
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "locked",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.30.0.8",
		Protocol: "ssh", Health: "locked", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=$2 WHERE id=$1`, credential.ID, future); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "sftp", Subject: "10.30.0.8", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:12"}, Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID)},
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, "10.30.0.8", "sftp", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	sftp := capabilityPathEntryFor(t, view, "sftp", "10.30.0.8")
	if got := capabilityPreconditionState(sftp, fmt.Sprintf("credential:%d", credential.ID)); got != PreconditionExpired {
		t.Fatalf("locked credential condition = %q", got)
	}

	healthy, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "healthy",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.30.0.9",
		Protocol: "ssh", Health: "ok", SecretHash: "hash2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET cooldown_until=$2 WHERE id=$1`, healthy.ID, future); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "sftp-ok", Subject: "10.30.0.9", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:13"}, Preconditions: []string{fmt.Sprintf("credential:%d", healthy.ID)},
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, "10.30.0.9", "sftp-ok", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	okEntry := capabilityPathEntryFor(t, view, "sftp-ok", "10.30.0.9")
	if got := capabilityPreconditionState(okEntry, fmt.Sprintf("credential:%d", healthy.ID)); got != PreconditionCoolingDown {
		t.Fatalf("healthy cooldown condition = %q", got)
	}
	if okEntry.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("cooling credential readiness = %+v", okEntry)
	}
}

func TestCapabilityPathCircularPreconditionsAreUnknown(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path cycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "15", fmt.Sprintf("cycle-%d", task.ID))
	channel := "pivot:" + pivot.PivotName
	for _, entry := range []CapabilityEntryInput{
		{TaskID: task.ID, Capability: "alpha", Subject: "a", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:13"}, Channel: channel, Preconditions: []string{"capability:beta@b"}},
		{TaskID: task.ID, Capability: "beta", Subject: "b", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:14"}, Channel: channel, Preconditions: []string{"capability:alpha@a"}},
		{TaskID: task.ID, Capability: "self", Subject: "c", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:15"}, Channel: channel, Preconditions: []string{"capability:self@c"}},
	} {
		if _, err := d.UpsertCapabilityEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	view, err := d.CapabilityPath(task.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ capability, subject, ref string }{
		{"alpha", "a", "capability:beta@b"},
		{"beta", "b", "capability:alpha@a"},
		{"self", "c", "capability:self@c"},
	} {
		entry := capabilityPathEntryFor(t, view, want.capability, want.subject)
		if entry.Readiness != CapabilityReadinessUnknown {
			t.Fatalf("%s cycle readiness = %+v", want.capability, entry)
		}
		if !strings.Contains(entry.ReadinessReason, "循环依赖") {
			t.Fatalf("%s cycle reason = %q", want.capability, entry.ReadinessReason)
		}
		if got := capabilityPreconditionState(entry, want.ref); got != PreconditionUnknown {
			t.Fatalf("%s cycle condition = %q", want.capability, got)
		}
	}
}

// capabilityPathBlockedCycleFixture 建立 loop-a 与 loop-b 组成的双向环，
// 两行各自被失效凭据确定 blocked，并返回两行的凭据编号。
func capabilityPathBlockedCycleFixture(t *testing.T, d *DB, taskID int64) [2]int64 {
	t.Helper()
	var credentials [2]int64
	for index, username := range []string{"loop-a", "loop-b"} {
		credential, err := d.UpsertTaskCredential(TaskCredential{
			TaskID: taskID, Role: "admin", Kind: "password", Username: username,
			SecretCipher: []byte("cipher"), SecretHint: "hint",
			Endpoint: fmt.Sprintf("10.97.0.%d", index+1), Protocol: "ssh",
			Health: "locked", SecretHash: fmt.Sprintf("blocked-cycle-%d-%d", taskID, index),
		})
		if err != nil {
			t.Fatal(err)
		}
		credentials[index] = credential.ID
	}
	for _, row := range []CapabilityEntryInput{
		{TaskID: taskID, Capability: "loop-a", Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:20"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{fmt.Sprintf("credential:%d", credentials[0]), "capability:loop-b@s"}},
		{TaskID: taskID, Capability: "loop-b", Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:21"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{fmt.Sprintf("credential:%d", credentials[1]), "capability:loop-a@s"}},
	} {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}
	return credentials
}

// 双向环中每行都由自身失效凭据确定 blocked。环内引用只记录稳定的循环文本，
// 两行不能相互拼接原因直到预算耗尽，也不能把确定状态重置为 unknown。
func TestCapabilityPathBlockedCycleKeepsDefinitiveVerdict(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path blocked cycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	credentials := capabilityPathBlockedCycleFixture(t, d, task.ID)

	read := func() (CapabilityPathEntry, CapabilityPathEntry) {
		t.Helper()
		view, err := d.CapabilityPath(task.ID, "", "", 20, false)
		if err != nil {
			t.Fatal(err)
		}
		return capabilityPathEntryFor(t, view, "loop-a", "s"), capabilityPathEntryFor(t, view, "loop-b", "s")
	}
	firstA, firstB := read()
	for _, want := range []struct {
		capability string
		entry      CapabilityPathEntry
		credential int64
		counterRef string
	}{
		{"loop-a", firstA, credentials[0], "capability:loop-b@s"},
		{"loop-b", firstB, credentials[1], "capability:loop-a@s"},
	} {
		if want.entry.Readiness != CapabilityReadinessBlocked {
			t.Fatalf("%s blocked cycle readiness = %+v, want blocked", want.capability, want.entry)
		}
		if got := capabilityPreconditionState(want.entry, fmt.Sprintf("credential:%d", want.credential)); got != PreconditionExpired {
			t.Fatalf("%s failed credential condition = %q", want.capability, got)
		}
		if got := capabilityPreconditionState(want.entry, want.counterRef); got != PreconditionUnmet {
			t.Fatalf("%s blocked cycle condition = %q, want unmet", want.capability, got)
		}
		if count := strings.Count(want.entry.ReadinessReason, "循环依赖"); count != 1 {
			t.Fatalf("%s cycle reason repeated %d times: %q", want.capability, count, want.entry.ReadinessReason)
		}
	}

	// 每次查询独立建图，结果必须一致；原因字符串不随求值轮次增长。
	secondA, secondB := read()
	if secondA.ReadinessReason != firstA.ReadinessReason || secondA.Readiness != firstA.Readiness ||
		secondB.ReadinessReason != firstB.ReadinessReason || secondB.Readiness != firstB.Readiness {
		t.Fatalf("blocked cycle result changed between queries:\nfirst=%+v/%+v\nsecond=%+v/%+v",
			firstA, firstB, secondA, secondB)
	}
}

// 环内确定 blocked 沿依赖关系向下游传播：环外的下游行继续读作 blocked，
// 不能因为环没有收敛而退回 unknown。
func TestCapabilityPathBlockedCyclePropagatesDownstream(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path blocked cycle downstream", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	capabilityPathBlockedCycleFixture(t, d, task.ID)
	for _, row := range []CapabilityEntryInput{
		{TaskID: task.ID, Capability: "loop-use", Subject: "s2", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:22"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{"capability:loop-a@s"}},
		{TaskID: task.ID, Capability: "loop-use-2", Subject: "s2", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:23"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{"capability:loop-use@s2"}},
	} {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}
	view, err := d.CapabilityPath(task.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ capability, ref string }{
		{"loop-use", "capability:loop-a@s"},
		{"loop-use-2", "capability:loop-use@s2"},
	} {
		entry := capabilityPathEntryFor(t, view, want.capability, "s2")
		if entry.Readiness != CapabilityReadinessBlocked {
			t.Fatalf("%s downstream readiness = %+v, want blocked", want.capability, entry)
		}
		if got := capabilityPreconditionState(entry, want.ref); got != PreconditionUnmet {
			t.Fatalf("%s downstream condition = %q, want unmet", want.capability, got)
		}
		if !strings.Contains(entry.ReadinessReason, "凭据健康状态为 locked") {
			t.Fatalf("%s downstream reason lost the blocking credential: %q", want.capability, entry.ReadinessReason)
		}
	}
}

// 仅一侧凭据失效：ring-a 由自身失效凭据确定 blocked，ring-b 没有独立阻断依据，
// 只通过环内引用 ring-a 受阻。ring-b 与环外下游必须读到凭据失效这一实际原因，
// 不能退化为循环文本；多次独立查询的原因必须完全一致且有界。
func TestCapabilityPathCyclePropagatesSingleBlockingCause(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path single blocked side", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "single-side",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.98.0.1", Protocol: "ssh",
		Health: "locked", SecretHash: fmt.Sprintf("single-side-%d", task.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []CapabilityEntryInput{
		{TaskID: task.ID, Capability: "ring-a", Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:24"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID), "capability:ring-b@s"}},
		{TaskID: task.ID, Capability: "ring-b", Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:25"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{"capability:ring-a@s"}},
		{TaskID: task.ID, Capability: "ring-use", Subject: "s2", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:26"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{"capability:ring-b@s"}},
		{TaskID: task.ID, Capability: "ring-use-2", Subject: "s2", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:27"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{"capability:ring-use@s2"}},
	} {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}

	read := func() [4]CapabilityPathEntry {
		t.Helper()
		view, err := d.CapabilityPath(task.ID, "", "", 20, false)
		if err != nil {
			t.Fatal(err)
		}
		return [4]CapabilityPathEntry{
			capabilityPathEntryFor(t, view, "ring-a", "s"),
			capabilityPathEntryFor(t, view, "ring-b", "s"),
			capabilityPathEntryFor(t, view, "ring-use", "s2"),
			capabilityPathEntryFor(t, view, "ring-use-2", "s2"),
		}
	}

	first := read()
	ringA, ringB, use, use2 := first[0], first[1], first[2], first[3]
	if ringA.Readiness != CapabilityReadinessBlocked || ringB.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("ring readiness = %q/%q, want blocked", ringA.Readiness, ringB.Readiness)
	}
	if got := capabilityPreconditionState(ringA, fmt.Sprintf("credential:%d", credential.ID)); got != PreconditionExpired {
		t.Fatalf("ring-a credential condition = %q, want expired", got)
	}
	if got := capabilityPreconditionState(ringB, "capability:ring-a@s"); got != PreconditionUnmet {
		t.Fatalf("ring-b condition = %q, want unmet", got)
	}
	// ring-b 没有自己的凭据；它的阻断依据只能来自 ring-a。
	if !strings.Contains(ringB.ReadinessReason, "凭据健康状态为 locked") {
		t.Fatalf("ring-b lost the propagated credential cause: %q", ringB.ReadinessReason)
	}
	for _, entry := range []CapabilityPathEntry{use, use2} {
		if entry.Readiness != CapabilityReadinessBlocked {
			t.Fatalf("%s downstream readiness = %+v, want blocked", entry.Capability, entry)
		}
		if !strings.Contains(entry.ReadinessReason, "凭据健康状态为 locked") {
			t.Fatalf("%s downstream lost the blocking credential: %q", entry.Capability, entry.ReadinessReason)
		}
	}
	// 环内引用只保留稳定原因：凭据明细与循环标记各出现一次，不随求值轮次拼接。
	if count := strings.Count(ringB.ReadinessReason, "凭据健康状态为 locked"); count != 1 {
		t.Fatalf("ring-b reason repeated the credential %d times: %q", count, ringB.ReadinessReason)
	}
	if count := strings.Count(ringB.ReadinessReason, "循环依赖"); count != 1 {
		t.Fatalf("ring-b reason repeated the cycle marker %d times: %q", count, ringB.ReadinessReason)
	}

	// 每次查询独立建图；原因与就绪状态必须逐字一致，证明结果有界且稳定。
	for attempt := range 3 {
		next := read()
		for index := range first {
			if next[index].Readiness != first[index].Readiness || next[index].ReadinessReason != first[index].ReadinessReason {
				t.Fatalf("query %d changed %s: first=%q/%q next=%q/%q", attempt+2, next[index].Capability,
					first[index].Readiness, first[index].ReadinessReason,
					next[index].Readiness, next[index].ReadinessReason)
			}
		}
	}
}

// 大量条件：相同明细按集合只保留一次，不同明细全部保留；原因在结束时一次拼接。
func TestCapabilityPathManyPreconditionsDeduplicates(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path many conditions", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	preconditions := make([]string, 0, 160)
	const revoked = 40
	for i := range revoked {
		credential, err := d.UpsertTaskCredential(TaskCredential{
			TaskID: task.ID, Role: "admin", Kind: "password", Username: fmt.Sprintf("many-%02d", i),
			SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.98.0.10",
			Protocol: "ssh", Health: "locked",
			SecretHash: fmt.Sprintf("many-conditions-%d-%d", task.ID, i),
		})
		if err != nil {
			t.Fatal(err)
		}
		preconditions = append(preconditions, fmt.Sprintf("credential:%d", credential.ID))
	}
	const distinct = 120
	for i := range distinct {
		capability := fmt.Sprintf("many-%03d", i)
		if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: capability, Subject: "s2", Status: CapabilityClosed,
			Reason: fmt.Sprintf("关闭原因 many-%03d", i), Channel: CapabilityChannelUnknown,
		}); err != nil {
			t.Fatal(err)
		}
		preconditions = append(preconditions, "capability:"+capability+"@s2")
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "many-hub", Subject: "s3", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:24"}, Channel: CapabilityChannelUnknown,
		Preconditions: preconditions,
	}); err != nil {
		t.Fatal(err)
	}

	view, err := d.CapabilityPath(task.ID, "s3", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	hub := capabilityPathEntryFor(t, view, "many-hub", "s3")
	if hub.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("many conditions readiness = %+v, want blocked", hub)
	}
	if count := strings.Count(hub.ReadinessReason, "凭据健康状态为 locked"); count != 1 {
		t.Fatalf("duplicate credential detail kept %d times: %q", count, hub.ReadinessReason)
	}
	if count := strings.Count(hub.ReadinessReason, "关闭原因 many-"); count != distinct {
		t.Fatalf("distinct closed details = %d, want %d: %q", count, distinct, hub.ReadinessReason)
	}
}

// 长任务中通道数量超过最近窗口时，按名称精确查询仍必须解析出被引用的旧通道；
// 依赖链同时覆盖递归判定的规模。
func TestCapabilityPathResolvesChannelsBeyondRecentWindow(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path channel window", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	oldest := capabilityPathPivotFixture(t, d, assets, task.ID, "16", fmt.Sprintf("oldest-%d", task.ID))
	const fillers = 520
	for i := range fillers {
		if _, err := d.UpsertTaskChannel(TaskChannel{
			TaskID: task.ID, Kind: "pivot", Name: fmt.Sprintf("filler-%03d", i), State: "pending",
		}); err != nil {
			t.Fatal(err)
		}
	}
	recent, err := d.ListTaskChannels(task.ID, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, channel := range recent {
		if channel.Name == oldest.PivotName {
			t.Fatalf("fixture did not push the referenced channel out of the newest-500 window")
		}
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "10.40.0.5", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:16"}, Channel: "pivot:" + oldest.PivotName,
		Instance: fmt.Sprintf("foothold:%d", oldest.ID),
	}); err != nil {
		t.Fatal(err)
	}
	// A dependent chain of 120 held capabilities must resolve through recursion
	// without losing the base row.
	base := "dep-000"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: base, Subject: "10.40.0.6", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:17"}, Channel: "pivot:" + oldest.PivotName,
		Instance: fmt.Sprintf("foothold:%d", oldest.ID),
	}); err != nil {
		t.Fatal(err)
	}
	previous := base
	const chain = 120
	for i := 1; i <= chain; i++ {
		name := fmt.Sprintf("dep-%03d", i)
		if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
			TaskID: task.ID, Capability: name, Subject: "10.40.0.6", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:18"}, Channel: "pivot:" + oldest.PivotName,
			Instance: fmt.Sprintf("foothold:%d", oldest.ID), Preconditions: []string{"capability:" + previous + "@10.40.0.6"},
		}); err != nil {
			t.Fatal(err)
		}
		previous = name
	}
	view, err := d.CapabilityPath(task.ID, "10.40.0.6", "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Held) != 100 || !view.Truncated || view.MatchedTotal != chain+1 {
		t.Fatalf("large path view = held=%d truncated=%v matched=%d", len(view.Held), view.Truncated, view.MatchedTotal)
	}
	view, err = d.CapabilityPath(task.ID, "10.40.0.6", previous, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	top := capabilityPathEntryFor(t, view, previous, "10.40.0.6")
	if top.Readiness != CapabilityReadinessReady {
		t.Fatalf("dependency chain top = %+v", top)
	}
	if top.Transport.State != CapabilityTransportAvailable || top.Transport.ChannelID == 0 {
		t.Fatalf("channel outside the recent window was not resolved: %+v", top.Transport)
	}
}

func TestCapabilityPathCandidatesAreInferredOnly(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path candidates", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	entryIP := fmt.Sprintf("10.77.%d.10", task.ID%200)
	entryID, err := assets.UpsertIP(UpsertIPReq{IP: entryIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	pivotName := fmt.Sprintf("cand-pivot-%d", task.ID)
	if _, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: entryID, Kind: "ssh", PivotName: pivotName, State: "active",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: pivotName, State: "verified", Location: entryIP,
	}); err != nil {
		t.Fatal(err)
	}
	view, err := d.CapabilityPath(task.ID, "", "", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Candidates) == 0 {
		t.Fatalf("expected an inferred foothold/channel candidate: %+v", view)
	}
	for _, edge := range view.Candidates {
		if edge.Assertion != AttackPathAssertionInferred {
			t.Fatalf("candidate reported as %q: %+v", edge.Assertion, edge)
		}
		if edge.Confidence >= 1 {
			t.Fatalf("candidate claims full confidence: %+v", edge)
		}
	}
}

// channel:<name> 条件必须核验通道背后的立足点实例：通道行仍是 verified 时，
// 立足点过期、丢失、被替换或降级都不能让依赖能力读作 ready。
func TestCapabilityPathChannelPreconditionFollowsFootholdLifecycle(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path foothold lifecycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "20", fmt.Sprintf("lifecycle-%d", task.ID))
	channelRef := "channel:" + pivot.PivotName
	subject := "10.91.0.10"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:20"}, Channel: "pivot:" + pivot.PivotName,
		Preconditions: []string{channelRef},
	}); err != nil {
		t.Fatal(err)
	}

	check := func(label, wantReadiness, wantTransport, wantPrecondition string) {
		t.Helper()
		channels, err := d.ListTaskChannelsByNames(task.ID, "pivot", []string{pivot.PivotName})
		if err != nil {
			t.Fatal(err)
		}
		if len(channels) != 1 || channels[0].State != "verified" {
			t.Fatalf("%s: fixture channel changed: %+v", label, channels)
		}
		view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
		if err != nil {
			t.Fatal(err)
		}
		entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
		if entry.Readiness != wantReadiness || entry.Transport.State != wantTransport {
			t.Fatalf("%s: readiness=%q transport=%+v, want %q/%q", label, entry.Readiness, entry.Transport, wantReadiness, wantTransport)
		}
		if got := capabilityPreconditionState(entry, channelRef); got != wantPrecondition {
			t.Fatalf("%s: channel precondition = %q, want %q", label, got, wantPrecondition)
		}
	}

	check("live foothold", CapabilityReadinessReady, CapabilityTransportAvailable, PreconditionSatisfied)

	for _, state := range []string{"expired", "lost", "superseded"} {
		if _, err := d.UpdateTaskFootholdState(task.ID, pivot.PivotName, 1, state, "会话结束"); err != nil {
			t.Fatal(err)
		}
		check(state, CapabilityReadinessTransportClosed, CapabilityTransportClosed, PreconditionTransportClosed)
		if _, err := d.Exec(`UPDATE task_footholds SET state='active', health_note='', updated_at=now()
WHERE task_id=$1 AND pivot_name=$2`, task.ID, pivot.PivotName); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := d.UpdateTaskFootholdState(task.ID, pivot.PivotName, 1, "degraded", "连续传输故障"); err != nil {
		t.Fatal(err)
	}
	check("degraded foothold", CapabilityReadinessUnknown, CapabilityTransportDegraded, PreconditionUnknown)

	if _, err := d.Exec(`UPDATE task_footholds SET state='active', health_note='', updated_at=now()
WHERE task_id=$1 AND pivot_name=$2`, task.ID, pivot.PivotName); err != nil {
		t.Fatal(err)
	}
	check("restored foothold", CapabilityReadinessReady, CapabilityTransportAvailable, PreconditionSatisfied)
}

// 通道自身过期时，即使立足点仍是 active，通道条件与传输状态也必须同时失效。
func TestCapabilityPathExpiredChannelWithActiveFoothold(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path channel expiry", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "21", fmt.Sprintf("expiry-%d", task.ID))
	channelRef := "channel:" + pivot.PivotName
	subject := "10.92.0.10"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:21"}, Channel: "pivot:" + pivot.PivotName,
		Preconditions: []string{channelRef},
	}); err != nil {
		t.Fatal(err)
	}

	past := time.Now().Add(-time.Hour)
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: pivot.PivotName, State: "verified", ExpiresAt: &past,
	}); err != nil {
		t.Fatal(err)
	}
	footholds, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(footholds) != 1 || footholds[0].State != "active" {
		t.Fatalf("fixture foothold changed: %+v", footholds)
	}
	view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Transport.State != CapabilityTransportClosed {
		t.Fatalf("expired channel transport = %+v", entry.Transport)
	}
	if got := capabilityPreconditionState(entry, channelRef); got != PreconditionExpired {
		t.Fatalf("expired channel precondition = %q", got)
	}
	if entry.Readiness != CapabilityReadinessTransportClosed {
		t.Fatalf("expired channel readiness = %q", entry.Readiness)
	}

	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: pivot.PivotName, State: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry = capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessReady {
		t.Fatalf("fresh channel readiness = %+v", entry)
	}
}

// required 能力之间的循环依赖同样无法判定，必须保持 unknown；required 不能把
// 循环产生的 unknown 降级为确定的 unmet。
func TestCapabilityPathRequiredCycleStaysUnknown(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path required cycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	refs := map[string]string{
		"alpha": "capability:beta@b",
		"beta":  "capability:alpha@a",
		"self":  "capability:self@c",
		"tail":  "capability:alpha@a",
	}
	for _, entry := range []CapabilityEntryInput{
		{TaskID: task.ID, Capability: "alpha", Subject: "a", Status: CapabilityRequired,
			Channel: CapabilityChannelUnknown, Preconditions: []string{refs["alpha"]}},
		{TaskID: task.ID, Capability: "beta", Subject: "b", Status: CapabilityRequired,
			Channel: CapabilityChannelUnknown, Preconditions: []string{refs["beta"]}},
		{TaskID: task.ID, Capability: "self", Subject: "c", Status: CapabilityRequired,
			Channel: CapabilityChannelUnknown, Preconditions: []string{refs["self"]}},
		{TaskID: task.ID, Capability: "tail", Subject: "d", Status: CapabilityRequired,
			Channel: CapabilityChannelUnknown, Preconditions: []string{refs["tail"]}},
	} {
		if _, err := d.UpsertCapabilityEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	view, err := d.CapabilityPath(task.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	for capability, ref := range refs {
		subject := map[string]string{"alpha": "a", "beta": "b", "self": "c", "tail": "d"}[capability]
		entry := capabilityPathEntryFor(t, view, capability, subject)
		if entry.Readiness != CapabilityReadinessUnknown {
			t.Fatalf("%s required cycle readiness = %+v", capability, entry)
		}
		if !strings.Contains(entry.ReadinessReason, "循环依赖") {
			t.Fatalf("%s required cycle reason = %q", capability, entry.ReadinessReason)
		}
		if got := capabilityPreconditionState(entry, ref); got != PreconditionUnknown {
			t.Fatalf("%s required cycle condition = %q", capability, got)
		}
	}
}

// 能力路径只解析本任务的通道、立足点、凭据和能力账本；其他任务中的同名
// 跳板或凭据不能补足当前任务的缺失条件。
func TestCapabilityPathDoesNotLeakAcrossTasks(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	taskA, err := d.CreateTask("capability path task A", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTask("capability path task B", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, id := range []int64{taskA.ID, taskB.ID} {
			_, _ = assets.DeleteByTaskID(id)
			_ = d.DeleteTask(id)
		}
	}()

	sharedName := fmt.Sprintf("shared-%d", taskA.ID)
	pivotA := capabilityPathPivotFixture(t, d, assets, taskA.ID, "22", sharedName)
	credentialA, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: taskA.ID, Role: "admin", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.93.0.10",
		Protocol: "ssh", Health: "ok", SecretHash: fmt.Sprintf("hash-a-%d", taskA.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: taskA.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:22"}, Channel: "pivot:" + pivotA.PivotName,
		Preconditions: []string{"channel:" + pivotA.PivotName, fmt.Sprintf("credential:%d", credentialA.ID)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: taskA.ID, Capability: "winrm_shell", Subject: "a-only", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:25"}, Channel: "pivot:" + pivotA.PivotName,
	}); err != nil {
		t.Fatal(err)
	}

	entryIP := fmt.Sprintf("10.93.%d.10", taskB.ID%200)
	entryID, err := assets.UpsertIP(UpsertIPReq{IP: entryIP, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	// Task B reuses the same pivot name but its own foothold is expired and it has
	// no channel row; neither the name nor Task A's live channel may leak in.
	if _, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: taskB.ID, AssetID: entryID, Kind: "ssh", Privilege: "root",
		PivotName: sharedName, State: "expired", InstanceEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: taskB.ID, Capability: "ssh_shell", Subject: "app-01", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:23"}, Channel: "pivot:" + sharedName,
		Preconditions: []string{"channel:" + sharedName},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: taskB.ID, Capability: "db_read", Subject: "b-db", Status: CapabilityRequired,
		Preconditions: []string{"capability:winrm_shell@a-only"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: taskB.ID, Capability: "sftp", Subject: "b-sftp", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:24"}, Preconditions: []string{fmt.Sprintf("credential:%d", credentialA.ID)},
	}); err != nil {
		t.Fatal(err)
	}

	viewA, err := d.CapabilityPath(taskA.ID, "app-01", "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entryA := capabilityPathEntryFor(t, viewA, "ssh_shell", "app-01")
	if entryA.Readiness != CapabilityReadinessReady || entryA.Transport.State != CapabilityTransportAvailable {
		t.Fatalf("task A lost its own transport: %+v", entryA)
	}

	viewB, err := d.CapabilityPath(taskB.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if viewB.Total != 3 || viewB.Counts[CapabilityHeld] != 2 || viewB.Counts[CapabilityRequired] != 1 {
		t.Fatalf("task B view mixed in task A rows: %+v", viewB)
	}
	entryB := capabilityPathEntryFor(t, viewB, "ssh_shell", "app-01")
	if entryB.Transport.State != CapabilityTransportClosed {
		t.Fatalf("task B resolved task A's live channel: %+v", entryB.Transport)
	}
	if got := capabilityPreconditionState(entryB, "channel:"+sharedName); got != PreconditionTransportClosed {
		t.Fatalf("task B channel condition = %q", got)
	}
	requiredB := capabilityPathEntryFor(t, viewB, "db_read", "b-db")
	if got := capabilityPreconditionState(requiredB, "capability:winrm_shell@a-only"); got != PreconditionUnknown {
		t.Fatalf("task B resolved task A's capability row: %q", got)
	}
	if requiredB.Readiness == CapabilityReadinessReady {
		t.Fatalf("task B required capability read ready from task A: %+v", requiredB)
	}
	sftpB := capabilityPathEntryFor(t, viewB, "sftp", "b-sftp")
	if got := capabilityPreconditionState(sftpB, fmt.Sprintf("credential:%d", credentialA.ID)); got != PreconditionUnknown {
		t.Fatalf("task B resolved task A's credential: %q", got)
	}

	// Reading task B must not change task A's classification.
	viewA, err = d.CapabilityPath(taskA.ID, "app-01", "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entryA = capabilityPathEntryFor(t, viewA, "ssh_shell", "app-01")
	if entryA.Readiness != CapabilityReadinessReady {
		t.Fatalf("task A readiness changed after task B query: %+v", entryA)
	}
}

// 通道行仍是 pending 或 capability_unverified 时，立足点 active 不能把它读成
// 可用通道；未验证状态必须保持 unknown，且通道条件不能读作 satisfied。
func TestCapabilityPathUnverifiedChannelStaysUnknown(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path unverified channel", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "23", fmt.Sprintf("unverified-%d", task.ID))
	channelRef := "channel:" + pivot.PivotName
	subject := "10.94.0.10"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:30"}, Channel: "pivot:" + pivot.PivotName,
		Instance: fmt.Sprintf("foothold:%d", pivot.ID), Preconditions: []string{channelRef},
	}); err != nil {
		t.Fatal(err)
	}

	for _, state := range []string{"pending", "capability_unverified"} {
		if _, err := d.SetTaskChannelState(task.ID, "pivot", pivot.PivotName, state, "通道验证未完成"); err != nil {
			t.Fatal(err)
		}
		footholds, err := d.ListTaskFootholds(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(footholds) != 1 || footholds[0].State != "active" {
			t.Fatalf("%s: fixture foothold changed: %+v", state, footholds)
		}
		view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
		if err != nil {
			t.Fatal(err)
		}
		entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
		if entry.Transport.State != CapabilityTransportUnknown {
			t.Fatalf("%s: active foothold overrode the unverified channel: %+v", state, entry.Transport)
		}
		if entry.Readiness != CapabilityReadinessUnknown {
			t.Fatalf("%s: readiness = %q, want unknown", state, entry.Readiness)
		}
		if got := capabilityPreconditionState(entry, channelRef); got != PreconditionUnknown {
			t.Fatalf("%s: channel precondition = %q, want unknown", state, got)
		}
	}

	// Completing verification restores the same row without other ledger changes.
	if _, err := d.SetTaskChannelState(task.ID, "pivot", pivot.PivotName, "verified", "通道验证完成"); err != nil {
		t.Fatal(err)
	}
	view, err := d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	entry := capabilityPathEntryFor(t, view, "ssh_shell", subject)
	if entry.Readiness != CapabilityReadinessReady || entry.Transport.State != CapabilityTransportAvailable {
		t.Fatalf("verified channel row = %+v", entry)
	}
}

// 循环依赖的判定结果依赖当前递归路径，不能永久缓存：先求值环上的能力时，
// 环外独立可用来源仍必须让它读作 ready，且结果与行插入顺序无关。
func TestCapabilityPathCycleResultFollowsEvaluationOrder(t *testing.T) {
	for _, order := range [][]string{
		{"gate", "relay", "dup-loop", "dup-backup"},
		{"dup-loop", "dup-backup", "gate", "relay"},
	} {
		order := order
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			d, assets, _ := testSetup(t)
			defer d.Close()
			task, err := d.CreateTask("capability path cycle order", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = assets.DeleteByTaskID(task.ID)
				_ = d.DeleteTask(task.ID)
			}()
			pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "24", fmt.Sprintf("order-%d", task.ID))
			channel := "pivot:" + pivot.PivotName
			rows := map[string]CapabilityEntryInput{
				// gate -> relay@hub -> 同名能力 dup 的两个来源：dup-loop 与 relay 互成
				// 循环，dup-backup 是环外独立可用来源。
				"gate": {TaskID: task.ID, Capability: "gate", Subject: "s", Status: CapabilityHeld,
					EvidenceRefs: []string{"activity:31"}, Channel: channel,
					Preconditions: []string{"capability:relay@hub"}},
				"relay": {TaskID: task.ID, Capability: "relay", Subject: "hub", Status: CapabilityHeld,
					EvidenceRefs: []string{"activity:32"}, Channel: channel,
					Preconditions: []string{"capability:dup"}},
				"dup-loop": {TaskID: task.ID, Capability: "dup", Subject: "dup-loop", Status: CapabilityHeld,
					EvidenceRefs: []string{"activity:33"}, Channel: channel,
					Preconditions: []string{"capability:relay@hub"}},
				"dup-backup": {TaskID: task.ID, Capability: "dup", Subject: "dup-backup", Status: CapabilityHeld,
					EvidenceRefs: []string{"activity:34"}, Channel: channel},
			}
			for _, name := range order {
				row := rows[name]
				if _, err := d.UpsertCapabilityEntry(row); err != nil {
					t.Fatal(err)
				}
			}
			view, err := d.CapabilityPath(task.ID, "", "", 20, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range [][2]string{
				{"gate", "s"}, {"relay", "hub"}, {"dup", "dup-loop"}, {"dup", "dup-backup"},
			} {
				entry := capabilityPathEntryFor(t, view, want[0], want[1])
				if entry.Readiness != CapabilityReadinessReady {
					t.Fatalf("%s@%s = %+v, want ready", want[0], want[1], entry)
				}
			}
			loop := capabilityPathEntryFor(t, view, "dup", "dup-loop")
			if got := capabilityPreconditionState(loop, "capability:relay@hub"); got != PreconditionSatisfied {
				t.Fatalf("dup-loop condition = %q, want satisfied", got)
			}
		})
	}
}

// 多个来源均未 ready 时，未知来源使整体不能读作关闭或过期：同名能力的一个
// 来源已关闭/通道已关闭，另一个来源无法确认时必须判定为 unknown。
func TestCapabilityPathMixedUnknownAndClosedSourcesStayUnknown(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path mixed sources", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	// 已关闭的跳板通道作为 transport_closed 来源。
	closedPivot := capabilityPathPivotFixture(t, d, assets, task.ID, "25", fmt.Sprintf("mixed-%d", task.ID))
	if _, err := d.SetTaskChannelState(task.ID, "pivot", closedPivot.PivotName, "closed", "人工关闭"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "tunnel", Subject: "chan-gone", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:40"}, Channel: "pivot:" + closedPivot.PivotName,
	}); err != nil {
		t.Fatal(err)
	}
	// 已关闭的能力行作为过期来源。
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "tunnel", Subject: "row-gone", Status: CapabilityClosed,
		Reason: "入口撤销", EvidenceRefs: []string{"activity:41"}, Channel: CapabilityChannelUnknown,
	}); err != nil {
		t.Fatal(err)
	}
	// 无法确认的来源：能力为 held，但未记录实际执行通道。
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "tunnel", Subject: "unclear", Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:42"}, Channel: CapabilityChannelUnknown,
	}); err != nil {
		t.Fatal(err)
	}
	subject := "10.95.0.10"
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "reuse", Subject: subject, Status: CapabilityRequired,
		Preconditions: []string{"capability:tunnel"},
	}); err != nil {
		t.Fatal(err)
	}

	check := func(entry CapabilityPathEntry, ref string) {
		t.Helper()
		if entry.Readiness != CapabilityReadinessUnknown {
			t.Fatalf("mixed sources readiness = %q, want unknown: %+v", entry.Readiness, entry)
		}
		if got := capabilityPreconditionState(entry, ref); got != PreconditionUnknown {
			t.Fatalf("%s = %q, want unknown", ref, got)
		}
	}

	// 同名能力的三个来源（transport_closed、expired、unknown）同时未 ready。
	view, err := d.CapabilityPath(task.ID, subject, "reuse", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	check(capabilityPathEntryFor(t, view, "reuse", subject), "capability:tunnel")

	// 单行能力的多个条件混合关闭通道与未知凭据时同样不能断言整体关闭。
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Status: CapabilityHeld,
		EvidenceRefs: []string{"activity:43"}, Channel: CapabilityChannelUnknown,
		Preconditions: []string{"channel:" + closedPivot.PivotName, "credential:999999"},
	}); err != nil {
		t.Fatal(err)
	}
	view, err = d.CapabilityPath(task.ID, subject, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	check(capabilityPathEntryFor(t, view, "ssh_shell", subject), "credential:999999")
}

// 分叉汇合的能力图在环上汇合时，每行只能求值有限次数：沿 2^depth 条路径逐条
// 递归会让旧实现重复求值同一下游行。用 26 层、每层两行的分叉验证规模与耗时，
// 并确认环上的行保持 unknown，不误报 ready。
func TestCapabilityPathForkedCycleStaysBounded(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path forked cycle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "26", fmt.Sprintf("forked-%d", task.ID))
	channel := "pivot:" + pivot.PivotName

	levelNames := func(level int) [2]string {
		return [2]string{fmt.Sprintf("fork-%02d-a", level), fmt.Sprintf("fork-%02d-b", level)}
	}
	const depth = 26
	base := levelNames(0)
	rows := []CapabilityEntryInput{
		{TaskID: task.ID, Capability: base[0], Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:50"}, Channel: channel,
			Preconditions: []string{"capability:" + base[1] + "@s"}},
		{TaskID: task.ID, Capability: base[1], Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:51"}, Channel: channel,
			Preconditions: []string{"capability:" + base[0] + "@s"}},
	}
	for level := 1; level <= depth; level++ {
		previous := levelNames(level - 1)
		for index, name := range levelNames(level) {
			rows = append(rows, CapabilityEntryInput{
				TaskID: task.ID, Capability: name, Subject: "s", Status: CapabilityHeld,
				EvidenceRefs: []string{fmt.Sprintf("activity:%d", 60+level*2+index)}, Channel: channel,
				Preconditions: []string{"capability:" + previous[0] + "@s", "capability:" + previous[1] + "@s"},
			})
		}
	}
	for _, row := range rows {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}

	started := time.Now()
	view, err := d.CapabilityPath(task.ID, "s", "", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("forked cycle resolution took %s；依赖求值未被有界化", elapsed)
	}
	if view.Total != len(rows) || view.MatchedTotal != len(rows) {
		t.Fatalf("forked cycle rows = total %d matched %d, want %d", view.Total, view.MatchedTotal, len(rows))
	}
	top := levelNames(depth)
	for _, name := range []string{base[0], base[1], top[0], top[1]} {
		entry := capabilityPathEntryFor(t, view, name, "s")
		if entry.Readiness != CapabilityReadinessUnknown {
			t.Fatalf("%s forked cycle readiness = %+v, want unknown", name, entry)
		}
		if !strings.Contains(entry.ReadinessReason, "循环依赖") {
			t.Fatalf("%s forked cycle reason = %q", name, entry.ReadinessReason)
		}
	}
}

// 同名能力的多个来源是任一满足：一个确定不可用来源不能否定另一个未知来源，
// 只有全部来源都确定不可用时才判为 blocked。
func TestCapabilityPathUnknownSourceOutranksUnmet(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path unknown outranks unmet", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "revoked",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: "10.96.0.10",
		Protocol: "ssh", Health: "failed", SecretHash: fmt.Sprintf("hash-%d", task.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := "10.96.0.11"
	for _, row := range []CapabilityEntryInput{
		// 确定不可用来源：凭据已失效。
		{TaskID: task.ID, Capability: "svc", Subject: "blocked", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:52"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID)}},
		// 未知来源：已持有但未记录实际执行通道。
		{TaskID: task.ID, Capability: "svc", Subject: "unclear", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:53"}, Channel: CapabilityChannelUnknown},
		{TaskID: task.ID, Capability: "svc-use", Subject: subject, Status: CapabilityRequired,
			Preconditions: []string{"capability:svc"}},
		// 全部来源确定不可用的对照。
		{TaskID: task.ID, Capability: "svc-gone", Subject: "dead", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:54"}, Channel: CapabilityChannelUnknown,
			Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID)}},
		{TaskID: task.ID, Capability: "svc-use-dead", Subject: subject, Status: CapabilityRequired,
			Preconditions: []string{"capability:svc-gone"}},
	} {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}

	view, err := d.CapabilityPath(task.ID, "", "", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	blocked := capabilityPathEntryFor(t, view, "svc", "blocked")
	if blocked.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("failed credential source = %+v, want blocked", blocked)
	}
	if got := capabilityPreconditionState(blocked, fmt.Sprintf("credential:%d", credential.ID)); got != PreconditionExpired {
		t.Fatalf("failed credential condition = %q", got)
	}
	unclear := capabilityPathEntryFor(t, view, "svc", "unclear")
	if unclear.Readiness != CapabilityReadinessUnknown {
		t.Fatalf("unrecorded channel source = %+v, want unknown", unclear)
	}

	mixed := capabilityPathEntryFor(t, view, "svc-use", subject)
	if got := capabilityPreconditionState(mixed, "capability:svc"); got != PreconditionUnknown {
		t.Fatalf("mixed unknown/unmet sources = %q, want unknown", got)
	}
	if mixed.Readiness != CapabilityReadinessUnknown {
		t.Fatalf("mixed unknown/unmet readiness = %+v, want unknown", mixed)
	}

	allUnmet := capabilityPathEntryFor(t, view, "svc-use-dead", subject)
	if got := capabilityPreconditionState(allUnmet, "capability:svc-gone"); got != PreconditionUnmet {
		t.Fatalf("all-unmet sources = %q, want unmet", got)
	}
	if allUnmet.Readiness != CapabilityReadinessBlocked {
		t.Fatalf("all-unmet readiness = %+v, want blocked", allUnmet)
	}
}

// 求值顺序不改变结果：行按依赖反序写入、查询以单项开始再查全量，同一能力在
// 每次查询中都必须给出相同就绪状态，环上的行由环外来源判定为 ready。
func TestCapabilityPathResolutionIndependentOfQueryOrder(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("capability path query order", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	pivot := capabilityPathPivotFixture(t, d, assets, task.ID, "27", fmt.Sprintf("query-order-%d", task.ID))
	channel := "pivot:" + pivot.PivotName

	for _, row := range []CapabilityEntryInput{
		{TaskID: task.ID, Capability: "dup", Subject: "loop", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:55"}, Channel: channel,
			Preconditions: []string{"capability:relay@hub"}},
		{TaskID: task.ID, Capability: "dup", Subject: "backup", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:56"}, Channel: channel},
		{TaskID: task.ID, Capability: "relay", Subject: "hub", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:57"}, Channel: channel,
			Preconditions: []string{"capability:dup"}},
		{TaskID: task.ID, Capability: "gate", Subject: "s", Status: CapabilityHeld,
			EvidenceRefs: []string{"activity:58"}, Channel: channel,
			Preconditions: []string{"capability:relay@hub"}},
	} {
		if _, err := d.UpsertCapabilityEntry(row); err != nil {
			t.Fatal(err)
		}
	}

	want := map[string]string{
		"gate\x00s": "ready", "relay\x00hub": "ready", "dup\x00loop": "ready", "dup\x00backup": "ready",
	}
	for _, query := range []struct{ capability, subject string }{
		{"gate", "s"}, {"dup", "loop"}, {"relay", "hub"}, {"dup", ""}, {"", ""},
	} {
		view, err := d.CapabilityPath(task.ID, query.subject, query.capability, 20, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range view.Held {
			key := item.Capability + "\x00" + item.Subject
			if wantReadiness, ok := want[key]; ok && item.Readiness != wantReadiness {
				t.Fatalf("query %s@%s: %s = %+v, want %s", query.subject, query.capability, key, item, wantReadiness)
			}
		}
		if query.capability == "gate" && len(view.Held) != 1 {
			t.Fatalf("filtered gate query returned %d rows", len(view.Held))
		}
	}
	// 环成员的条件由环外来源满足，不能因为自身在环上而读成 unknown。
	view, err := d.CapabilityPath(task.ID, "loop", "dup", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	loop := capabilityPathEntryFor(t, view, "dup", "loop")
	if got := capabilityPreconditionState(loop, "capability:relay@hub"); got != PreconditionSatisfied {
		t.Fatalf("dup@loop condition = %q, want satisfied", got)
	}
}
