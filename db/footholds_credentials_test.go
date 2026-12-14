package db

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func newFootholdCredentialTestTask(t *testing.T, d *DB, label string) (*Task, int64) {
	t.Helper()
	task, err := d.CreateTask(label, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("%s-%d.example", label, task.ID), TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return task, assetID
}

func verifiedCIDRStrings(t *testing.T, d *DB, taskID int64, pivot string, epoch int64) []string {
	t.Helper()
	networks, err := d.ListVerifiedFootholdCIDRs(taskID, pivot, epoch)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(networks))
	for _, network := range networks {
		out = append(out, network.String())
	}
	return out
}

func TestMarkTaskFootholdsLostExcept(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-purge")
	defer d.DeleteTask(task.ID)
	for _, name := range []string{"live-pivot", "stale-pivot"} {
		if _, err := d.UpsertTaskFoothold(TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: name,
			InstanceEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
		if err := d.AppendFootholdProbedCIDR(task.ID, name, 1, "10.1.0.7/32"); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "stale-pivot", 1, "degraded", "unstable"); err != nil || !changed {
		t.Fatalf("degrade stale session: changed=%v err=%v", changed, err)
	}
	n, err := d.MarkTaskFootholdsLostExcept(task.ID, []string{"live-pivot"}, "process restart")
	if err != nil || n != 1 {
		t.Fatalf("purge = %d, err=%v", n, err)
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]string{}
	for _, row := range rows {
		state[row.PivotName] = row.State
	}
	if state["live-pivot"] != "active" || state["stale-pivot"] != "lost" {
		t.Fatalf("unexpected states: %+v", state)
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "live-pivot", 1); len(got) != 1 || got[0] != "10.1.0.7/32" {
		t.Fatalf("live session lost its observation: %v", got)
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "stale-pivot", 1); len(got) != 0 {
		t.Fatalf("stale session still contributes observations: %v", got)
	}
}

func TestUpsertTaskFootholdReactivatesSameName(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-reactivate")
	defer d.DeleteTask(task.ID)
	in := TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: "same",
		InternalNICs: []InternalNIC{{CIDR: "10.1.0.7/32", Source: "probed"}},
	}
	if _, err := d.UpsertTaskFoothold(in); err != nil {
		t.Fatal(err)
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "same", 0, "lost", "test"); err != nil || !changed {
		t.Fatalf("revoke legacy session: changed=%v err=%v", changed, err)
	}
	in.State = "active"
	got, err := d.UpsertTaskFoothold(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "active" {
		t.Fatalf("state = %q, want active", got.State)
	}
}

func TestSamePivotNameKeepsSupersededInstance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold-history")
	defer d.DeleteTask(task.ID)
	base := TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: "same",
		State: "active", InstanceEpoch: 1, EntryFingerprint: "old",
	}
	previous, err := d.UpsertTaskFoothold(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AppendFootholdProbedCIDR(task.ID, "same", 1, "10.1.0.7/32"); err != nil {
		t.Fatal(err)
	}
	next := base
	next.InstanceEpoch = 2
	if _, err := d.UpsertTaskFoothold(next); err != nil {
		t.Fatal(err)
	}
	for _, epoch := range []int64{1, 2} {
		if got := verifiedCIDRStrings(t, d, task.ID, "same", epoch); len(got) != 0 {
			t.Fatalf("epoch %d inherited the old observation: %v", epoch, got)
		}
	}
	if err := d.AppendFootholdProbedCIDR(task.ID, "same", 1, "10.1.0.8/32"); err == nil {
		t.Fatal("a completed probe from the previous session was accepted")
	}
	base.ID = previous.ID
	if _, err := d.UpsertTaskFoothold(base); err == nil {
		t.Fatal("a report from the previous session was accepted")
	}
	const currentCIDR = "10.1.0.9/32"
	if err := d.AppendFootholdProbedCIDR(task.ID, "same", 2, currentCIDR); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []struct {
		epoch int64
		state string
	}{{1, "lost"}, {1, "degraded"}, {0, "lost"}} {
		if changed, err := d.UpdateTaskFootholdState(task.ID, "same", stale.epoch, stale.state, "stale event"); err != nil || changed {
			t.Fatalf("stale %s for epoch %d: changed=%v err=%v", stale.state, stale.epoch, changed, err)
		}
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "same", 2); len(got) != 1 || got[0] != currentCIDR {
		t.Fatalf("stale notifications revoked the current session: %v", got)
	}
	rows, err := d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, row := range rows {
		states[row.State]++
	}
	if states["superseded"] != 1 || states["active"] != 1 {
		t.Fatalf("same-name history = %+v rows=%+v", states, rows)
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "same", 2, "expired", "idle timeout"); err != nil || !changed {
		t.Fatalf("expire current session: changed=%v err=%v", changed, err)
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "same", 2, "expired", "idle timeout"); err != nil || changed {
		t.Fatalf("repeat expiration: changed=%v err=%v", changed, err)
	}
	rows, err = d.ListTaskFootholds(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.InstanceEpoch == 2 && (row.State != "expired" || len(row.InternalNICs) != 1 || row.InternalNICs[0].CIDR != currentCIDR) {
			t.Fatalf("expiration did not preserve history: %+v", row)
		}
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "same", 2); len(got) != 0 {
		t.Fatalf("expired session retained verified scope: %v", got)
	}
}

func TestTaskFootholdLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "foothold")
	defer d.DeleteTask(task.ID)

	f, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: "pivot-a",
		InstanceEpoch: 1,
		InternalNICs: []InternalNIC{
			{Iface: "eth0", CIDR: "172.18.0.0/16", IP: "172.18.0.4", Source: "direct"},
		},
		SelfIPs:    []string{"172.18.0.4", "::ffff:172.18.0.4", "172.18.0.4"},
		GatewayIPs: []string{"172.18.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.ID == 0 || f.State != "active" || len(f.InternalNICs) != 1 {
		t.Fatalf("unexpected foothold: %+v", f)
	}
	if len(f.SelfIPs) != 1 || f.SelfIPs[0] != "172.18.0.4" {
		t.Fatalf("self ips not normalized: %+v", f.SelfIPs)
	}
	if len(f.GatewayIPs) != 1 || f.GatewayIPs[0] != "172.18.0.1" {
		t.Fatalf("gateway ips = %+v", f.GatewayIPs)
	}
	f, err = d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "root", PivotName: "pivot-a",
		InternalNICs: []InternalNIC{
			{Iface: "eth0", CIDR: "172.18.0.0/16", IP: "172.18.0.5", Source: "direct"},
			{CIDR: "10.1.0.7/32", Source: "probed"},
			{CIDR: "10.1.0.7/32", Source: "probed"},
		},
		SelfIPs:    []string{"172.18.0.5", "10.1.0.7"},
		GatewayIPs: []string{"172.18.0.1", "10.1.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.InternalNICs) != 2 || f.Privilege != "root" {
		t.Fatalf("merge failed: %+v", f)
	}
	if strings.Join(f.SelfIPs, ",") != "172.18.0.4,172.18.0.5,10.1.0.7" {
		t.Fatalf("self ips merge = %v", f.SelfIPs)
	}
	if strings.Join(f.GatewayIPs, ",") != "172.18.0.1,10.1.0.1" {
		t.Fatalf("gateway ips merge = %v", f.GatewayIPs)
	}
	if f.InternalNICs[0].IP != "172.18.0.5" {
		t.Fatalf("duplicate CIDR kept stale entry: %+v", f.InternalNICs)
	}
	// Old databases can contain inferred subnets and observations without provenance.
	if _, err := d.Exec(`UPDATE task_footholds SET internal_nics = internal_nics || $1::jsonb WHERE id=$2`,
		`[{"cidr":"10.1.0.0/16","source":"probed"},{"cidr":"10.1.0.8/32"}]`, f.ID); err != nil {
		t.Fatal(err)
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "pivot-a", 1); len(got) != 0 {
		t.Fatalf("unverified observations contributed to authorization: %v", got)
	}

	for _, nic := range []InternalNIC{
		{CIDR: "0.0.0.0/0", Source: "direct"},
		{CIDR: "::/0", Source: "probed"},
		{CIDR: "10.1.0.0/16", Source: "probed"},
		{CIDR: "not-a-cidr", Source: "direct"},
		{CIDR: "10.9.0.0/16", Source: "route"},
	} {
		if _, err := d.UpsertTaskFoothold(TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "pivot-a",
			InternalNICs: []InternalNIC{nic},
		}); err == nil {
			t.Fatalf("accepted invalid internal nic %+v", nic)
		}
	}
	for _, bad := range []string{"not-an-ip", "10.1.0.300"} {
		if _, err := d.UpsertTaskFoothold(TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "pivot-a",
			SelfIPs: []string{bad},
		}); err == nil {
			t.Fatalf("accepted invalid self ip %q", bad)
		}
		if _, err := d.UpsertTaskFoothold(TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", PivotName: "pivot-a",
			GatewayIPs: []string{bad},
		}); err == nil {
			t.Fatalf("accepted invalid gateway ip %q", bad)
		}
	}

	if err := d.AppendFootholdProbedCIDR(task.ID, "pivot-a", 1, "192.168.50.0/24"); err == nil {
		t.Fatal("accepted a subnet as one observed host")
	}

	if err := d.AppendFootholdProbedCIDR(task.ID, "pivot-a", 1, "192.168.50.7/32"); err != nil {
		t.Fatal(err)
	}
	if err := d.AppendFootholdProbedCIDR(task.ID, "pivot-a", 1, "192.168.50.7/32"); err != nil {
		t.Fatal(err)
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "pivot-a", 1); len(got) != 1 || got[0] != "192.168.50.7/32" {
		t.Fatalf("expected a single verified observation, got %v", got)
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "pivot-a", 1, "degraded", "unstable"); err != nil || !changed {
		t.Fatalf("degrade current session: changed=%v err=%v", changed, err)
	}
	if got := verifiedCIDRStrings(t, d, task.ID, "pivot-a", 1); len(got) != 0 {
		t.Fatalf("degraded foothold still contributes cidrs: %v", got)
	}
	if _, err := d.UpdateTaskFootholdState(task.ID, "pivot-a", 1, "bogus", ""); err == nil {
		t.Fatal("accepted unknown foothold state")
	}
	if changed, err := d.UpdateTaskFootholdState(task.ID, "missing", 1, "active", ""); err != nil || changed {
		t.Fatalf("missing session: changed=%v err=%v", changed, err)
	}
	if err := d.AppendFootholdProbedCIDR(task.ID, "missing", 1, "192.168.1.8/32"); err == nil {
		t.Fatal("appended a cidr to a missing foothold")
	}

	list, err := d.ListTaskFootholds(task.ID)
	if err != nil || len(list) != 1 || list[0].HealthNote != "unstable" ||
		list[0].LastVerifiedAt == nil || f.LastVerifiedAt == nil || !list[0].LastVerifiedAt.Equal(*f.LastVerifiedAt) {
		t.Fatalf("list = %+v, %v", list, err)
	}
}

func TestTaskCredentialLedgerAndBreaker(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, assetID := newFootholdCredentialTestTask(t, d, "credential")
	defer d.DeleteTask(task.ID)

	secret := []byte("ciphertext-unique-0001")
	cred, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "user", Kind: "password", Username: "alice",
		SecretCipher: secret, SecretHint: "a***", Endpoint: "10.0.0.5:22", Protocol: "ssh",
		SourceAssetID: &assetID, SourceFactID: new(int64(11)), SourceActivityID: new(int64(12)),
		SecretHash: "hash-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cred.ID == 0 || cred.Health != "unknown" || cred.FailCount != 0 || cred.CooldownUntil != nil {
		t.Fatalf("unexpected credential: %+v", cred)
	}
	got, err := d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got == nil || string(got.SecretCipher) != string(secret) {
		t.Fatalf("get credential = %+v, %v", got, err)
	}
	list, err := d.ListTaskCredentials(task.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list credentials = %+v, %v", list, err)
	}
	if len(list[0].SecretCipher) != 0 || list[0].SecretHash != "" {
		t.Fatalf("metadata projection leaked secret material: %+v", list[0])
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret_cipher") ||
		strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(secret)) {
		t.Fatalf("credential JSON leaked ciphertext: %s", encoded)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	if allowed, reason, err := d.CheckCredentialBreaker(task.ID, cred.ID, now); err != nil || !allowed {
		t.Fatalf("initial breaker = %v %q %v", allowed, reason, err)
	}
	if err := d.RecordCredentialResult(task.ID, cred.ID, "auth_failed", now); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.FailCount != 1 || got.Health != "unknown" || got.CooldownUntil != nil {
		t.Fatalf("first failure state = %+v, %v", got, err)
	}
	if allowed, _, err := d.CheckCredentialBreaker(task.ID, cred.ID, now.Add(time.Minute)); err != nil || !allowed {
		t.Fatalf("breaker opened after one failure: %v %v", allowed, err)
	}
	if err := d.RecordCredentialResult(task.ID, cred.ID, "auth_failed", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.FailCount != 2 || got.Health != "failed" || got.CooldownUntil == nil {
		t.Fatalf("second failure state = %+v, %v", got, err)
	}
	if delta := got.CooldownUntil.Sub(now.Add(time.Minute)); delta < 29*time.Minute || delta > 31*time.Minute {
		t.Fatalf("cooldown delta = %s", delta)
	}
	if allowed, reason, err := d.CheckCredentialBreaker(task.ID, cred.ID, now.Add(2*time.Minute)); err != nil || allowed || reason == "" {
		t.Fatalf("breaker did not refuse: %v %q %v", allowed, reason, err)
	}

	same, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "user", Kind: "password", Username: "alice",
		SecretCipher: secret, SecretHint: "a***", Endpoint: "10.0.0.5:22", Protocol: "ssh",
		SourceAssetID: &assetID, SecretHash: "hash-1",
	})
	if err != nil || same.Health != "failed" || same.FailCount != 2 || same.CooldownUntil == nil {
		t.Fatalf("same hash reset breaker: %+v, %v", same, err)
	}

	changed, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "user", Kind: "password", Username: "alice",
		SecretCipher: []byte("ciphertext-unique-0002"), SecretHint: "b***", Endpoint: "10.0.0.5:22",
		Protocol: "ssh", SourceAssetID: &assetID, SecretHash: "hash-2",
	})
	if err != nil || changed.Health != "unknown" || changed.FailCount != 0 ||
		changed.CooldownUntil != nil || changed.LastVerifiedAt != nil {
		t.Fatalf("changed hash did not reset breaker: %+v, %v", changed, err)
	}
	if allowed, _, err := d.CheckCredentialBreaker(task.ID, cred.ID, now.Add(2*time.Minute)); err != nil || !allowed {
		t.Fatalf("breaker stayed closed after secret change: %v %v", allowed, err)
	}

	if err := d.RecordCredentialResult(task.ID, cred.ID, "ok", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.Health != "ok" || got.FailCount != 0 || got.LastVerifiedAt == nil {
		t.Fatalf("success state = %+v, %v", got, err)
	}
	if err := d.RecordCredentialResult(task.ID, cred.ID, "locked", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.Health != "locked" || got.CooldownUntil != nil {
		t.Fatalf("locked state = %+v, %v", got, err)
	}
	if allowed, reason, err := d.CheckCredentialBreaker(task.ID, cred.ID, now.Add(48*time.Hour)); err != nil || allowed || reason == "" {
		t.Fatalf("locked credential allowed: %v %q %v", allowed, reason, err)
	}
	if err := d.RecordCredentialResult(task.ID, cred.ID, "auth_failed", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.Health != "locked" {
		t.Fatalf("lock was cleared by failure: %+v, %v", got, err)
	}
	if err := d.RecordCredentialResult(task.ID, cred.ID, "ok", now.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTaskCredential(task.ID, cred.ID)
	if err != nil || got.Health != "locked" || got.LastVerifiedAt == nil || !got.LastVerifiedAt.Equal(now.Add(3*time.Minute)) {
		t.Fatalf("late success changed lock or verification time: %+v, %v", got, err)
	}
	if allowed, _, err := d.CheckCredentialBreaker(task.ID, cred.ID, now.Add(48*time.Hour)); err != nil || allowed {
		t.Fatalf("breaker after late success: allowed=%t err=%v", allowed, err)
	}
}

func TestVerifyCredentialInSourceText(t *testing.T) {
	if !VerifyCredentialInSourceText("password=hunter2", "hunter2") {
		t.Fatal("raw value not found")
	}
	if !VerifyCredentialInSourceText("token=p%40ssw0rd", "p@ssw0rd") {
		t.Fatal("url-decoded source not matched")
	}
	if !VerifyCredentialInSourceText(`{"secret":"p\"ass"}`, `p"ass`) {
		t.Fatal("json nested string not matched")
	}
	if !VerifyCredentialInSourceText(`{"secret":"alpha-9"}`, "alpha-9") {
		t.Fatal("json string value not matched")
	}
	if VerifyCredentialInSourceText("password=hunter2", "hunter2", "missing") {
		t.Fatal("matched when one value was absent")
	}
	if VerifyCredentialInSourceText("anything", "") {
		t.Fatal("empty secret matched")
	}
	if VerifyCredentialInSourceText("anything") {
		t.Fatal("no values matched")
	}
}

func TestFootholdCredentialArchiveRestore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"current", "legacy", "legacy-columns", "legacy-orphan", "shared", "foreign-ledger"} {
		legacy := name == "legacy"
		legacyColumns := name == "legacy-columns"
		foreign := name == "foreign-ledger"
		orphan := name == "legacy-orphan"
		shared := name == "shared"
		t.Run(name, func(t *testing.T) {
			task, assetID := newFootholdCredentialTestTask(t, d, "archive-"+name)
			defer func() {
				_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
				_ = d.DeleteTask(task.ID)
			}()
			foothold, err := d.UpsertTaskFoothold(TaskFoothold{
				TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user", PivotName: "pivot-a",
				InternalNICs: []InternalNIC{{CIDR: "172.20.0.0/16", Source: "direct"}},
				SelfIPs:      []string{"172.20.0.5"},
				GatewayIPs:   []string{"172.20.0.1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			const savedIP = "10.20.0.5"
			savedZone := fmt.Sprintf("task:%d:via:fh:%d", task.ID, foothold.ID)
			savedAssetID, err := d.Assets().UpsertIP(UpsertIPReq{
				IP: savedIP, TaskID: task.ID, NetworkZone: savedZone,
				ViaAssetID: assetID, ViaFootholdID: foothold.ID,
			})
			if err != nil {
				t.Fatal(err)
			}
			if shared {
				other, err := d.CreateTask("shared-archive-asset", "fixture", nil, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer d.DeleteTask(other.ID)
				if _, err := d.Assets().AttachAssetsToTask(other.ID, []int64{savedAssetID}, "shared inventory"); err != nil {
					t.Fatal(err)
				}
			}
			secret := []byte("archive-cipher-" + name)
			cred, err := d.UpsertTaskCredential(TaskCredential{
				TaskID: task.ID, Role: "user", Kind: "password", Username: "alice",
				SecretCipher: secret, Endpoint: "172.20.0.5:22", Protocol: "ssh",
				SourceAssetID: &assetID, SecretHash: "hash-" + name,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			job, err := d.QueueTaskArchive(task.ID, testArchiveLabels)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if rawRowCount(snapshot.Tables["task_footholds"]) != 1 ||
				rawRowCount(snapshot.Tables["task_credentials"]) != 1 ||
				snapshot.DataCounts["task_footholds"] != 1 || snapshot.DataCounts["task_credentials"] != 1 {
				t.Fatalf("snapshot missing ledger rows: counts=%v", snapshot.DataCounts)
			}
			if legacy || orphan {
				delete(snapshot.Tables, "task_footholds")
				delete(snapshot.Tables, "task_credentials")
				delete(snapshot.Tables, "credential_attempts")
				delete(snapshot.Tables, "credential_attempt_reservations")
				delete(snapshot.DataCounts, "task_footholds")
				delete(snapshot.DataCounts, "task_credentials")
				delete(snapshot.DataCounts, "credential_attempts")
				delete(snapshot.DataCounts, "credential_attempt_reservations")
			}
			if orphan {
				other, otherAssetID := newFootholdCredentialTestTask(t, d, "unrelated-archive-ledger")
				defer d.DeleteTask(other.ID)
				otherFoothold, err := d.UpsertTaskFoothold(TaskFoothold{
					TaskID: other.ID, AssetID: otherAssetID, Kind: "ssh", PivotName: "unrelated",
				})
				if err != nil {
					t.Fatal(err)
				}
				rows, err := decodeArchiveRows(snapshot.Tables["assets"])
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					if row["ip"] == savedIP {
						row["via_foothold_id"] = otherFoothold.ID
					}
				}
				snapshot.Tables["assets"], err = json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
			}
			if foreign {
				other, _ := newFootholdCredentialTestTask(t, d, "foreign-archive-owner")
				defer d.DeleteTask(other.ID)
				rows, err := decodeArchiveRows(snapshot.Tables["task_footholds"])
				if err != nil {
					t.Fatal(err)
				}
				rows[0]["task_id"] = other.ID
				snapshot.Tables["task_footholds"], err = json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
			}
			if legacyColumns {
				rows, err := decodeArchiveRows(snapshot.Tables["task_footholds"])
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					delete(row, "self_ips")
					delete(row, "gateway_ips")
				}
				snapshot.Tables["task_footholds"], err = json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
			}
			if legacy || legacyColumns {
				rows, err := decodeArchiveRows(snapshot.Tables["assets"])
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					delete(row, "via_foothold_id")
				}
				snapshot.Tables["assets"], err = json.Marshal(rows)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := d.CompleteTaskArchive(job.ID, snapshot, "ledger-test.tar.zst", "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			if _, err := d.QueueTaskArchiveRestore(job.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			warnings, err := d.RestoreTaskArchive(job.ID, snapshot, 0)
			if foreign {
				if err == nil {
					t.Fatal("archive restored a ledger row into an unrelated task")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			footholds, err := d.ListTaskFootholds(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := d.ListTaskCredentials(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if legacy || orphan {
				if len(footholds) != 0 || len(credentials) != 0 {
					t.Fatalf("legacy archive fabricated ledger rows: %+v %+v", footholds, credentials)
				}
				var restoredVia *int64
				var restoredZone string
				if err := d.QueryRow(`SELECT via_foothold_id, network_zone FROM assets
WHERE type='ip' AND ip=$1 AND network_zone=$2`, savedIP, savedZone).Scan(&restoredVia, &restoredZone); err != nil {
					t.Fatalf("legacy archive lost saved asset: %v", err)
				}
				if restoredZone != savedZone || restoredVia != nil {
					t.Fatalf("legacy archive claimed a removed reference: zone=%q via_foothold_id=%v", restoredZone, restoredVia)
				}
				if orphan && len(warnings) == 0 {
					t.Fatal("an archive reference to an unrelated live row did not produce a warning")
				}
				return
			}
			if len(footholds) != 1 || footholds[0].PivotName != "pivot-a" {
				t.Fatalf("restored footholds = %+v", footholds)
			}
			if legacyColumns {
				if len(footholds[0].SelfIPs) != 0 || len(footholds[0].GatewayIPs) != 0 {
					t.Fatalf("legacy archive fabricated ip lists: %+v", footholds[0])
				}
			} else if strings.Join(footholds[0].SelfIPs, ",") != "172.20.0.5" ||
				strings.Join(footholds[0].GatewayIPs, ",") != "172.20.0.1" {
				t.Fatalf("restored foothold ips = %+v", footholds[0])
			}
			var restoredVia *int64
			var restoredZone string
			if err := d.QueryRow(`SELECT via_foothold_id, network_zone FROM assets
WHERE type='ip' AND ip=$1 AND network_zone=$2`, savedIP, savedZone).Scan(&restoredVia, &restoredZone); err != nil {
				t.Fatalf("restored saved asset missing: %v", err)
			}
			if restoredZone != savedZone {
				t.Fatalf("restored saved asset zone = %q, want %q", restoredZone, savedZone)
			}
			if shared {
				var actualID int64
				if err := d.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1 AND network_zone=$2`, savedIP, savedZone).Scan(&actualID); err != nil || actualID != savedAssetID {
					t.Fatalf("shared asset was replaced: id=%d, err=%v", actualID, err)
				}
			}
			if legacyColumns {
				if restoredVia != nil {
					t.Fatalf("legacy archive claimed removed reference: %v", *restoredVia)
				}
			} else if restoredVia == nil || *restoredVia != foothold.ID {
				t.Fatalf("restored saved asset via_foothold_id = %v, want %d", restoredVia, foothold.ID)
			}
			var footAsset int
			if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, footholds[0].AssetID).Scan(&footAsset); err != nil || footAsset != 1 {
				t.Fatalf("restored foothold asset %d = %d, %v", footholds[0].AssetID, footAsset, err)
			}
			if len(credentials) != 1 {
				t.Fatalf("restored credentials = %+v", credentials)
			}
			restored, err := d.GetTaskCredential(task.ID, credentials[0].ID)
			if err != nil || restored == nil || string(restored.SecretCipher) != string(secret) {
				t.Fatalf("restored credential = %+v, %v", restored, err)
			}
			if restored.ID != cred.ID || restored.SourceAssetID == nil {
				t.Fatalf("restored credential identity = %+v", restored)
			}
			var credAsset int
			if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, *restored.SourceAssetID).Scan(&credAsset); err != nil || credAsset != 1 {
				t.Fatalf("restored credential asset %d = %d, %v", *restored.SourceAssetID, credAsset, err)
			}
		})
	}
}
