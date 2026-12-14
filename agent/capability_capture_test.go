package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRegisterControlPointRecordsHeldCapability(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capability capture direct", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	host := fmt.Sprintf("10.78.%d.5", task.ID%200)
	cp := controlPoint{
		Kind: "ssh", Host: host, Port: 22, Service: "ssh", Username: "bob",
		Fingerprint: sshEntryFingerprint("bob", host, 22), Note: "SSH 认证成功",
	}
	reg, err := ts.registerControlPoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	if reg.CapabilityError != "" || reg.CapabilityID <= 0 {
		t.Fatalf("capability receipt = %+v", reg)
	}
	subject := "bob@" + host
	instance := fmt.Sprintf("foothold:%d", reg.FootholdID)
	entry, err := d.GetCapabilityEntry(task.ID, "ssh_shell", subject, reg.NetworkZone, db.CapabilityChannelDirect, instance)
	if err != nil {
		t.Fatal(err)
	}
	if entry == nil {
		t.Fatalf("missing ssh_shell capability for %s", subject)
	}
	if entry.Status != db.CapabilityHeld || len(entry.EvidenceRefs) == 0 ||
		!strings.Contains(entry.EvidenceRefs[0], "task_footholds:") {
		t.Fatalf("capability = %+v", entry)
	}
	if entry.LastVerifiedAt == nil {
		t.Fatal("held capability has no verification time")
	}
	verifiedAt := *entry.LastVerifiedAt

	// Repeating the same access must reuse the held row and must not refresh the
	// verification time: repeated use is not a new capability acquisition.
	again, err := ts.registerControlPoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	if again.CapabilityID != reg.CapabilityID {
		t.Fatalf("capability id changed on repeat: %d -> %d", reg.CapabilityID, again.CapabilityID)
	}
	entry, err = d.GetCapabilityEntry(task.ID, "ssh_shell", subject, reg.NetworkZone, db.CapabilityChannelDirect, instance)
	if err != nil || entry == nil {
		t.Fatalf("capability after repeat = %+v err=%v", entry, err)
	}
	if !entry.LastVerifiedAt.Equal(verifiedAt) {
		t.Fatalf("repeat refreshed last_verified_at: %v -> %v", verifiedAt, *entry.LastVerifiedAt)
	}
}

func TestRegisterControlPointViaPivotRecordsProvenance(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capability capture pivot", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	parentHost := fmt.Sprintf("10.79.%d.5", task.ID%200)
	parentAsset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: parentHost, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: task.ID, AssetID: parentAsset, Kind: "ssh", PivotName: "jump",
		State: "active", InstanceEpoch: 700,
	}); err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "svc", Kind: "password", Username: "deploy",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: parentHost,
		Protocol: "ssh", SourceAssetID: &parentAsset, Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	internalHost := fmt.Sprintf("10.90.%d.20", task.ID%200)
	reg, err := ts.registerControlPoint(controlPoint{
		Kind: "ssh", Host: internalHost, Port: 22, Service: "ssh", Username: "deploy",
		Privilege: "root", Pivot: "jump", PivotEpoch: 700, CredentialID: credential.ID,
		Fingerprint: sshEntryFingerprint("deploy", internalHost, 22), Note: "经跳板 SSH 认证成功",
	})
	if err != nil {
		t.Fatal(err)
	}
	if reg.NetworkZone == "" || reg.CapabilityID <= 0 {
		t.Fatalf("registration = %+v", reg)
	}
	entry, err := d.GetCapabilityEntry(task.ID, "ssh_shell", "deploy@"+internalHost,
		reg.NetworkZone, "pivot:jump", fmt.Sprintf("foothold:%d", reg.FootholdID))
	if err != nil || entry == nil {
		t.Fatalf("capability = %+v err=%v", entry, err)
	}
	if entry.Privilege != "root" {
		t.Fatalf("privilege = %q", entry.Privilege)
	}
	preconditions := strings.Join(entry.Preconditions, ",")
	if !strings.Contains(preconditions, "channel:jump") ||
		!strings.Contains(preconditions, fmt.Sprintf("credential:%d", credential.ID)) {
		t.Fatalf("preconditions = %v", entry.Preconditions)
	}
	path, err := d.CapabilityPath(task.ID, "deploy@"+internalHost, "ssh_shell", 20, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(path.Held) != 1 {
		t.Fatalf("path held = %+v", path.Held)
	}
	if path.Held[0].Transport.Channel != "pivot:jump" ||
		path.Held[0].Transport.State != db.CapabilityTransportAvailable {
		t.Fatalf("transport = %+v", path.Held[0].Transport)
	}
	if path.Held[0].Readiness != db.CapabilityReadinessReady {
		t.Fatalf("readiness = %s (%s)", path.Held[0].Readiness, path.Held[0].ReadinessReason)
	}
}

func TestHTTPSessionCapabilityIsRecorded(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capability capture web", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newControlTestToolSet(t, d, task.ID)

	channel, err := d.UpsertTaskChannel(db.TaskChannel{
		TaskID: task.ID, Kind: "account", Name: "portal-admin", State: "verified",
		Location: "portal.example", Capabilities: []string{"http_cookie"}, CleanupRequired: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	entry, created, err := ts.httpSessionCapability("portal.example", "admin", "", "task:1:direct", 0, channel.ID)
	if err != nil || !created || entry.ID <= 0 {
		t.Fatalf("http capability = %+v created=%v err=%v", entry, created, err)
	}
	stored, err := d.GetCapabilityEntry(task.ID, "web_session", "admin@portal.example",
		"task:1:direct", db.CapabilityChannelDirect, fmt.Sprintf("channel:%d", channel.ID))
	if err != nil || stored == nil {
		t.Fatalf("stored web capability = %+v err=%v", stored, err)
	}
	if len(stored.EvidenceRefs) != 1 || !strings.HasPrefix(stored.EvidenceRefs[0], "task_channels:") {
		t.Fatalf("evidence refs = %v", stored.EvidenceRefs)
	}
	_, created, err = ts.httpSessionCapability("portal.example", "admin", "", "task:1:direct", 0, channel.ID)
	if err != nil || created {
		t.Fatalf("repeat created a new capability: created=%v err=%v", created, err)
	}
}
