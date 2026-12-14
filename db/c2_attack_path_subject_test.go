package db

import (
	"fmt"
	"testing"
)

// Control-plane capability subjects are username@host while assets are indexed
// by host. An exact subject key miss must still resolve the host to produce the
// grants_privilege edge; the edge stays a name match (inferred).
func TestAttackPathUsernameAtHostGrantsAsset(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("attack-path-user-at-host", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	host := fmt.Sprintf("10.98.%d.10", task.ID%200)
	assetID, err := assets.UpsertIP(UpsertIPReq{IP: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	capability, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: "alice@" + host,
		Privilege: "user", Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := d.AttackPath(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	capabilityNodeID := attackPathNodeID(AttackPathKindCapability, capability.ID)
	assetNodeID := attackPathNodeID(AttackPathKindAsset, assetID)
	edge := attackPathHasEdge(graph, capabilityNodeID, assetNodeID, AttackPathRelationGrantsPrivilege)
	if edge == nil {
		t.Fatalf("username@host capability did not grant its host asset: %+v", graph.Edges)
	}
	if edge.Assertion != AttackPathAssertionInferred {
		t.Fatalf("host-part grant assertion = %q, want inferred", edge.Assertion)
	}
	if edge.Evidence == "" {
		t.Fatal("host-part grant lacks evidence")
	}
}
