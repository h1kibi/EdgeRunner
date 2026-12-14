package db

import (
	"fmt"
	"strings"
	"testing"
)

func attackPathNodeByID(graph *AttackPathGraph) map[string]AttackPathNode {
	out := make(map[string]AttackPathNode, len(graph.Nodes))
	for _, node := range graph.Nodes {
		out[node.ID] = node
	}
	return out
}

func attackPathHasEdge(graph *AttackPathGraph, from, to, relation string) *AttackPathEdge {
	for i := range graph.Edges {
		edge := &graph.Edges[i]
		if edge.From == from && edge.To == to && edge.Relation == relation {
			return edge
		}
	}
	return nil
}

func requireAttackPathNode(t *testing.T, nodes map[string]AttackPathNode, id, kind string) AttackPathNode {
	t.Helper()
	node, ok := nodes[id]
	if !ok {
		t.Fatalf("missing node %s", id)
	}
	if node.Kind != kind {
		t.Fatalf("node %s kind=%q want %q", id, node.Kind, kind)
	}
	if node.EvidenceRefs == nil {
		t.Fatalf("node %s has nil evidence_refs", id)
	}
	return node
}

func TestAttackPathGraphBuildsFromPersistedControlPlane(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("attack-path-graph", "exercise the control plane", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	entryIP := fmt.Sprintf("10.70.%d.10", task.ID%200)
	internalIP := fmt.Sprintf("10.71.%d.20", task.ID%200)
	entryID, err := assets.UpsertIP(UpsertIPReq{IP: entryIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	foothold, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: entryID, Kind: "ssh", Privilege: "root", PivotName: "ap-pivot",
	})
	if err != nil {
		t.Fatal(err)
	}
	internalID, err := assets.UpsertIP(UpsertIPReq{
		IP: internalIP, TaskID: task.ID, ViaAssetID: entryID, ViaFootholdID: foothold.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: entryIP,
		Protocol: "ssh", SourceAssetID: &entryID, Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RecordCredentialAttempt(task.ID, credential.ID, internalIP, 22, "ssh", AttemptOK, ""); err != nil {
		t.Fatal(err)
	}
	channel, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "ap-pivot", State: "verified", Location: internalIP,
	})
	if err != nil {
		t.Fatal(err)
	}
	var zone string
	if err := d.QueryRow(`SELECT network_zone FROM assets WHERE id=$1`, internalID).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	capability, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_exec", Subject: internalIP, Privilege: "root",
		TrustZone: zone, Status: CapabilityHeld, EvidenceRefs: []string{"credential_attempt:fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "sqli", "SQL injection", "high",
		"constructed query", "payload and response", "worker-fixture", []int64{internalID})
	if err != nil {
		t.Fatal(err)
	}

	graph, err := d.AttackPath(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	nodes := attackPathNodeByID(graph)
	entryNodeID := attackPathNodeID(AttackPathKindAsset, entryID)
	internalNodeID := attackPathNodeID(AttackPathKindAsset, internalID)
	footholdNodeID := attackPathNodeID(AttackPathKindFoothold, foothold.ID)
	credentialNodeID := attackPathNodeID(AttackPathKindCredential, credential.ID)
	channelNodeID := attackPathNodeID(AttackPathKindChannel, channel.ID)
	capabilityNodeID := attackPathNodeID(AttackPathKindCapability, capability.ID)
	findingNodeID := attackPathNodeID(AttackPathKindFinding, findingID)

	requireAttackPathNode(t, nodes, entryNodeID, AttackPathKindAsset)
	internalNode := requireAttackPathNode(t, nodes, internalNodeID, AttackPathKindAsset)
	requireAttackPathNode(t, nodes, footholdNodeID, AttackPathKindFoothold)
	requireAttackPathNode(t, nodes, credentialNodeID, AttackPathKindCredential)
	requireAttackPathNode(t, nodes, channelNodeID, AttackPathKindChannel)
	requireAttackPathNode(t, nodes, capabilityNodeID, AttackPathKindCapability)
	requireAttackPathNode(t, nodes, findingNodeID, AttackPathKindFinding)
	if internalNode.TrustZone == "" {
		t.Fatal("internal asset lost its network zone")
	}

	checks := []struct {
		from, to, relation string
		assertion          string
	}{
		{internalNodeID, footholdNodeID, AttackPathRelationReachableVia, AttackPathAssertionObserved},
		{internalNodeID, credentialNodeID, AttackPathRelationAuthenticatedAs, AttackPathAssertionVerified},
		{credentialNodeID, entryNodeID, AttackPathRelationReachableVia, AttackPathAssertionObserved},
		// The foothold and channel only share a pivot name.
		{footholdNodeID, channelNodeID, AttackPathRelationHasChannel, AttackPathAssertionInferred},
		{internalNodeID, channelNodeID, AttackPathRelationHasChannel, AttackPathAssertionInferred},
		// The capability subject is a host string, so the relation is a name match.
		{capabilityNodeID, internalNodeID, AttackPathRelationGrantsPrivilege, AttackPathAssertionInferred},
		{internalNodeID, findingNodeID, AttackPathRelationAffectedBy, AttackPathAssertionObserved},
	}
	for _, check := range checks {
		edge := attackPathHasEdge(graph, check.from, check.to, check.relation)
		if edge == nil {
			t.Fatalf("missing edge %s -[%s]-> %s", check.from, check.relation, check.to)
		}
		if edge.Evidence == "" || edge.Confidence <= 0 {
			t.Fatalf("edge %s -[%s]-> %s lacks evidence/confidence: %+v", check.from, check.relation, check.to, edge)
		}
		if edge.Assertion != check.assertion {
			t.Fatalf("edge %s -[%s]-> %s assertion=%q want %q", check.from, check.relation, check.to, edge.Assertion, check.assertion)
		}
	}
	if edge := attackPathHasEdge(graph, footholdNodeID, channelNodeID, AttackPathRelationHasChannel); edge.Confidence >= 1 {
		t.Fatalf("inferred edge must not claim full confidence: %+v", edge)
	}
	// A capability whose subject names the persisted capability node is a direct
	// reference and is observed rather than inferred.
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "db_read", Subject: capabilityNodeID, Privilege: "admin",
		TrustZone: zone, Status: CapabilityHeld, EvidenceRefs: []string{"activity:2"},
	}); err != nil {
		t.Fatal(err)
	}
	graph, err = d.AttackPath(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var direct *AttackPathEdge
	for i := range graph.Edges {
		edge := &graph.Edges[i]
		if strings.HasPrefix(edge.From, AttackPathKindCapability+":") && edge.To == capabilityNodeID &&
			edge.Relation == AttackPathRelationGrantsPrivilege {
			direct = edge
			break
		}
	}
	if direct == nil || direct.Assertion != AttackPathAssertionObserved {
		t.Fatalf("direct node-id subject must be observed: %+v", direct)
	}
}

func TestAttackPathEmptyTaskIsEmpty(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("attack-path-empty", "no control plane rows yet", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	graph, err := d.AttackPath(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 0 || len(graph.Edges) != 0 {
		t.Fatalf("empty task returned %d nodes / %d edges", len(graph.Nodes), len(graph.Edges))
	}
}

func TestAttackPathUnknownTaskIsEmpty(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	graph, err := d.AttackPath(999999999)
	if err != nil {
		t.Fatal(err)
	}
	if len(graph.Nodes) != 0 || len(graph.Edges) != 0 {
		t.Fatalf("unknown task returned %d nodes / %d edges", len(graph.Nodes), len(graph.Edges))
	}
	if graph.Nodes == nil || graph.Edges == nil {
		t.Fatalf("empty graph must encode as [] not null: %+v", graph)
	}
}

func TestAttackPathCapabilityPreconditionsAndProvenance(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("attack-path-capability-provenance", "precondition edges", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = assets.DeleteByTaskID(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	entryIP := fmt.Sprintf("10.72.%d.10", task.ID%200)
	internalIP := fmt.Sprintf("10.72.%d.20", task.ID%200)
	entryID, err := assets.UpsertIP(UpsertIPReq{IP: entryIP, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	foothold, err := d.UpsertTaskFoothold(TaskFoothold{
		TaskID: task.ID, AssetID: entryID, Kind: "ssh", Privilege: "root", PivotName: "prov-pivot",
		InstanceEpoch: 4242, State: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertIP(UpsertIPReq{
		IP: internalIP, TaskID: task.ID, ViaAssetID: entryID, ViaFootholdID: foothold.ID,
	}); err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "admin", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: entryIP,
		Protocol: "ssh", SourceAssetID: &entryID, Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	pivotChannel, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "prov-pivot", State: "verified", Location: internalIP,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A listener with the same name must not be linked as the capability
	// transport: only the capability's pivot:<name> form is a transport ref.
	listener, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "listener", Name: "prov-pivot", State: "active", Location: "0.0.0.0:4444",
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := "svc@" + internalIP
	base, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "ssh_shell", Subject: subject, Privilege: "root",
		Status: CapabilityHeld, Channel: "pivot:prov-pivot",
		Instance:      fmt.Sprintf("foothold:%d", foothold.ID),
		Preconditions: []string{fmt.Sprintf("credential:%d", credential.ID), "channel:prov-pivot"},
		EvidenceRefs:  []string{fmt.Sprintf("task_footholds:%d", foothold.ID)},
	})
	if err != nil {
		t.Fatal(err)
	}
	exact, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "domain_user", Subject: internalIP, Privilege: "admin",
		Status: CapabilityHeld, Channel: "pivot:prov-pivot",
		Preconditions: []string{"capability:ssh_shell@" + subject},
		EvidenceRefs:  []string{"activity:exact"},
	})
	if err != nil {
		t.Fatal(err)
	}
	nameOnly, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "data_export", Subject: internalIP, Privilege: "user",
		Status: CapabilityHeld, Channel: "direct",
		Preconditions: []string{"capability:ssh_shell"},
		EvidenceRefs:  []string{"activity:name-only"},
	})
	if err != nil {
		t.Fatal(err)
	}

	graph, err := d.AttackPath(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	nodes := attackPathNodeByID(graph)
	baseID := attackPathNodeID(AttackPathKindCapability, base.ID)
	exactID := attackPathNodeID(AttackPathKindCapability, exact.ID)
	nameOnlyID := attackPathNodeID(AttackPathKindCapability, nameOnly.ID)
	credentialID := attackPathNodeID(AttackPathKindCredential, credential.ID)
	footholdID := attackPathNodeID(AttackPathKindFoothold, foothold.ID)
	pivotID := attackPathNodeID(AttackPathKindChannel, pivotChannel.ID)
	listenerID := attackPathNodeID(AttackPathKindChannel, listener.ID)

	baseNode := requireAttackPathNode(t, nodes, baseID, AttackPathKindCapability)
	if baseNode.Instance != fmt.Sprintf("foothold:%d", foothold.ID) || baseNode.LastVerifiedAt == nil {
		t.Fatalf("capability node lost provenance: %+v", baseNode)
	}
	if nodes[footholdID].Instance != "epoch:4242" {
		t.Fatalf("foothold instance = %q", nodes[footholdID].Instance)
	}

	checks := []struct {
		from, to, relation string
		assertion          string
	}{
		{baseID, pivotID, AttackPathRelationViaChannel, AttackPathAssertionObserved},
		{baseID, footholdID, AttackPathRelationViaInstance, AttackPathAssertionObserved},
		{baseID, credentialID, AttackPathRelationRequires, AttackPathAssertionObserved},
		{baseID, pivotID, AttackPathRelationRequires, AttackPathAssertionInferred},
		{exactID, baseID, AttackPathRelationRequires, AttackPathAssertionObserved},
		{nameOnlyID, baseID, AttackPathRelationRequires, AttackPathAssertionInferred},
	}
	for _, check := range checks {
		edge := attackPathHasEdge(graph, check.from, check.to, check.relation)
		if edge == nil {
			t.Fatalf("missing edge %s -[%s]-> %s", check.from, check.relation, check.to)
		}
		if edge.Assertion != check.assertion {
			t.Fatalf("edge %s -[%s]-> %s assertion=%q want %q", check.from, check.relation, check.to,
				edge.Assertion, check.assertion)
		}
		if edge.Evidence == "" {
			t.Fatalf("edge %s -[%s]-> %s lacks evidence", check.from, check.relation, check.to)
		}
	}
	if edge := attackPathHasEdge(graph, baseID, listenerID, AttackPathRelationViaChannel); edge != nil {
		t.Fatalf("listener with the same name was linked as the capability transport: %+v", edge)
	}
}
