package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

func attackPathEdgeExists(graph *pgdb.AttackPathGraph, from, to, relation string) bool {
	for _, edge := range graph.Edges {
		if edge.From == from && edge.To == to && edge.Relation == relation {
			return true
		}
	}
	return false
}

func TestAttackPathEndpointReturnsTaskGraph(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("attack-path-api", "exercise the endpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Assets().DeleteByTaskID(taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	entryIP := fmt.Sprintf("10.80.%d.10", taskID%200)
	internalIP := fmt.Sprintf("10.81.%d.20", taskID%200)
	entryID, err := m.pg.Assets().UpsertIP(pgdb.UpsertIPReq{IP: entryIP, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	foothold, err := m.pg.UpsertTaskFoothold(pgdb.TaskFoothold{
		TaskID: taskID, AssetID: entryID, Kind: "ssh", Privilege: "root", PivotName: "api-pivot",
	})
	if err != nil {
		t.Fatal(err)
	}
	internalID, err := m.pg.Assets().UpsertIP(pgdb.UpsertIPReq{
		IP: internalIP, TaskID: taskID, ViaAssetID: entryID, ViaFootholdID: foothold.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := m.pg.UpsertTaskCredential(pgdb.TaskCredential{
		TaskID: taskID, Role: "admin", Kind: "password", Username: "svc",
		SecretCipher: []byte("cipher"), SecretHint: "hint", Endpoint: entryIP,
		Protocol: "ssh", SourceAssetID: &entryID, Health: "ok", SecretHash: "hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.RecordCredentialAttempt(taskID, credential.ID, internalIP, 22, "ssh", pgdb.AttemptOK, ""); err != nil {
		t.Fatal(err)
	}
	channel, err := m.pg.UpsertTaskChannel(pgdb.TaskChannel{
		TaskID: taskID, Kind: "pivot", Name: "api-pivot", State: "verified", Location: internalIP,
	})
	if err != nil {
		t.Fatal(err)
	}
	var zone string
	if err := m.pg.QueryRow(`SELECT network_zone FROM assets WHERE id=$1`, internalID).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	capability, err := m.pg.UpsertCapabilityEntry(pgdb.CapabilityEntryInput{
		TaskID: taskID, Capability: "ssh_exec", Subject: internalIP, Privilege: "root",
		TrustZone: zone, Status: pgdb.CapabilityHeld, EvidenceRefs: []string{"fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := request("/api/exploration/attack-path?task=" + task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("attack-path status=%d body=%s", rec.Code, rec.Body.String())
	}
	var graph pgdb.AttackPathGraph
	if err := json.Unmarshal(rec.Body.Bytes(), &graph); err != nil {
		t.Fatalf("decode graph: %v", err)
	}
	if graph.TaskID != taskID {
		t.Fatalf("task_id=%d want %d", graph.TaskID, taskID)
	}
	kinds := map[string]bool{}
	ids := map[string]bool{}
	for _, node := range graph.Nodes {
		kinds[node.Kind] = true
		ids[node.ID] = true
	}
	for _, kind := range []string{
		pgdb.AttackPathKindAsset, pgdb.AttackPathKindFoothold, pgdb.AttackPathKindCredential,
		pgdb.AttackPathKindChannel, pgdb.AttackPathKindCapability,
	} {
		if !kinds[kind] {
			t.Fatalf("missing node kind %q in %+v", kind, graph.Nodes)
		}
	}
	internalNodeID := fmt.Sprintf("asset:%d", internalID)
	footholdNodeID := fmt.Sprintf("foothold:%d", foothold.ID)
	channelNodeID := fmt.Sprintf("channel:%d", channel.ID)
	capabilityNodeID := fmt.Sprintf("capability:%d", capability.ID)
	for _, id := range []string{internalNodeID, footholdNodeID, channelNodeID, capabilityNodeID} {
		if !ids[id] {
			t.Fatalf("missing node %s", id)
		}
	}
	if !attackPathEdgeExists(&graph, internalNodeID, footholdNodeID, pgdb.AttackPathRelationReachableVia) {
		t.Fatalf("missing asset→foothold reachable_via edge: %+v", graph.Edges)
	}
	if !attackPathEdgeExists(&graph, footholdNodeID, channelNodeID, pgdb.AttackPathRelationHasChannel) {
		t.Fatalf("missing foothold→channel has_channel edge: %+v", graph.Edges)
	}
	if !attackPathEdgeExists(&graph, capabilityNodeID, internalNodeID, pgdb.AttackPathRelationGrantsPrivilege) {
		t.Fatalf("missing capability→asset grants_privilege edge: %+v", graph.Edges)
	}

	empty := request("/api/exploration/attack-path?task=999999999")
	if empty.Code != http.StatusOK {
		t.Fatalf("unknown task status=%d", empty.Code)
	}
	var emptyGraph pgdb.AttackPathGraph
	if err := json.Unmarshal(empty.Body.Bytes(), &emptyGraph); err != nil {
		t.Fatal(err)
	}
	if len(emptyGraph.Nodes) != 0 || len(emptyGraph.Edges) != 0 {
		t.Fatalf("unknown task returned %d nodes / %d edges", len(emptyGraph.Nodes), len(emptyGraph.Edges))
	}

	invalid := request("/api/exploration/attack-path?task=abc")
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid task status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
