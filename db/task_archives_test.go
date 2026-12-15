package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func testArchiveLabels(labels TaskArchiveLabels) TaskArchiveLabels { return labels }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": int64(1), "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": int64(2), "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Body != payload || rows[1].ID != 2 || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	values := [][]byte{
		json.RawMessage(`{"id":1,"body":"first"}`),
		json.RawMessage(`{"id":2,"body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for wantID := int64(1); wantID <= 2; wantID++ {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%d, want %d", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	for _, version := range []int{TaskArchiveLegacyFormatVersion, TaskArchiveFormatVersion} {
		if !IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be supported", version)
		}
	}
	for _, version := range []int{0, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: TaskArchiveLegacyFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive(1, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid streamed table metadata returned %v", err)
		}
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{Name: "cold task"})
	if err != nil {
		t.Fatal(err)
	}
	var companyID, llmProfileID int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("archive-company-%d", task.ID), fmt.Sprintf("archive-company-%d", task.ID)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','archive-model') RETURNING id`,
		fmt.Sprintf("archive-chain-%d", task.ID)).Scan(&llmProfileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2,llm_profile_id=$3,active_llm_profile_id=$3 WHERE id=$1`, task.ID, companyID, llmProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,0,'quota_exhausted','balance exhausted',$3,$4,$3)`, task.ID, llmProfileID, exhaustedAt, chainCreatedAt); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, fmt.Sprint(task.ID), task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmProfileID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%d", task.ID)
	skillName := fmt.Sprintf("archive-skill-%d", task.ID)
	toolName := fmt.Sprintf("archive-tool-%d", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%d", task.ID)
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingReportAndEvidenceQuotes(t.Context(), findingID, "archived report", nil, []FindingEvidenceQuote{{
		Ref: "activity:1", Excerpt: "archived excerpt", MatchStatus: EvidenceQuoteMatched, MatchMode: "exact", ContentHash: "hash",
	}}); err != nil {
		t.Fatal(err)
	}
	var caseID int64
	if err := d.QueryRow(`INSERT INTO finding_cases(task_id,root_cause_key,vulnclass) VALUES($1,$2,$3) RETURNING id`,
		task.ID, fmt.Sprintf("archive-case-%d", task.ID), vulnclass).Scan(&caseID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET case_id=$2 WHERE id=$1`, findingID, caseID); err != nil {
		t.Fatal(err)
	}
	unifiedReport := "archived unified report"
	if _, err := d.UpdateFindingCaseReport(caseID, FindingCaseReportUpdate{
		ExpectedVersion: 0, Report: &unifiedReport, Status: FindingCaseReportCompleted,
		Conclusion: new("archived conclusion"), Operator: "archive-test", Reason: "archive fixture",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_retests(finding_id,status,verdict,notes,snapshot,summary)
VALUES($1,'pending','','archive retest','{}','pending retest')`, findingID); err != nil {
		t.Fatal(err)
	}
	defenseTarget := fmt.Sprintf("https://archive-%d.example", task.ID)
	if _, err := d.UpsertServiceDefense(ServiceDefenseUpdate{
		TaskID: task.ID, Target: defenseTarget, WAFState: ServiceWAFDetected,
		BlockState: ServiceBlockChallenge, Confidence: ServiceConfidenceHigh,
		EvidenceRef: "http:403:cf-ray", Details: map[string]any{"note": "archived defense", "challenge": 2},
	}); err != nil {
		t.Fatal(err)
	}
	coverageSurface := fmt.Sprintf("https://archive-%d.example/admin", task.ID)
	if _, err := d.UpsertCoverageEntry(CoverageEntryInput{
		TaskID: task.ID, Surface: coverageSurface, Hypothesis: "idor",
		Status: CoverageTestedNegative, EvidenceRefs: []string{"activity:1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertCapabilityEntry(CapabilityEntryInput{
		TaskID: task.ID, Capability: "web_session", Subject: "alice",
		Status: CapabilityHeld, EvidenceRefs: []string{"activity:1"},
	}); err != nil {
		t.Fatal(err)
	}
	channelName := fmt.Sprintf("bridge-%d.php", task.ID)
	if _, err := d.UpsertTaskChannel(TaskChannel{
		TaskID: task.ID, Kind: "bridge_file", Name: channelName, State: "active",
		Location: "shared/scripts/" + channelName, CleanupRequired: true,
		CleanupNote: "部署后删除目标侧文件",
	}); err != nil {
		t.Fatal(err)
	}
	modelName := fmt.Sprintf("archive-app-%d", task.ID)
	if _, err := d.UpsertApplicationModel(ApplicationModelInput{
		TaskID: task.ID, Name: modelName, Platform: "web",
		Objects:   []ApplicationObject{{Name: "order", IDField: "id", OwnerField: "user_id"}},
		Endpoints: []ApplicationEndpoint{{Method: "GET", Path: "/orders/{id}", Object: "order"}},
	}); err != nil {
		t.Fatal(err)
	}
	credential, err := d.UpsertTaskCredential(TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "archiver",
		SecretCipher: []byte{1, 2, 3}, SecretHash: "archive-credential-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionExpires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	operatorSession, err := d.UpsertTaskSessionWithAudit(TaskSession{
		TaskID: task.ID, Name: "admin", Role: "admin", Tenant: "acme",
		CredentialID: &credential.ID, ExpiresAt: &sessionExpires,
	}, true, "archive-test", "归档操作者会话")
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := d.ReserveCredentialAttempt(task.ID, credential.ID, "10.20.30.40", 5432, "postgres", CredentialCellKey{}, 3)
	if err != nil || !reservation.Allowed {
		t.Fatalf("archive reservation = %+v err=%v", reservation, err)
	}
	healthTarget := fmt.Sprintf("https://archive-%d.example/health", task.ID)
	healthBaseline, err := d.RecordBusinessHealthBaseline(task.ID, healthTarget, "checkout",
		map[string]any{"status": 200, "body_bytes": 1200}, 45, []string{"activity:1"})
	if err != nil {
		t.Fatal(err)
	}
	healthAnomaly, err := d.RecordBusinessHealthCheck(task.ID, healthTarget, "checkout",
		map[string]any{"status": 200, "body_bytes": 1200},
		map[string]any{"status": 503, "body_bytes": 80},
		BusinessHealthAnomaly, "状态码由 200 变为 503，需要复核", 900,
		[]string{"activity:2", "artifact:health"})
	if err != nil {
		t.Fatal(err)
	}
	identityUser, _, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: task.ID, Kind: "user", Name: "archive-admin", Domain: "corp.local",
		ObjectID: "S-1-5-21-archive-500", Attributes: map[string]any{"enabled": true},
		Source: "archive-fixture", EvidenceRefs: []string{"artifact:identity.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	identityGroup, _, err := d.UpsertIdentityEntity(IdentityEntityInput{
		TaskID: task.ID, Kind: "group", Name: "Domain Admins", Domain: "corp.local",
		Source: "archive-fixture", EvidenceRefs: []string{"artifact:identity.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.UpsertIdentityRelation(IdentityRelationInput{
		TaskID: task.ID, FromEntityID: identityUser.ID, ToEntityID: identityGroup.ID,
		Relation: "member_of", Source: "archive-fixture", EvidenceRefs: []string{"artifact:identity.json"},
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID, testArchiveLabels)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath || snapshot.DataCounts["llm_records"] != 1 {
		t.Fatalf("unexpected streamed LLM metadata: paths=%v counts=%v", snapshot.StreamedTables, snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 {
		t.Fatal("streamed LLM records were also retained in manifest memory")
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["finding_evidence_quotes"]) != 1 || snapshot.DataCounts["finding_evidence_quotes"] != 1 {
		t.Fatalf("evidence quotes missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["finding_cases"]) != 1 || snapshot.DataCounts["finding_cases"] != 1 {
		t.Fatalf("finding cases missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["finding_case_reports"]) != 1 || snapshot.DataCounts["finding_case_reports"] != 1 {
		t.Fatalf("finding case reports missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["finding_retests"]) != 1 || snapshot.DataCounts["finding_retests"] != 1 {
		t.Fatalf("finding retests missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_service_defenses"]) != 1 || snapshot.DataCounts["task_service_defenses"] != 1 {
		t.Fatalf("service defenses missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["coverage_ledger"]) != 1 || snapshot.DataCounts["coverage_ledger"] != 1 {
		t.Fatalf("coverage ledger missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["capability_ledger"]) != 1 || snapshot.DataCounts["capability_ledger"] != 1 {
		t.Fatalf("capability ledger missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_channels"]) != 1 || snapshot.DataCounts["task_channels"] != 1 {
		t.Fatalf("task channels missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["application_models"]) != 1 || snapshot.DataCounts["application_models"] != 1 {
		t.Fatalf("application models missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_sessions"]) != 1 || snapshot.DataCounts["task_sessions"] != 1 {
		t.Fatalf("task sessions missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["credential_attempts"]) != 1 || snapshot.DataCounts["credential_attempts"] != 1 {
		t.Fatalf("credential attempts missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["credential_attempt_reservations"]) != 1 ||
		snapshot.DataCounts["credential_attempt_reservations"] != 1 {
		t.Fatalf("credential reservations missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_business_health"]) != 2 || snapshot.DataCounts["task_business_health"] != 2 {
		t.Fatalf("business health ledger missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_identity_entities"]) != 2 || snapshot.DataCounts["task_identity_entities"] != 2 {
		t.Fatalf("identity entities missing from archive: %#v", snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["task_identity_relations"]) != 1 || snapshot.DataCounts["task_identity_relations"] != 1 {
		t.Fatalf("identity relations missing from archive: %#v", snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	var nodes, assets, usage int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var hotAttempts, hotReservations int
	if err := d.QueryRow(`SELECT
 (SELECT count(*) FROM credential_attempts WHERE task_id=$1),
 (SELECT count(*) FROM credential_attempt_reservations WHERE task_id=$1)`, task.ID).
		Scan(&hotAttempts, &hotReservations); err != nil {
		t.Fatal(err)
	}
	if hotAttempts != 0 || hotReservations != 0 {
		t.Fatalf("hot compaction left attempts=%d reservations=%d", hotAttempts, hotReservations)
	}
	var hotSessions int
	if err := d.QueryRow(`SELECT count(*) FROM task_sessions WHERE task_id=$1`, task.ID).Scan(&hotSessions); err != nil {
		t.Fatal(err)
	}
	if hotSessions != 0 {
		t.Fatalf("hot compaction left %d task sessions", hotSessions)
	}
	var hotHealth int
	if err := d.QueryRow(`SELECT count(*) FROM task_business_health WHERE task_id=$1`, task.ID).Scan(&hotHealth); err != nil {
		t.Fatal(err)
	}
	if hotHealth != 0 {
		t.Fatalf("hot compaction left %d business health rows", hotHealth)
	}
	var hotIdentityEntities, hotIdentityRelations int
	if err := d.QueryRow(`SELECT
 (SELECT count(*) FROM task_identity_entities WHERE task_id=$1),
 (SELECT count(*) FROM task_identity_relations WHERE task_id=$1)`, task.ID).
		Scan(&hotIdentityEntities, &hotIdentityRelations); err != nil {
		t.Fatal(err)
	}
	if hotIdentityEntities != 0 || hotIdentityRelations != 0 {
		t.Fatalf("hot compaction left identity entities=%d relations=%d", hotIdentityEntities, hotIdentityRelations)
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("任务企业 %d 已删除", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetID, task.ID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	var restoredCases, restoredRetests int
	var restoredRetestStatus string
	if err := d.QueryRow(`SELECT
 (SELECT count(*) FROM finding_cases WHERE task_id=$1),
 (SELECT count(*) FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1),
 (SELECT r.status FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1 ORDER BY r.id DESC LIMIT 1)`,
		task.ID).Scan(&restoredCases, &restoredRetests, &restoredRetestStatus); err != nil {
		t.Fatal(err)
	}
	if restoredCases != 1 || restoredRetests != 1 || restoredRetestStatus != "stopped" {
		t.Fatalf("restored cases=%d retests=%d status=%q", restoredCases, restoredRetests, restoredRetestStatus)
	}
	restoredReport, err := d.GetFindingCaseReport(caseID)
	if err != nil || restoredReport == nil || restoredReport.Report != "archived unified report" ||
		restoredReport.Version != 1 || restoredReport.Status != FindingCaseReportCompleted ||
		restoredReport.Conclusion != "archived conclusion" || restoredReport.Operator != "archive-test" {
		t.Fatalf("restored unified case report = %+v, err=%v", restoredReport, err)
	}
	if _, _, _, err := d.CreateFindingRetest(t.Context(), findingID, "after restore"); err != nil {
		t.Fatalf("restored pending retest locked the finding: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var restoredState string
	var restoredCount int
	if err := d.QueryRow(`SELECT r.state, a.attempt_count
FROM credential_attempt_reservations r JOIN credential_attempts a ON a.id=r.attempt_id
WHERE r.id=$1 AND r.task_id=$2 AND r.credential_id=$3`,
		reservation.ReservationID, task.ID, credential.ID).Scan(&restoredState, &restoredCount); err != nil {
		t.Fatalf("restore credential reservation: %v", err)
	}
	if restoredState != CredentialReservationUnsettled || restoredCount != 1 {
		t.Fatalf("restored reservation = %q count=%d, want unresolved/1", restoredState, restoredCount)
	}
	restoredDefense, err := d.GetServiceDefense(task.ID, defenseTarget)
	if err != nil {
		t.Fatal(err)
	}
	if restoredDefense == nil || restoredDefense.WAFState != ServiceWAFDetected ||
		restoredDefense.BlockState != ServiceBlockChallenge || restoredDefense.Confidence != ServiceConfidenceHigh {
		t.Fatalf("restored service defense = %+v", restoredDefense)
	}
	restoredCoverage, err := d.ListCoverageEntries(task.ID, 10)
	if err != nil || len(restoredCoverage) != 1 || restoredCoverage[0].Surface != coverageSurface {
		t.Fatalf("restored coverage ledger = %+v err=%v", restoredCoverage, err)
	}
	restoredCapabilities, err := d.ListCapabilityEntries(task.ID, 10)
	if err != nil || len(restoredCapabilities) != 1 || restoredCapabilities[0].Capability != "web_session" {
		t.Fatalf("restored capability ledger = %+v err=%v", restoredCapabilities, err)
	}
	restoredHealth, err := d.ListBusinessHealth(task.ID, 10)
	if err != nil || len(restoredHealth) != 2 {
		t.Fatalf("restored business health ledger = %+v err=%v", restoredHealth, err)
	}
	healthSummary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantHealth := BusinessHealthSummary{Total: 2, Baselines: 1, Anomaly: 1, UnreviewedAnomalies: 1}
	if healthSummary != wantHealth {
		t.Fatalf("restored business health summary = %+v, want %+v", healthSummary, wantHealth)
	}
	number := func(value any) float64 {
		f, _ := value.(float64)
		return f
	}
	var restoredBaseline, restoredAnomaly *BusinessHealthCheck
	for i := range restoredHealth {
		switch restoredHealth[i].Kind {
		case BusinessHealthBaseline:
			restoredBaseline = &restoredHealth[i]
		case "check":
			restoredAnomaly = &restoredHealth[i]
		}
	}
	if restoredBaseline == nil || number(restoredBaseline.Observed["status"]) != 200 ||
		restoredBaseline.CheckName != "checkout" || restoredBaseline.Target != healthTarget ||
		fmt.Sprint(restoredBaseline.EvidenceRefs) != fmt.Sprint(healthBaseline.EvidenceRefs) ||
		!restoredBaseline.CheckedAt.Equal(healthBaseline.CheckedAt) {
		t.Fatalf("restored business health baseline = %+v (want checked_at %s)", restoredBaseline, healthBaseline.CheckedAt)
	}
	if restoredAnomaly == nil || restoredAnomaly.Status != BusinessHealthAnomaly ||
		number(restoredAnomaly.Baseline["status"]) != 200 || number(restoredAnomaly.Observed["status"]) != 503 ||
		fmt.Sprint(restoredAnomaly.EvidenceRefs) != fmt.Sprint(healthAnomaly.EvidenceRefs) ||
		!restoredAnomaly.CheckedAt.Equal(healthAnomaly.CheckedAt) ||
		restoredAnomaly.Reason != healthAnomaly.Reason {
		t.Fatalf("restored business health anomaly = %+v (want checked_at %s)", restoredAnomaly, healthAnomaly.CheckedAt)
	}
	restoredIdentity, err := d.QueryIdentity(task.ID, IdentityQueryFilter{Relation: "member_of"})
	if err != nil || len(restoredIdentity.Entities) != 2 || len(restoredIdentity.Relations) != 1 ||
		restoredIdentity.Relations[0].Relation != "member_of" || restoredIdentity.Relations[0].From.Name != "archive-admin" ||
		restoredIdentity.Relations[0].To.Name != "Domain Admins" {
		t.Fatalf("restored identity graph = %+v err=%v", restoredIdentity, err)
	}
	restoredChannels, err := d.ListTaskChannels(task.ID, 10)
	if err != nil || len(restoredChannels) != 1 || restoredChannels[0].Name != channelName ||
		!restoredChannels[0].CleanupRequired {
		t.Fatalf("restored task channels = %+v err=%v", restoredChannels, err)
	}
	restoredSessions, err := d.ListTaskSessions(task.ID)
	if err != nil || len(restoredSessions) != 1 || restoredSessions[0].Name != operatorSession.Name ||
		restoredSessions[0].Role != operatorSession.Role || restoredSessions[0].Tenant != operatorSession.Tenant ||
		restoredSessions[0].State != TaskSessionStateActive ||
		restoredSessions[0].CredentialID == nil || *restoredSessions[0].CredentialID != credential.ID ||
		restoredSessions[0].ExpiresAt == nil || !restoredSessions[0].ExpiresAt.Equal(sessionExpires) ||
		restoredSessions[0].CookieFile != "cookies/admin.cookies" ||
		restoredSessions[0].Operator != "archive-test" || restoredSessions[0].Reason != "归档操作者会话" {
		t.Fatalf("restored task sessions = %+v err=%v", restoredSessions, err)
	}
	restoredModels, err := d.ListApplicationModels(task.ID, 10)
	if err != nil || len(restoredModels) != 1 || restoredModels[0].Name != modelName ||
		len(restoredModels[0].Objects) != 1 || len(restoredModels[0].Endpoints) != 1 {
		t.Fatalf("restored application models = %+v err=%v", restoredModels, err)
	}
	restoredQuotes, err := d.FindingEvidenceQuotes(findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(restoredQuotes) != 1 || restoredQuotes[0].Ref != "activity:1" || restoredQuotes[0].MatchStatus != EvidenceQuoteMatched || restoredQuotes[0].Excerpt != "archived excerpt" {
		t.Fatalf("restored evidence quotes = %+v", restoredQuotes)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).
		Scan(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	var restoredCompanyID *int64
	var restoredStatus, restoredError string
	var restoredExhaustedAt, restoredCreatedAt time.Time
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, task.ID).Scan(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != nil {
		t.Fatalf("deleted legacy company restored as %v", *restoredCompanyID)
	}
	if err := d.QueryRow(`SELECT status,COALESCE(last_error,''),exhausted_at,created_at FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`,
		task.ID, llmProfileID).Scan(&restoredStatus, &restoredError, &restoredExhaustedAt, &restoredCreatedAt); err != nil {
		t.Fatal(err)
	}
	if restoredStatus != "quota_exhausted" || restoredError != "balance exhausted" ||
		!restoredExhaustedAt.Equal(exhaustedAt) || !restoredCreatedAt.Equal(chainCreatedAt) {
		t.Fatalf("LLM chain state/time mismatch: status=%s error=%q exhausted=%s created=%s",
			restoredStatus, restoredError, restoredExhaustedAt, restoredCreatedAt)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestRestoreFindingEvidenceQuotesOldArchiveAndRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("old archive quotes", "restore", TaskCreateOptions{Name: "old archive"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	findingID, err := d.AddFinding(task.ID, 0, "TEST", "old archive finding", SeverityLow, "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// An archive written before the table existed has no entry; restore treats
	// that as an empty set instead of failing.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreFindingEvidenceQuotesTx(tx, &TaskArchiveSnapshot{TaskID: task.ID}); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if quotes, err := d.FindingEvidenceQuotes(findingID); err != nil || len(quotes) != 0 {
		t.Fatalf("missing archive table should restore no quotes: %+v, %v", quotes, err)
	}

	rows := []map[string]any{{
		"finding_id": findingID, "evidence_version": 0, "ref": "artifact:old.txt",
		"excerpt": "old excerpt", "match_status": EvidenceQuoteMatched, "match_mode": "exact",
		"content_hash": "hash", "reason": "", "created_at": time.Now().UTC(),
	}}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &TaskArchiveSnapshot{TaskID: task.ID, Tables: map[string]json.RawMessage{"finding_evidence_quotes": raw}}
	if err := restoreFindingEvidenceQuotesTx(tx, snapshot); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	quotes, err := d.FindingEvidenceQuotes(findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(quotes) != 1 || quotes[0].Ref != "artifact:old.txt" || quotes[0].MatchStatus != EvidenceQuoteMatched {
		t.Fatalf("restored quote rows = %+v", quotes)
	}
}

func TestRestoreFindingCaseReportsOldArchiveTableMissing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})
	// An archive written before the table existed has no entry; restore treats
	// that as an empty set instead of failing.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "finding_case_reports", nil); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM finding_case_reports WHERE task_id=$1`, task.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("missing archive table should restore no case reports: count=%d err=%v", count, err)
	}
}

func TestRestoreServiceDefensesOldArchiveTableMissing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("old archive defenses", "restore", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	// An archive written before the table existed has no entry; restore treats
	// that as an empty set instead of failing.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_service_defenses", nil); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	records, err := d.ListServiceDefenses(task.ID)
	if err != nil || len(records) != 0 {
		t.Fatalf("missing archive table should restore no defenses: %+v, %v", records, err)
	}
}

func TestRestoreBusinessHealthOldArchiveTableMissing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task := newEngagementTestTask(t, d, TaskCreateOptions{})
	defer func() { _ = d.DeleteTask(task.ID) }()
	// An archive written before the table existed has no entry; restore treats
	// that as an empty set instead of failing.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := insertArchiveRows(tx, "task_business_health", nil); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListBusinessHealth(task.ID, 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("missing archive table should restore no health rows: %+v, %v", rows, err)
	}
	summary, err := d.SummarizeBusinessHealth(task.ID)
	if err != nil || summary.Total != 0 || summary.UnreviewedAnomalies != 0 {
		t.Fatalf("missing archive table should restore an empty summary: %+v, %v", summary, err)
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	source, err := d.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, source.ID, dependent.ID)
		_ = d.DeleteTask(dependent.ID)
		_ = d.DeleteTask(source.ID)
	}()

	blockers, err := d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%d, want dependent %d", blockers[source.ID], dependent.ID)
	}
	if err := d.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(dependent.ID, testArchiveLabels); err != nil {
		t.Fatal(err)
	}
	blockers, err = d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != 0 {
		t.Fatalf("queued dependent must not block source, got %d", blocker)
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID, testArchiveLabels)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, d *DB, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}

func TestArchiveAggregateStatsIncludeCleanup(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task := newLedgerTestTask(t, d, "archive cleanup summary")
	for _, channel := range []TaskChannel{
		{TaskID: task.ID, Kind: "account", Name: "cleaned-account", State: "cleaned", Owner: "a"},
		{TaskID: task.ID, Kind: "bridge_file", Name: "upload.php", State: "closed",
			CleanupRequired: true, CleanupBlockedReason: "目录只读"},
		{TaskID: task.ID, Kind: "process", Name: "socat", State: "active",
			CleanupRequired: true, Owner: "b"},
	} {
		if _, err := d.UpsertTaskChannel(channel); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	cleanup, ok := snapshot.AggregateStats["cleanup"].(map[string]any)
	if !ok {
		t.Fatalf("archive cleanup summary = %#v", snapshot.AggregateStats["cleanup"])
	}
	want := map[string]float64{
		"total": 3, "cleanup_required": 2, "cleaned": 1, "closed": 1,
		"owner_missing": 1, "blocked": 1,
	}
	for key, value := range want {
		got, ok := cleanup[key].(float64)
		if !ok || got != value {
			t.Fatalf("cleanup[%s] = %#v, want %v (summary %#v)", key, cleanup[key], value, cleanup)
		}
	}
}
