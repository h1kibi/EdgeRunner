package server

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func evidenceQuoteFixture(t *testing.T) (*Server, *db.RecordedFinding, int64, *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.traffic, err = traffic.Open(filepath.Join(m.dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("evidence quotes", "citation fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	})
	finding, err := m.pg.Exploration(task.ExpID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "TEST", Name: "Evidence quotes", Severity: "low",
		Summary: "citation fixture", Evidence: "fixture evidence",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{m: m}, finding, taskID, task
}

func seedQuoteTraffic(t *testing.T, s *Server, id string, taskID int64, reqBody, respBody string) {
	t.Helper()
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,1,'quote.local','POST','/','http://quote.local/',200,'text/plain',?,?,'',?)`,
		id, len(reqBody), len(respBody), taskID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
VALUES(?,'POST / HTTP/1.1\r\nHost: quote.local','HTTP/1.1 200 OK\r\nContent-Type: text/plain',?,?)`,
		id, []byte(reqBody), []byte(respBody))
	if err != nil {
		t.Fatal(err)
	}
}

func evidenceQuotes(t *testing.T, s *Server, findingID int64) []db.FindingEvidenceQuote {
	t.Helper()
	quotes, err := s.m.pg.FindingEvidenceQuotes(findingID)
	if err != nil {
		t.Fatal(err)
	}
	return quotes
}

func TestUpdateFindingReportEvidenceQuotesSources(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()
	if _, err := s.m.pg.SetFindingTriageState(finding.FindingID, agent.TriageVerifying); err != nil {
		t.Fatal(err)
	}

	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Tool: "db_inspect", Summary: "读取到 10 条订单记录", Detail: "第一行\r\n第二行"})
	if err != nil {
		t.Fatal(err)
	}
	seedQuoteTraffic(t, s, "quote-traffic", taskID, "user=alice&role=user", "admin menu with 10 orders")
	taskDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "i1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "out.txt"), []byte("artifact body for the finding"), 0o644); err != nil {
		t.Fatal(err)
	}

	result := workflowCall(t, ctx, update, map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## report\n\ncited activity, traffic and artifact",
		"evidence_quotes": []any{
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "读取到 10 条订单记录"},
			map[string]any{"ref": "traffic:quote-traffic", "excerpt": "admin menu with 10 orders"},
			map[string]any{"ref": "traffic:quote-traffic", "excerpt": "user=alice&role=user"},
			map[string]any{"ref": "artifact:i1/out.txt", "excerpt": "artifact body for the finding"},
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "第一行\n第二行"},
		},
	}, false)
	if !strings.Contains(result, "matched 5") || !strings.Contains(result, "unmatched 0") {
		t.Fatalf("unexpected quote summary: %s", result)
	}
	quotes := evidenceQuotes(t, s, finding.FindingID)
	if len(quotes) != 5 {
		t.Fatalf("quote rows = %d, want 5", len(quotes))
	}
	if quotes[0].MatchStatus != db.EvidenceQuoteMatched || quotes[0].MatchMode != "exact" || quotes[0].ContentHash == "" {
		t.Fatalf("activity quote = %+v", quotes[0])
	}
	if quotes[1].MatchStatus != db.EvidenceQuoteMatched || quotes[1].Ref != "traffic:quote-traffic" {
		t.Fatalf("traffic response quote = %+v", quotes[1])
	}
	if quotes[2].MatchStatus != db.EvidenceQuoteMatched || quotes[2].Ref != "traffic:quote-traffic" {
		t.Fatalf("traffic request quote = %+v", quotes[2])
	}
	if quotes[3].MatchStatus != db.EvidenceQuoteMatched || quotes[3].Ref != "artifact:i1/out.txt" {
		t.Fatalf("artifact quote = %+v", quotes[3])
	}
	if quotes[4].MatchStatus != db.EvidenceQuoteMatched || quotes[4].MatchMode != "normalized_newline" {
		t.Fatalf("newline-normalized quote = %+v", quotes[4])
	}
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil || stored == nil || stored.TriageState != agent.TriageVerifying {
		t.Fatalf("matching text changed the finding verdict: %+v err=%v", stored, err)
	}
	followups, err := s.m.pg.FindingFollowups(finding.FindingID)
	if err != nil || len(followups) != 0 {
		t.Fatalf("matching text queued follow-ups: %+v err=%v", followups, err)
	}
}

func TestUpdateFindingReportEvidenceQuotesRejectForgedAndCrossTask(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()

	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "real order list with 10 rows"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.m.CreateTask("other task", "citation isolation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	defer s.m.pg.DeleteTask(otherID)
	otherActivity, err := other.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "other task secret evidence"})
	if err != nil {
		t.Fatal(err)
	}
	seedQuoteTraffic(t, s, "foreign-traffic", otherID, "foreign request", "foreign response body")

	result := workflowCall(t, ctx, update, map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## forged citations",
		"evidence_quotes": []any{
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "看起来很像的伪造原文"},
			map[string]any{"ref": fmt.Sprintf("activity:%d", otherActivity), "excerpt": "other task secret evidence"},
			map[string]any{"ref": "traffic:foreign-traffic", "excerpt": "foreign response body"},
		},
	}, false)
	if !strings.Contains(result, "unmatched 1") || !strings.Contains(result, "not_assessed 2") ||
		!strings.Contains(result, "matched 0") {
		t.Fatalf("unexpected quote summary: %s", result)
	}
	for _, quote := range evidenceQuotes(t, s, finding.FindingID) {
		if quote.Reason == "" {
			t.Fatalf("quote %s missing reason: %+v", quote.Ref, quote)
		}
		if quote.Ref == fmt.Sprintf("activity:%d", activityID) {
			if quote.MatchStatus != db.EvidenceQuoteUnmatched {
				t.Fatalf("readable activity with absent excerpt should be unmatched: %+v", quote)
			}
			continue
		}
		if quote.MatchStatus != db.EvidenceQuoteNotAssessed {
			t.Fatalf("unreadable or out-of-scope source should be not_assessed: %+v", quote)
		}
	}
}

func TestUpdateFindingReportEvidenceQuotesEmptyAndEscape(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()
	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "existing evidence"})
	if err != nil {
		t.Fatal(err)
	}

	// String form has no excerpt, so it cannot be judged.
	workflowCall(t, ctx, update, map[string]any{
		"finding_id":      finding.FindingID,
		"report":          "## string ref",
		"evidence_quotes": []any{fmt.Sprintf("activity:%d", activityID)},
	}, false)
	quotes := evidenceQuotes(t, s, finding.FindingID)
	if len(quotes) != 1 || quotes[0].MatchStatus != db.EvidenceQuoteNotAssessed || !strings.Contains(quotes[0].Reason, "缺少引用原文") {
		t.Fatalf("string ref quote = %+v", quotes)
	}

	// Path traversal is refused before any write.
	workflowCall(t, ctx, update, map[string]any{
		"finding_id":      finding.FindingID,
		"report":          "## escape",
		"evidence_quotes": []any{map[string]any{"ref": "artifact:../secret.txt", "excerpt": "secret"}},
	}, true)
	after, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Report != "## string ref" {
		t.Fatalf("invalid palette changed the report: %q", after.Report)
	}
	if got := evidenceQuotes(t, s, finding.FindingID); len(got) != 1 {
		t.Fatalf("invalid palette replaced quote rows: %+v", got)
	}

	// A symlink escape is rejected by confinement; unreadable content is not
	// evidence that the quoted text is absent.
	outside := filepath.Join(s.m.dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("outside secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	taskDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "i1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(taskDir, "leak.txt")
	if err := os.Symlink(outside, link); err == nil {
		result := workflowCall(t, ctx, update, map[string]any{
			"finding_id":      finding.FindingID,
			"report":          "## symlink",
			"evidence_quotes": []any{map[string]any{"ref": "artifact:i1/leak.txt", "excerpt": "outside secret"}},
		}, false)
		if !strings.Contains(result, "not_assessed 1") {
			t.Fatalf("symlink escape was not not_assessed: %s", result)
		}
	}
}

func TestUpdateFindingReportEvidenceVersionConflictKeepsQuotes(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()
	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "versioned evidence"})
	if err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, update, map[string]any{
		"finding_id":       finding.FindingID,
		"evidence_version": 0,
		"report":           "## first version",
		"evidence_quotes":  []any{map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "versioned evidence"}},
	}, false)
	before := evidenceQuotes(t, s, finding.FindingID)
	if len(before) != 1 || before[0].EvidenceVersion != 0 || before[0].MatchStatus != db.EvidenceQuoteMatched {
		t.Fatalf("initial quote = %+v", before)
	}

	workflowCall(t, ctx, update, map[string]any{
		"finding_id":       finding.FindingID,
		"evidence_version": 1,
		"report":           "## conflicting version",
		"evidence_quotes":  []any{map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "versioned evidence"}},
	}, true)
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Report != "## first version" {
		t.Fatalf("conflicting write changed the report: %q", stored.Report)
	}
	after := evidenceQuotes(t, s, finding.FindingID)
	if len(after) != 1 || after[0].ID != before[0].ID {
		t.Fatalf("conflicting write replaced quote rows: before=%+v after=%+v", before, after)
	}
}

func TestReportExportIncludesEvidenceQuoteStatus(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "exported evidence row"})
	if err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## export report",
		"evidence_quotes": []any{
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "exported evidence row"},
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "not present in the source"},
		},
	}, false)

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/report?task="+strconv.FormatInt(taskID, 10), nil)
	s.getReport(w, r)
	if w.Code != 200 {
		t.Fatalf("report status = %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{"## 证据引用核验", "matched", "unmatched", "引用原文未在证据内容中找到", "不代表漏洞已确认"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "对应 finding 状态") {
		t.Fatal("unexpected placeholder")
	}
}

func TestUpdateFindingReportEvidenceQuotesValidationErrorWritesNothing(t *testing.T) {
	s, finding, taskID, _ := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()
	result := workflowCall(t, ctx, update, map[string]any{
		"finding_id":      finding.FindingID,
		"report":          "## invalid batch",
		"evidence_quotes": []any{map[string]any{"ref": "activity:not-a-number", "excerpt": "x"}},
	}, true)
	if !strings.Contains(result, "activity") {
		t.Fatalf("validation error did not name the bad ref: %s", result)
	}
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Report != "" {
		t.Fatalf("invalid batch wrote a report: %q", stored.Report)
	}
	if quotes := evidenceQuotes(t, s, finding.FindingID); len(quotes) != 0 {
		t.Fatalf("invalid batch wrote quotes: %+v", quotes)
	}
}

func TestUpdateFindingReportEvidenceQuotesBinaryHash(t *testing.T) {
	s, finding, taskID, _ := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	taskDir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "i1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binary := []byte{0x00, 0x01, 0xff, 0xfe, 0x00}
	if err := os.WriteFile(filepath.Join(taskDir, "blob.bin"), binary, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(binary))
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## binary evidence",
		"evidence_quotes": []any{
			map[string]any{"ref": "artifact:i1/blob.bin", "excerpt": "sha256:" + sum},
			map[string]any{"ref": "artifact:i1/blob.bin", "excerpt": "plain text guess"},
		},
	}, false)
	quotes := evidenceQuotes(t, s, finding.FindingID)
	if len(quotes) != 2 || quotes[0].MatchStatus != db.EvidenceQuoteMatched || quotes[0].MatchMode != "binary_hash" {
		t.Fatalf("binary hash quote = %+v", quotes)
	}
	if quotes[1].MatchStatus != db.EvidenceQuoteUnmatched {
		t.Fatalf("text excerpt must not match binary evidence: %+v", quotes[1])
	}
}

func TestUpdateFindingReportEvidenceQuotesReadsDirectSource(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	source, err := m.CreateTask("quote source", "source evidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, _ := strconv.ParseInt(source.ID, 10, 64)
	owner, err := m.CreateTaskWithOptions("quote owner", "owner evidence", db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	if err != nil {
		t.Fatal(err)
	}
	ownerID, _ := strconv.ParseInt(owner.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, ownerID, sourceID)
		_ = m.pg.DeleteTask(ownerID)
		_ = m.pg.DeleteTask(sourceID)
	})
	activityID, err := source.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "direct source activity evidence"})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := source.Store.AddNode(db.KindFact, map[string]any{"fact_type": "claim", "summary": "direct source node evidence"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := owner.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: ownerID, ExplorationID: owner.ExpID, Worker: "test",
		VulnClass: "TEST", Name: "source quote", Severity: "low",
		Summary: "source quote", Evidence: "owner evidence",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: ownerID})
	result := workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## source refs",
		"evidence_quotes": []any{
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "direct source activity evidence"},
			map[string]any{"ref": fmt.Sprintf("node:%d", nodeID), "excerpt": "direct source node evidence"},
		},
	}, false)
	if !strings.Contains(result, "matched 2") {
		t.Fatalf("direct source quotes not matched: %s", result)
	}
}

func TestUpdateFindingReportWithoutQuotesClearsStaleRows(t *testing.T) {
	s, finding, taskID, task := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	activityID, err := task.Store.AppendActivity(db.Activity{Worker: "test", Kind: "tool_result", Summary: "preserved quote evidence"})
	if err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## first",
		"evidence_quotes": []any{
			map[string]any{"ref": fmt.Sprintf("activity:%d", activityID), "excerpt": "preserved quote evidence"},
		},
	}, false)
	before := evidenceQuotes(t, s, finding.FindingID)
	if len(before) != 1 {
		t.Fatalf("initial quotes = %+v", before)
	}
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": finding.FindingID,
		"report":     "## second without quote argument",
	}, false)
	after := evidenceQuotes(t, s, finding.FindingID)
	if len(after) != 0 {
		t.Fatalf("overwritten report kept stale quote rows: before=%+v after=%+v", before, after)
	}
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id":      finding.FindingID,
		"report":          "## third clear",
		"evidence_quotes": []any{},
	}, false)
	if got := evidenceQuotes(t, s, finding.FindingID); len(got) != 0 {
		t.Fatalf("explicit empty quotes did not clear rows: %+v", got)
	}
}

func TestUnmatchedEvidenceDemotesConfirmedFinding(t *testing.T) {
	s, finding, taskID, _ := evidenceQuoteFixture(t)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	update := s.toolUpdateFindingReport()

	if _, err := s.m.pg.SetFindingTriageState(finding.FindingID, "confirmed"); err != nil {
		t.Fatal(err)
	}
	seedQuoteTraffic(t, s, "quote-demote", taskID, "request body", "real evidence present")
	result := workflowCall(t, ctx, update, map[string]any{
		"finding_id": finding.FindingID,
		"report":     "confirmed report",
		"evidence_quotes": []any{
			map[string]any{"ref": "traffic:quote-demote", "excerpt": "absent text"},
		},
	}, false)
	if !strings.Contains(result, "unmatched 1") || !strings.Contains(result, "漏洞已转为待复核") {
		t.Fatalf("unexpected quote result: %s", result)
	}
	got, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if got.TriageState != "verifying" {
		t.Fatalf("triage_state = %q, want verifying", got.TriageState)
	}
}
