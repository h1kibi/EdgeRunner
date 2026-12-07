package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	const canary = "archive-label-canary-f9c0"
	const knownSecret = "archive-registered-canary-5b2d"
	const searchable = "archive-searchable-fixture"
	task, err := m.CreateTask("archive api", "verify 202", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	category, err := m.pg.CreateTaskCategory("Archive category " + canary)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM task_categories WHERE id=$1`, category.ID)
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()
	cipher, hint, hash, err := m.vault.Encrypt(taskID, []byte(knownSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskCredential(db.TaskCredential{
		TaskID: taskID, Role: "db", Kind: "password", SecretCipher: cipher, SecretHint: hint, SecretHash: hash,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET name=$2,description=$3,goal=$4,category_id=$5 WHERE id=$1`,
		taskID, "Archive name "+canary, searchable+" password="+canary, "Archive goal "+knownSecret, category.ID); err != nil {
		t.Fatal(err)
	}

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued db.TaskArchive
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != db.ArchiveQueued {
		t.Fatalf("unexpected queue response: %+v", queued)
	}
	assertLabels := func(where string, name, description, goal, category string) {
		t.Helper()
		for _, pair := range [...][2]string{
			{name, "Archive name"}, {description, searchable}, {goal, "Archive goal"}, {category, "Archive category"},
		} {
			if !strings.Contains(pair[0], pair[1]) || strings.Contains(pair[0], canary) || strings.Contains(pair[0], knownSecret) {
				t.Fatalf("%s label %q did not preserve %q with secrets removed", where, pair[0], pair[1])
			}
		}
	}
	assertLabels("queue response", queued.TaskName, queued.TaskDescription, queued.TaskGoal, queued.CategoryNameSnapshot)
	var name, description, goal, categoryName string
	if err := m.pg.QueryRow(`SELECT task_name,task_description,task_goal,category_name_snapshot FROM task_archives WHERE id=$1`,
		queued.ID).Scan(&name, &description, &goal, &categoryName); err != nil {
		t.Fatal(err)
	}
	assertLabels("stored row", name, description, goal, categoryName)

	detailPath := "/api/task-archives/" + strconv.FormatInt(queued.ID, 10)
	readDetail := func() db.TaskArchive {
		t.Helper()
		w := request(http.MethodGet, detailPath, "")
		var item db.TaskArchive
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &item) != nil || item.ID != queued.ID {
			t.Fatalf("archive detail status=%d body=%s", w.Code, w.Body.String())
		}
		return item
	}
	detail := readDetail()
	assertLabels("detail response", detail.TaskName, detail.TaskDescription, detail.TaskGoal, detail.CategoryNameSnapshot)
	search := func(q string) db.TaskArchivePage {
		t.Helper()
		w := request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+q, "")
		var page db.TaskArchivePage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatalf("archive list status=%d body=%s", w.Code, w.Body.String())
		}
		return page
	}
	page := search(searchable)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != queued.ID {
		t.Fatalf("ordinary label search did not find the archive: %+v", page)
	}
	item := page.Items[0]
	assertLabels("list response", item.TaskName, item.TaskDescription, item.TaskGoal, item.CategoryNameSnapshot)
	if page := search(canary); page.Total != 0 {
		t.Fatalf("redacted label was searchable: %+v", page)
	}

	// Simulate a failed archive queued by a version that stored raw labels.
	if _, err := m.pg.Exec(`UPDATE task_archives SET state='archive_failed',metadata_redacted=false,
task_name=$2,task_description=$2,task_goal=$2,category_name_snapshot=$2 WHERE id=$1`, queued.ID, canary); err != nil {
		t.Fatal(err)
	}
	detail = readDetail()
	if detail.TaskName != "" || detail.TaskDescription != "" || detail.TaskGoal != "" || detail.CategoryNameSnapshot != "" {
		t.Fatalf("legacy labels were exposed: %+v", detail)
	}
	if page := search(canary); page.Total != 0 {
		t.Fatalf("legacy label was searchable: %+v", page)
	}
	page = search(task.ID)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != queued.ID ||
		page.Items[0].TaskName != "" || page.Items[0].TaskDescription != "" {
		t.Fatalf("legacy archive was not findable by task ID with hidden labels: %+v", page)
	}

	recorder = request(http.MethodPost, "/api/tasks/archive/batch", fmt.Sprintf(`{"task_ids":[%q]}`, task.ID))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("batch archive retry status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	detail = readDetail()
	if detail.State != db.ArchiveQueued {
		t.Fatalf("batch did not retry the failed archive: %+v", detail)
	}
	assertLabels("retried archive", detail.TaskName, detail.TaskDescription, detail.TaskGoal, detail.CategoryNameSnapshot)

	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestTaskArchiveRejectsUnreadableSecretAndKeepsOriginal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("archive secret failure", "archive fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()
	const canary = "canary-archive-original"
	if err := m.ensureTaskSecretsLoaded(taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskCredential(db.TaskCredential{
		TaskID: taskID, Role: "db", Kind: "password", SecretCipher: []byte("invalid fixture ciphertext"),
	}); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(m.dir, "tasks", task.ID, "archive-original.txt")
	if err := os.MkdirAll(filepath.Dir(original), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte(canary), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background()}
	if _, err := s.queueTaskArchiveForTask(taskID); err == nil || !strings.Contains(err.Error(), "脱敏") {
		t.Fatalf("archive enqueue did not reject unreadable credentials: %v", err)
	}
	if pending, err := m.pg.GetTaskArchiveByTask(taskID); err != nil || pending != nil {
		t.Fatalf("unreadable credentials left a queued archive: %+v, %v", pending, err)
	}
	// Simulate an older job already in the queue before the credential became unreadable.
	job, err := m.pg.QueueTaskArchive(taskID, func(db.TaskArchiveLabels) db.TaskArchiveLabels {
		return db.TaskArchiveLabels{}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err == nil || !strings.Contains(err.Error(), "脱敏") || strings.Contains(err.Error(), canary) {
		t.Fatalf("archive did not return a sanitized redaction failure: %v", err)
	}
	failed, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != db.ArchiveFailed {
		t.Fatalf("archive state: %+v, %v", failed, err)
	}
	if _, err := os.Stat(taskArchivePath(m.dir, job.ID, task.ID)); !os.IsNotExist(err) {
		t.Fatalf("archive was published: %v", err)
	}
	if got, err := os.ReadFile(original); err != nil || string(got) != canary {
		t.Fatalf("original was not retained: %v", err)
	}
}
