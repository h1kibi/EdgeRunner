package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/klauspost/compress/zstd"
)

func TestTaskArchivePackageFilesRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	explorationID := int64(73)
	taskFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	unrelatedTranscript := filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")
	const transcriptBody = `{"body":"transcript"}` + "\n"
	for path, body := range map[string]string{
		taskFile:            "task evidence",
		transcriptFile:      transcriptBody,
		unrelatedTranscript: "leave me hot",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskFile); !os.IsNotExist(err) {
		t.Fatalf("task file still hot after staging: %v", err)
	}
	if _, err := os.Stat(transcriptFile); !os.IsNotExist(err) {
		t.Fatalf("task transcript still hot after staging: %v", err)
	}
	if _, err := os.Stat(unrelatedTranscript); err != nil {
		t.Fatalf("unrelated transcript was staged: %v", err)
	}

	archivePath := taskArchivePath(dataDir, 1, taskID)
	streamPath := filepath.Join(stage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	streamBody := []byte("{\"id\":1,\"raw_request\":\"large\"}\n")
	if err := os.WriteFile(streamPath, streamBody, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
		StreamedTables: map[string]string{"llm_records": pgdb.TaskArchiveLLMRecordsPath},
	}
	original, compressed, checksum, err := (&Manager{}).writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if original == 0 || compressed == 0 || checksum == "" {
		t.Fatalf("invalid package metrics original=%d compressed=%d checksum=%q", original, compressed, checksum)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))); err != nil || !bytes.Equal(got, streamBody) {
		t.Fatalf("streamed LLM archive payload=%q err=%v", got, err)
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskArchiveInstallTarget{
		TaskID: 42, ExplorationID: explorationID, ArchiveID: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.commit(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{taskFile: "task evidence", transcriptFile: transcriptBody} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, err, want)
		}
	}
	if err := extractTaskArchivePackage(archivePath, "deadbeef", filepath.Join(dataDir, "bad-checksum")); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

// The package gets redacted workspace/transcript bytes while the staged
// originals remain untouched, so a later failure can roll the hot files back
// without losing or rewriting their content.
func TestTaskArchivePackageRedactsWithoutTouchingStagedOriginals(t *testing.T) {
	dataDir := t.TempDir()
	const canary = "canary-token-7f4c"
	const escapedCanary = "canary<transcript>8b2"
	taskID := "42"
	explorationID := int64(73)
	taskFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "notes.txt")
	binaryFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.bin")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	originals := map[string]string{
		taskFile:       "env token=" + canary + "\n",
		binaryFile:     "head\x00" + canary + "\x00tail",
		transcriptFile: `{"body":"canary\u003ctranscript\u003e8b2"}` + "\r\n" + `{"body":"canary-token-7f4c","body":"last value"}`,
	}
	for path, body := range originals {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(dataDir, 1, taskID)
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
	}
	m := &Manager{descriptionSecrets: map[int64][]string{42: {canary, escapedCanary}}}
	originalSize, _, checksum, err := m.writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}

	extracted := filepath.Join(dataDir, "extract")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.Stat(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	extractedSize := manifest.Size()
	for name, want := range map[string]string{
		filepath.Join("files", "tasks", taskID, "uploads", "notes.txt"):    "env token=[REDACTED]\n",
		filepath.Join("files", "tasks", taskID, "uploads", "evidence.bin"): "head\x00[REDACTED]\x00tail",
		filepath.Join("files", "transcripts", "exp73-worker-1.jsonl"):      `{"body":"[REDACTED]"}` + "\r\n" + `{"body":"last value"}`,
	} {
		got, err := os.ReadFile(filepath.Join(extracted, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("package member %s = %q, want %q", name, got, want)
		}
		extractedSize += int64(len(got))
	}
	if originalSize != extractedSize {
		t.Fatalf("package original size=%d, extracted payload size=%d", originalSize, extractedSize)
	}

	// Simulate a failure after package preparation: rollback must restore the
	// original hot bytes, not the redacted copy.
	if err := stage.rollback(); err != nil {
		t.Fatal(err)
	}
	for path, want := range originals {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("rollback changed %s: got=%q err=%v want=%q", path, got, err, want)
		}
	}
}

func TestTaskArchivePackageRejectsSensitiveMembers(t *testing.T) {
	const canary = "canary-token-7f4c"
	m := &Manager{descriptionSecrets: map[int64][]string{42: {canary}}}
	for _, tc := range []struct{ name, member, body string }{
		{"empty file name", "files/tasks/42/" + canary + ".txt", ""},
		{"directory name", "files/tasks/42/" + canary + "/notes.txt", "ordinary notes"},
		{"malformed transcript", "files/transcripts/exp1-worker.jsonl", `{"body":`},
		{"secret in transcript key", "files/transcripts/exp1-worker.jsonl", `{"canary-token\u002d7f4c":"value"}`},
		{"evidence body", "evidence/blobs/evidence.bin", "prefix\x00" + canary},
		{"inline traffic body", "traffic/traffic.json", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			payload := filepath.Join(dir, "payload")
			member := filepath.Join(payload, filepath.FromSlash(tc.member))
			body := []byte(tc.body)
			if tc.member == "traffic/traffic.json" {
				var err error
				body, err = json.Marshal(traffic.ArchiveSnapshot{
					Version: 1, Exchanges: []traffic.ArchiveExchange{{RespBody: []byte(canary)}},
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Dir(member), archiveDirMode); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(member, body, archiveFileMode); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "task.tar.zst")
			snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
			if _, _, _, err := m.writeTaskArchivePackage(path, payload, snapshot); err == nil || strings.Contains(err.Error(), canary) {
				t.Fatalf("expected a secret-free rejection, got %v", err)
			}
			for _, output := range []string{path, path + ".partial"} {
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatalf("rejected archive left %s: %v", output, err)
				}
			}
			if got, err := os.ReadFile(member); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("source member changed: %v", err)
			}
		})
	}
}

func TestTaskArchivePackageSkipsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(payload, "keep.txt")
	if err := os.WriteFile(regular, []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	// 工作目录里出现的符号链接应被跳过，而不是让整个归档失败。
	if err := os.Symlink(regular, filepath.Join(payload, "link.txt")); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, checksum, err := (&Manager{}).writeTaskArchivePackage(archivePath, payload, snapshot)
	if err != nil {
		t.Fatalf("archive should skip symlink, not fail: %v", err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, "keep.txt")); err != nil || string(got) != "keep me" {
		t.Fatalf("regular file not archived: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink should have been skipped, but link.txt exists: %v", err)
	}
}

func TestTaskArchiveStageJournalRollsBackInterruptedMoves(t *testing.T) {
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	for _, path := range []string{taskFile, transcriptFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 9, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Moves) != 2 {
		t.Fatalf("journal moves=%d, want 2", len(journal.Moves))
	}
	recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: journal}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, transcriptFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("interrupted archive did not restore %s: %v", path, err)
		}
	}
}

func TestTaskArchiveRestoreJournalRollsBackInterruptedInstall(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, taskArchiveInstallTarget{
		TaskID: 42, ExplorationID: 73, ArchiveID: 11,
	})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	if _, err := os.Stat(destination); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(extracted, "restore-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveRestoreJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if journal.ArchiveID != 11 || len(journal.Moves) != 1 {
		t.Fatalf("unexpected restore journal: %+v", journal)
	}
	recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: journal.Moves}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("hot destination remains after restore rollback: %v", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("restore source=%q err=%v", got, err)
	}
}

// A package whose transcript set belongs to another exploration must not install,
// even when its workspace directory matches the restoring task.
func TestTaskArchiveRestoreRejectsForeignTranscript(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "extract")
	taskFile := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	foreign := filepath.Join(extracted, "files", "transcripts", "exp74-worker-1.jsonl")
	for path, body := range map[string]string{taskFile: "evidence", foreign: "foreign"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, taskArchiveInstallTarget{
		TaskID: 42, ExplorationID: 73, ArchiveID: 9,
	})
	if err == nil {
		t.Fatal("foreign transcript was accepted")
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, "tasks", "42")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected restore still installed the task workspace: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")); !os.IsNotExist(statErr) {
		t.Fatalf("rejected restore still installed the foreign transcript: %v", statErr)
	}
}

func TestTaskArchiveDeletePackageCanResumeFromStagedPath(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	got, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err != nil || !moved || got != staged {
		t.Fatalf("resume staged package path=%q moved=%v err=%v", got, moved, err)
	}
}

func TestTaskArchivePackageRejectsTraversal(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "malicious.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := extractTaskArchivePackage(path, "", root); err == nil {
		t.Fatal("path traversal archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal wrote outside destination: %v", err)
	}
}
