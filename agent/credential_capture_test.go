package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestExtractCredentialCandidatePatterns(t *testing.T) {
	cases := []struct {
		name   string
		text   string
		fields credentialCaptureFields
		want   string
		kind   string
	}{
		{"json", `{"username":"admin","password":"JsonP@ss1"}`, credentialCaptureFields{Username: "admin"}, "JsonP@ss1", "password"},
		{"kv", "DB_USER=app\nDB_PASSWORD=KvP@ss2\n", credentialCaptureFields{}, "KvP@ss2", "password"},
		{"url", "dsn: http://admin:UrlPss3@10.0.0.5/app", credentialCaptureFields{Username: "admin"}, "UrlPss3", "password"},
		{"sql", "INSERT INTO users (username, password) VALUES ('admin','SqlP@ss4')", credentialCaptureFields{Username: "admin"}, "SqlP@ss4", "password"},
		{"ssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", credentialCaptureFields{}, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "ssh_key"},
		{"ntlm", "hash: 0123456789abcdef0123456789abcdef", credentialCaptureFields{Kind: "hash"}, "0123456789abcdef0123456789abcdef", "hash"},
	}
	for _, tc := range cases {
		secret, kind := extractCredentialCandidate(tc.text, tc.fields)
		if secret != tc.want || kind != tc.kind {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", tc.name, secret, kind, tc.want, tc.kind)
		}
	}
}

func TestAutoCaptureCredentialFromArtifacts(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "i7")
	if err := os.MkdirAll(filepath.Join(runDir, "cmd-output"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "app config\nDB_USER=app\nDB_PASSWORD=ArtifactP@ss\n"
	if err := os.WriteFile(filepath.Join(runDir, "cmd-output", "output-1.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	creds := newFakeCredentialService()
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(9)
	ts.SetCredentialService(creds)
	ts.SetArtifactRoots(runDir, dir)

	saved, sourceRef, err := ts.autoCaptureCredential(credentialCaptureFields{Role: "db", Kind: "password", Username: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if sourceRef != "artifact:cmd-output/output-1.txt" {
		t.Fatalf("sourceRef = %q", sourceRef)
	}
	if creds.secrets[saved.ID] != "ArtifactP@ss" {
		t.Fatalf("secret not stored: %q", creds.secrets[saved.ID])
	}
}

func TestAutoCaptureCredentialIgnoresModelText(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capture model text", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "capture"}, 0, nil, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "worker", Kind: "result",
		Summary: "model summary", Detail: "password=Hallucinated123",
	}); err != nil {
		t.Fatal(err)
	}
	creds := newFakeCredentialService()
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetCredentialService(creds)
	ts.SetOwnerNode(intent)

	if _, _, err := ts.autoCaptureCredential(credentialCaptureFields{Role: "admin", Kind: "password"}); err == nil {
		t.Fatal("model text must not be treated as credential evidence")
	}
	if len(creds.items) != 0 {
		t.Fatalf("credential captured from model text: %+v", creds.items)
	}
}

func TestAutoCaptureCredentialSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "i7")
	outside := filepath.Join(dir, "outside.txt")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("password=OutsideP@ss\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(runDir, "linked.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	creds := newFakeCredentialService()
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(9)
	ts.SetCredentialService(creds)
	ts.SetArtifactRoots(runDir, dir)

	if _, _, err := ts.autoCaptureCredential(credentialCaptureFields{Role: "db", Kind: "password"}); err == nil {
		t.Fatal("symlink target was read during artifact capture")
	}
	if len(creds.items) != 0 {
		t.Fatalf("credential captured through symlink: %+v", creds.items)
	}
}

func TestAutoCaptureCredentialFromRecentSteps(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("capture activity", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.10.10.10", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.AddIntent(map[string]any{"summary": "capture"}, 0, []int64{assetID}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := store.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: "read app config",
		Detail:  "username=admin\npassword=StepP@ss5\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	creds := newFakeCredentialService()
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCredentialService(creds)
	ts.SetOwnerNode(intent)

	saved, sourceRef, err := ts.autoCaptureCredential(credentialCaptureFields{Role: "admin", Kind: "password", Username: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if sourceRef != "activity:"+itoa64(activityID) {
		t.Fatalf("sourceRef = %q want activity:%d", sourceRef, activityID)
	}
	if saved.SourceAssetID == nil || *saved.SourceAssetID != assetID {
		t.Fatalf("source asset = %v want %d", saved.SourceAssetID, assetID)
	}
	if creds.secrets[saved.ID] != "StepP@ss5" {
		t.Fatalf("secret = %q", creds.secrets[saved.ID])
	}
	if !strings.HasPrefix(sourceRef, "activity:") {
		t.Fatalf("sourceRef = %q", sourceRef)
	}
}
