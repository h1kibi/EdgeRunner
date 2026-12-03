package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func callAgentTool(t *testing.T, tool actool.CoreTool, payload any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s transport error: %v", tool.Name(), err)
	}
	return res
}

func TestPythonExecRunsWithoutShellQuoting(t *testing.T) {
	if _, _, err := findPythonInterpreter(); err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"code": `print("hello \"quoted\" 世界")`,
	})
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("python_exec failed: %s", text)
	}
	if !strings.Contains(text, `hello "quoted" 世界`) {
		t.Fatalf("output missing: %s", text)
	}
	leftovers, _ := filepath.Glob(filepath.Join(root, "shared", "exec", "py-*.py"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary script left behind: %v", leftovers)
	}
	for _, sub := range []string{"scripts", "exec", "downloads", "evidence"} {
		if fi, err := os.Stat(filepath.Join(root, "shared", sub)); err != nil || !fi.IsDir() {
			t.Fatalf("shared/%s not created: %v", sub, err)
		}
	}
}

func TestPythonExecTimeoutReclaimsProcess(t *testing.T) {
	if _, _, err := findPythonInterpreter(); err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	start := time.Now()
	res := callAgentTool(t, ts.pythonExec(), map[string]any{
		"code":       "import time\ntime.sleep(30)\n",
		"timeout_ms": 1000,
	})
	elapsed := time.Since(start)
	if !res.IsError {
		t.Fatalf("timeout was not reported: %s", res.Flatten())
	}
	if elapsed > 15*time.Second {
		t.Fatalf("timeout took %s; the process tree was not reclaimed promptly", elapsed)
	}
	if !strings.Contains(res.Flatten(), "timed_out") {
		t.Fatalf("result does not mention the timeout: %s", res.Flatten())
	}
}

func TestReadOutputTruncatesVeryLongLine(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "downloads"), 0o755); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("minified-js-", 1<<17) // > 1 MiB on one line
	body := long + "\ntail-after-long-line\n"
	if err := os.WriteFile(filepath.Join(root, "downloads", "app.min.js"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	res := callAgentTool(t, ts.readOutput(), map[string]any{
		"file":  "downloads/app.min.js",
		"lines": 2,
	})
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("read_output failed on a long line: %s", text)
	}
	if !strings.Contains(text, "[line truncated]") {
		t.Fatalf("long line was not marked: %s", text)
	}
	if !strings.Contains(text, "tail-after-long-line") {
		t.Fatalf("line after the oversized one was not read: %s", text)
	}
	if !strings.Contains(text, "<UNTRUSTED_TOOL_OUTPUT") {
		t.Fatalf("downloads/ content was not wrapped: %s", text)
	}
}

func TestReadOutputRejectsTraversalAndSymlinkEscape(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "task")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("outside-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	for _, name := range []string{"../secret.txt", filepath.Join(parent, "secret.txt"), "..\\secret.txt"} {
		res := callAgentTool(t, ts.readOutput(), map[string]any{"file": name})
		if !res.IsError || strings.Contains(res.Flatten(), "outside-secret") {
			t.Fatalf("path %q was not rejected: isErr=%v text=%s", name, res.IsError, res.Flatten())
		}
	}

	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(filepath.Join(parent, "secret.txt"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	res := callAgentTool(t, ts.readOutput(), map[string]any{"file": "link.txt"})
	if !res.IsError || strings.Contains(res.Flatten(), "outside-secret") {
		t.Fatalf("symlink escape was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
}

func TestReadOutputFallsBackToIntentSubdir(t *testing.T) {
	parent := t.TempDir()
	taskDir := filepath.Join(parent, "task")
	intentDir := filepath.Join(taskDir, "i16454")
	for _, dir := range []string{
		filepath.Join(intentDir, "cmd-output"),
		filepath.Join(taskDir, "shared", "evidence"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(intentDir, "cmd-output", "output-1.txt"):  "intent command output\n",
		filepath.Join(intentDir, "http-1.body"):                 "<html>intent body</html>\n",
		filepath.Join(taskDir, "shared", "evidence", "out.log"): "task evidence\n",
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(intentDir, taskDir)

	for _, tc := range []struct {
		file     string
		want     string
		wantFile string
	}{
		{"cmd-output/output-1.txt", "intent command output", "i16454/cmd-output/output-1.txt"},
		{"http-1.body", "<html>intent body</html>", "i16454/http-1.body"},
		{"i16454/cmd-output/output-1.txt", "intent command output", "i16454/cmd-output/output-1.txt"},
		{"shared/evidence/out.log", "task evidence", "shared/evidence/out.log"},
	} {
		res := callAgentTool(t, ts.readOutput(), map[string]any{"file": tc.file})
		text := res.Flatten()
		if res.IsError {
			t.Fatalf("read_output(%q) failed: %s", tc.file, text)
		}
		if !strings.Contains(text, tc.want) || !strings.Contains(text, "file: "+tc.wantFile) {
			t.Fatalf("read_output(%q) = %s, want file %s with %q", tc.file, text, tc.wantFile, tc.want)
		}
	}
	body := callAgentTool(t, ts.readOutput(), map[string]any{"file": "http-1.body"}).Flatten()
	if !strings.Contains(body, "<UNTRUSTED_TOOL_OUTPUT") {
		t.Fatalf("intent response body was not wrapped: %s", body)
	}

	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("outside-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := callAgentTool(t, ts.readOutput(), map[string]any{"file": "../secret.txt"})
	if !res.IsError || strings.Contains(res.Flatten(), "outside-secret") {
		t.Fatalf("traversal was not rejected: %s", res.Flatten())
	}
	link := filepath.Join(taskDir, "link.txt")
	if err := os.Symlink(filepath.Join(parent, "secret.txt"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	res = callAgentTool(t, ts.readOutput(), map[string]any{"file": "link.txt"})
	if !res.IsError || strings.Contains(res.Flatten(), "outside-secret") {
		t.Fatalf("symlink escape was not rejected in dual-root mode: %s", res.Flatten())
	}
}

func TestCleanupSharedExecDirPreservesScriptsAndEvidence(t *testing.T) {
	taskDir := t.TempDir()
	if err := ensureSharedDirs(taskDir); err != nil {
		t.Fatal(err)
	}
	execFile := filepath.Join(taskDir, "shared", "exec", "py-leftover.py")
	scriptFile := filepath.Join(taskDir, "shared", "scripts", "helper.py")
	downloadFile := filepath.Join(taskDir, "shared", "downloads", "archive.tar")
	evidenceFile := filepath.Join(taskDir, "shared", "evidence", "py-out-1.log")
	for path, content := range map[string]string{
		execFile:     "print(1)\n",
		scriptFile:   "print('keep script')\n",
		downloadFile: "raw-bytes",
		evidenceFile: "captured-evidence\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	CleanupSharedExecDir(taskDir)
	CleanupSharedExecDir("")

	if _, err := os.Stat(execFile); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, stat err=%v", execFile, err)
	}
	if fi, err := os.Stat(filepath.Join(taskDir, "shared", "exec")); err != nil || !fi.IsDir() {
		t.Fatalf("shared/exec directory itself must remain intact: err=%v", err)
	}
	for _, kept := range []string{scriptFile, downloadFile, evidenceFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected %s to remain untouched: %v", kept, err)
		}
	}
}

func TestReadOutputAcceptsAbsolutePathInsideRoot(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "shared", "evidence", "task-output.log")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("inside-root-output\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	res := callAgentTool(t, ts.readOutput(), map[string]any{"file": filepath.Clean(target)})
	text := res.Flatten()
	if res.IsError || !strings.Contains(text, "inside-root-output") {
		t.Fatalf("absolute path inside the task root was rejected: %s", text)
	}
	if !strings.Contains(text, "file: shared/evidence/task-output.log") {
		t.Fatalf("absolute path was not reported relative to the root: %s", text)
	}
}

func TestReadOutputRejectsAbsolutePathOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "task")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(parent, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(nil, "")
	ts.SetArtifactRoots(root)

	res := callAgentTool(t, ts.readOutput(), map[string]any{"file": filepath.Clean(secret)})
	if !res.IsError || strings.Contains(res.Flatten(), "outside-secret") {
		t.Fatalf("absolute path outside the root was not rejected: isErr=%v text=%s", res.IsError, res.Flatten())
	}
}
