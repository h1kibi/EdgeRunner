package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// credentialCaptureFields is the caller-provided metadata used to pick the right
// secret out of recent output.
type credentialCaptureFields struct {
	Role     string
	Kind     string
	Username string
	Endpoint string
	Protocol string
}

var (
	sshPrivateKeyRE = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// Userinfo passwords in URLs: scheme://user:password@host
	urlCredentialRE  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]{1,128}:([^@\s/]{1,256})@`)
	jsonCredentialRE = regexp.MustCompile(`(?i)"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token)"\s*:\s*"([^"]{1,512})"`)
	// key=value / key: value in configs and env dumps.
	keyValueCredentialRE = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token)\s*[=:]\s*("[^"\r\n]{1,512}"|'[^'\r\n]{1,512}'|[^\s"',;\r\n]{1,512})`)
	ntlmHashRE           = regexp.MustCompile(`\b[a-fA-F0-9]{32}\b`)
	sqlInsertRE          = regexp.MustCompile(`(?is)\binsert\s+into\s+[^(]+\(([^)]{1,512})\)\s*values\s*\(([^)]{1,1000})\)`)
	credentialColumnRE   = regexp.MustCompile(`(?i)(pass|pwd|secret|token|hash|key)`)
)

func captureKind(explicit, inferred string) string {
	switch strings.ToLower(strings.TrimSpace(explicit)) {
	case "password", "ssh_key", "token", "hash", "totp", "cookie":
		return strings.ToLower(strings.TrimSpace(explicit))
	}
	if inferred != "" {
		return inferred
	}
	return "password"
}

// extractCredentialCandidate finds one verbatim secret in untrusted text. It
// never returns a value that is not present in the text; callers still pass it
// through StoreCandidate for encryption.
func extractCredentialCandidate(text string, fields credentialCaptureFields) (secret, kind string) {
	if strings.TrimSpace(text) == "" {
		return "", ""
	}
	if m := sshPrivateKeyRE.FindString(text); m != "" && db.VerifyCredentialInSourceText(text, m) {
		return m, "ssh_key"
	}
	if strings.EqualFold(fields.Kind, "hash") || strings.EqualFold(fields.Kind, "ntlm_hash") {
		if m := ntlmHashRE.FindString(text); m != "" && db.VerifyCredentialInSourceText(text, m) {
			return m, "hash"
		}
	}
	if m := urlCredentialRE.FindStringSubmatch(text); len(m) == 2 && db.VerifyCredentialInSourceText(text, m[1]) {
		return m[1], captureKind(fields.Kind, "password")
	}
	if m := jsonCredentialRE.FindStringSubmatch(text); len(m) == 2 && db.VerifyCredentialInSourceText(text, m[1]) {
		return m[1], captureKind(fields.Kind, "password")
	}
	if m := sqlInsertCredential(text); m != "" {
		return m, captureKind(fields.Kind, "password")
	}
	if m := keyValueCredentialRE.FindStringSubmatch(text); len(m) == 2 {
		value := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if value != "" && db.VerifyCredentialInSourceText(text, value) {
			return value, captureKind(fields.Kind, "password")
		}
	}
	if m := ntlmHashRE.FindString(text); m != "" && db.VerifyCredentialInSourceText(text, m) {
		return m, "hash"
	}
	return "", ""
}

// sqlInsertCredential extracts the value paired with a credential-looking column
// from a simple INSERT ... (cols) VALUES (vals) seed.
func sqlInsertCredential(text string) string {
	m := sqlInsertRE.FindStringSubmatch(text)
	if len(m) != 3 {
		return ""
	}
	columns := splitSQLList(m[1])
	values := splitSQLList(m[2])
	for i, column := range columns {
		if i >= len(values) {
			break
		}
		name := strings.ToLower(strings.Trim(strings.TrimSpace(column), "\"`"))
		if !credentialColumnRE.MatchString(name) {
			continue
		}
		value := unquoteSQLValue(values[i])
		if value != "" && db.VerifyCredentialInSourceText(text, value) {
			return value
		}
	}
	return ""
}

func splitSQLList(raw string) []string {
	var out []string
	var current strings.Builder
	quote := rune(0)
	escaped := false
	for _, r := range raw {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\' && quote != 0:
			current.WriteRune(r)
			escaped = true
		case quote != 0:
			current.WriteRune(r)
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
			current.WriteRune(r)
		case r == ',':
			out = append(out, strings.TrimSpace(current.String()))
			current.Reset()
		default:
			current.WriteRune(r)
		}
	}
	if strings.TrimSpace(current.String()) != "" {
		out = append(out, strings.TrimSpace(current.String()))
	}
	return out
}

func unquoteSQLValue(value string) string {
	v := strings.TrimSpace(value)
	if len(v) >= 2 {
		if (v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"') {
			v = v[1 : len(v)-1]
		}
	}
	v = strings.ReplaceAll(v, "''", "'")
	return strings.TrimSpace(v)
}

// autoCaptureCredential searches the current intent's recent steps, then its
// artifact directory, for a verbatim secret matching the caller's metadata.
func (t *ToolSet) autoCaptureCredential(fields credentialCaptureFields) (db.TaskCredential, string, error) {
	if t == nil || t.creds == nil || t.taskID <= 0 {
		return db.TaskCredential{}, "", errors.New("凭据服务未配置")
	}
	if t.ts != nil {
		activities, err := t.ts.RecentActivities(t.ownerNode, 20)
		if err != nil {
			return db.TaskCredential{}, "", fmt.Errorf("读取最近执行步骤失败：%w", err)
		}
		for _, activity := range activities {
			// Only tool output is evidence of a real secret; model text, usage
			// rows and summaries can repeat fabricated or quoted values.
			if activity.Kind != "tool_result" {
				continue
			}
			text := activity.Summary + "\n" + activity.Detail
			if fields.Username != "" && !db.VerifyCredentialInSourceText(text, fields.Username) {
				continue
			}
			secret, kind := extractCredentialCandidate(text, fields)
			if secret == "" {
				continue
			}
			in := captureCredentialRecord(fields, kind)
			source := activity.ID
			in.SourceActivityID = &source
			saved, err := t.creds.StoreCandidate(t.taskID, in, secret)
			if err != nil {
				return db.TaskCredential{}, "", fmt.Errorf("加密写入凭据失败：%w", err)
			}
			return saved, fmt.Sprintf("activity:%d", activity.ID), nil
		}
	}
	if secret, kind, rel := t.captureFromArtifacts(fields); secret != "" {
		saved, err := t.creds.StoreCandidate(t.taskID, captureCredentialRecord(fields, kind), secret)
		if err != nil {
			return db.TaskCredential{}, "", err
		}
		return saved, "artifact:" + rel, nil
	}
	return db.TaskCredential{}, "", errors.New("未在最近 20 条步骤或本意图产物中找到逐字凭据；请用 record_fact 的 credential_candidates 显式提交")
}

func captureCredentialRecord(fields credentialCaptureFields, kind string) db.TaskCredential {
	return db.TaskCredential{
		Role:     strings.TrimSpace(fields.Role),
		Kind:     captureKind(fields.Kind, kind),
		Username: strings.TrimSpace(fields.Username),
		Endpoint: strings.TrimSpace(fields.Endpoint),
		Protocol: strings.TrimSpace(fields.Protocol),
		Health:   "unknown",
	}
}

func (t *ToolSet) captureFromArtifacts(fields credentialCaptureFields) (secret, kind, rel string) {
	if len(t.artifactRoots) == 0 || strings.TrimSpace(t.artifactRoots[0]) == "" {
		return "", "", ""
	}
	root := t.artifactRoots[0]
	scanned := 0
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry == nil {
			return nil
		}
		if entry.IsDir() {
			relative, _ := filepath.Rel(root, path)
			if relative != "." && strings.Count(filepath.ToSlash(relative), "/") >= 2 {
				return filepath.SkipDir
			}
			return nil
		}
		// Artifact directories are task-writable (Bash runs on the host); never
		// follow a symlink out of the run directory.
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if scanned >= 20 {
			return filepath.SkipAll
		}
		info, statErr := entry.Info()
		if statErr != nil || info.Size() > 1<<20 {
			return nil
		}
		file, openErr := os.Open(path)
		if openErr != nil {
			return nil
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 64<<10))
		_ = file.Close()
		if readErr != nil {
			return nil
		}
		scanned++
		text := string(data)
		if fields.Username != "" && !db.VerifyCredentialInSourceText(text, fields.Username) {
			return nil
		}
		found, foundKind := extractCredentialCandidate(text, fields)
		if found == "" {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		secret, kind, rel = found, foundKind, filepath.ToSlash(relative)
		return filepath.SkipAll
	})
	return secret, kind, rel
}
