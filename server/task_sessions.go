package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const maxTaskSessionBody = 128 << 10

type taskSessionDTO struct {
	db.TaskSession
	CookiePresent bool `json:"cookie_present"`
}

type taskSessionUpsertRequest struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	Tenant       string `json:"tenant"`
	CredentialID *int64 `json:"credential_id"`
	ExpiresAt    string `json:"expires_at"`
	Operator     string `json:"operator"`
	Reason       string `json:"reason"`
	Cookie       string `json:"cookie"`
	Domain       string `json:"domain"`
	Cookies      string `json:"cookies"`
}

type operatorCookieRow struct {
	Domain      string
	IncludeSubs bool
	Path        string
	Secure      bool
	Expires     int64
	Name        string
	Value       string
	HTTPOnly    bool
}

var cookieNamePattern = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_|~-]+$`)

func (s *Server) taskSessionDir(taskID int64) string {
	return filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
}

func taskSessionCookiePath(taskDir, cookieFile string) (string, error) {
	cookieFile = strings.TrimSpace(cookieFile)
	if cookieFile == "" {
		return "", nil
	}
	if strings.ContainsAny(cookieFile, "\\\x00\r\n") {
		return "", errors.New("会话 Cookie 文件路径不合法")
	}
	clean := path.Clean(cookieFile)
	if clean != cookieFile || !strings.HasPrefix(clean, "cookies/") || !strings.HasSuffix(clean, ".cookies") {
		return "", errors.New("会话 Cookie 文件路径不合法")
	}
	full := filepath.Join(taskDir, filepath.FromSlash(clean))
	rel, err := filepath.Rel(taskDir, full)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("会话 Cookie 文件路径不合法")
	}
	return full, nil
}

func (s *Server) taskSessionCookiePresent(taskDir string, meta db.TaskSession) bool {
	full, err := taskSessionCookiePath(taskDir, meta.CookieFile)
	if err != nil || full == "" {
		return false
	}
	info, err := os.Stat(full)
	return err == nil && info.Mode().IsRegular()
}

// taskSessions lists operator-injected session metadata for one task. Cookie
// file contents are never read into the response.
func (s *Server) taskSessions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	sessions, err := s.m.pg.ListTaskSessions(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	taskDir := s.taskSessionDir(taskID)
	items := make([]taskSessionDTO, 0, len(sessions))
	for _, item := range sessions {
		items = append(items, taskSessionDTO{
			TaskSession:   item,
			CookiePresent: s.taskSessionCookiePresent(taskDir, item),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": items})
}

func (s *Server) taskSessionResponse(taskID int64, meta db.TaskSession) taskSessionDTO {
	return taskSessionDTO{
		TaskSession:   meta,
		CookiePresent: s.taskSessionCookiePresent(s.taskSessionDir(taskID), meta),
	}
}

// upsertTaskSession creates or updates one operator session. Cookie input is
// either a Cookie header with domain or Netscape cookies.txt text; metadata-only
// updates omit both and keep the existing cookie file.
func (s *Server) upsertTaskSession(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	body, err := readTaskSessionBody(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req taskSessionUpsertRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if err := db.ValidateTaskSessionName(name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hasHeaderInput := req.Cookie != ""
	hasNetscapeInput := req.Cookies != ""
	if hasHeaderInput && hasNetscapeInput {
		writeErr(w, http.StatusBadRequest, "cookie 与 cookies 只能提供一个")
		return
	}
	var cookieContent []byte
	if hasHeaderInput {
		domain := strings.TrimSpace(req.Domain)
		if domain == "" {
			writeErr(w, http.StatusBadRequest, "提供 Cookie 头时必须填写 domain")
			return
		}
		rows, err := parseCookieHeaderRows(req.Cookie, domain)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cookieContent = formatOperatorCookieFile(rows)
	}
	if hasNetscapeInput {
		rows, err := parseNetscapeCookieRows(req.Cookies)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cookieContent = formatOperatorCookieFile(rows)
	}
	hasCookie := hasHeaderInput || hasNetscapeInput

	var expiresAt *time.Time
	if raw := strings.TrimSpace(req.ExpiresAt); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "expires_at 必须使用 RFC3339 格式")
			return
		}
		expiresAt = &parsed
	}
	if req.CredentialID != nil {
		if *req.CredentialID <= 0 {
			writeErr(w, http.StatusBadRequest, "credential_id 不合法")
			return
		}
		credential, err := s.m.pg.GetTaskCredential(taskID, *req.CredentialID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if credential == nil {
			writeErr(w, http.StatusBadRequest, "credential_id 不存在或不属于当前任务")
			return
		}
	}

	operator := auditOperator(r, req.Operator)
	reason := strings.TrimSpace(req.Reason)
	cookieFile := ""
	if hasCookie {
		cookieFile = "cookies/" + name + ".cookies"
	}
	meta := db.TaskSession{
		TaskID:       taskID,
		Name:         name,
		Role:         req.Role,
		Tenant:       req.Tenant,
		CredentialID: req.CredentialID,
		ExpiresAt:    expiresAt,
		CookieFile:   cookieFile,
		Operator:     operator,
		Reason:       reason,
	}
	cookiePath := ""
	existedBefore := false
	if hasCookie {
		taskDir := s.taskSessionDir(taskID)
		cookiePath, err = taskSessionCookiePath(taskDir, cookieFile)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if info, statErr := os.Stat(cookiePath); statErr == nil && info.Mode().IsRegular() {
			existedBefore = true
		}
		if err := writeOperatorCookieFile(cookiePath, cookieContent); err != nil {
			writeErr(w, http.StatusInternalServerError, "写入会话 Cookie 文件失败："+err.Error())
			return
		}
	}
	session, err := s.m.pg.UpsertTaskSessionWithAudit(meta, hasCookie, operator, reason)
	if err != nil {
		if hasCookie && !existedBefore {
			_ = os.Remove(cookiePath)
		}
		if errors.Is(err, db.ErrTaskSessionInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": s.taskSessionResponse(taskID, session)})
}

// invalidateTaskSession marks a session invalidated, removes its cookie file so
// http_request/curl stop using it, and keeps metadata for audit.
func (s *Server) invalidateTaskSession(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	name := strings.TrimSpace(r.PathValue("session"))
	if err := db.ValidateTaskSessionName(name); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Operator string `json:"operator"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	operator := auditOperator(r, req.Operator)
	reason := strings.TrimSpace(req.Reason)

	existing, err := s.m.pg.GetTaskSession(taskID, name)
	if errors.Is(err, db.ErrTaskSessionNotFound) {
		writeErr(w, http.StatusNotFound, "会话不存在")
		return
	}
	if errors.Is(err, db.ErrTaskSessionInvalid) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	taskDir := s.taskSessionDir(taskID)
	if full, err := taskSessionCookiePath(taskDir, existing.CookieFile); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	} else if full != "" {
		if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
			writeErr(w, http.StatusInternalServerError, "删除会话 Cookie 文件失败："+err.Error())
			return
		}
	}
	session, err := s.m.pg.InvalidateTaskSession(taskID, name, operator, reason)
	if errors.Is(err, db.ErrTaskSessionNotFound) {
		writeErr(w, http.StatusNotFound, "会话不存在")
		return
	}
	if errors.Is(err, db.ErrTaskSessionInvalid) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": s.taskSessionResponse(taskID, session)})
}

func readTaskSessionBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskSessionBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, errors.New("请求体读取失败或超过大小限制")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, errors.New("请求体不能为空")
	}
	return body, nil
}

func rejectCookieControlChars(text, label string) error {
	for _, r := range text {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return fmt.Errorf("%s 包含非法控制字符", label)
		}
	}
	return nil
}

// normalizeOperatorCookieDomain accepts a hostname or IP address and returns the
// canonical cookie domain plus whether subdomains are included.
func normalizeOperatorCookieDomain(raw string) (string, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, errors.New("domain 不能为空")
	}
	includeSubs := false
	if strings.HasPrefix(raw, ".") {
		includeSubs = true
		raw = raw[1:]
	}
	raw = strings.TrimSuffix(raw, ".")
	if raw == "" {
		return "", false, errors.New("domain 不合法")
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	if strings.ContainsAny(raw, " \t\r\n/\\?#@") {
		return "", false, errors.New("domain 不合法")
	}
	if ip := net.ParseIP(raw); ip != nil {
		return strings.ToLower(ip.String()), includeSubs, nil
	}
	if len(raw) > 253 {
		return "", false, errors.New("domain 过长")
	}
	labels := strings.Split(raw, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false, errors.New("domain 不合法")
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return "", false, errors.New("domain 不合法")
			}
		}
	}
	return strings.ToLower(raw), includeSubs, nil
}

func parseCookieHeaderRows(header, domain string) ([]operatorCookieRow, error) {
	if strings.ContainsAny(header, "\r\n\x00") {
		return nil, errors.New("cookie 包含非法换行或控制字符")
	}
	if strings.TrimSpace(header) == "" {
		return nil, errors.New("cookie 不能为空")
	}
	host, includeSubs, err := normalizeOperatorCookieDomain(domain)
	if err != nil {
		return nil, err
	}
	rows := []operatorCookieRow{}
	index := map[string]int{}
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.Index(part, "=")
		if eq <= 0 {
			return nil, errors.New("cookie 项格式错误，需要 name=value 形式")
		}
		name := strings.TrimSpace(part[:eq])
		value := strings.TrimSpace(part[eq+1:])
		if !cookieNamePattern.MatchString(name) {
			return nil, errors.New("cookie 名称不合法")
		}
		if err := rejectCookieControlChars(value, "cookie"); err != nil {
			return nil, err
		}
		if strings.Contains(value, "\t") {
			return nil, errors.New("cookie 包含非法制表符")
		}
		row := operatorCookieRow{
			Domain: host, IncludeSubs: includeSubs, Path: "/", Expires: 0,
			Name: name, Value: value,
		}
		if i, ok := index[name]; ok {
			rows[i] = row
			continue
		}
		index[name] = len(rows)
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, errors.New("cookie 不能为空")
	}
	return rows, nil
}

func parseNetscapeCookieRows(text string) ([]operatorCookieRow, error) {
	if strings.ContainsAny(text, "\r\n") {
		// CRLF is normal in copied files; normalize before validating control chars.
		text = strings.ReplaceAll(text, "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
	}
	if strings.ContainsRune(text, 0) {
		return nil, errors.New("cookies 包含非法控制字符")
	}
	lines := strings.Split(text, "\n")
	rows := []operatorCookieRow{}
	index := map[string]int{}
	for i, line := range lines {
		lineNum := i + 1
		if strings.TrimSpace(line) == "" {
			continue
		}
		httpOnly := false
		const prefix = "#HttpOnly_"
		if len(line) >= len(prefix) && strings.EqualFold(line[:len(prefix)], prefix) {
			httpOnly = true
			line = line[len(prefix):]
		} else if strings.HasPrefix(line, "#") {
			continue
		}
		for _, r := range line {
			if (r < 0x20 && r != '\t') || r == 0x7f {
				return nil, fmt.Errorf("cookies 第 %d 行包含非法控制字符", lineNum)
			}
		}
		cols := strings.Split(line, "\t")
		if len(cols) == 6 {
			cols = append(cols, "")
		}
		if len(cols) != 7 {
			return nil, fmt.Errorf("cookies 第 %d 行不是 7 列 Netscape 格式", lineNum)
		}
		host, dotSubs, err := normalizeOperatorCookieDomain(strings.TrimSpace(cols[0]))
		if err != nil {
			return nil, fmt.Errorf("cookies 第 %d 行 domain 不合法", lineNum)
		}
		includeSubs, ok := parseCookieBool(cols[1])
		if !ok {
			return nil, fmt.Errorf("cookies 第 %d 行 includeSubdomains 必须是 TRUE 或 FALSE", lineNum)
		}
		pathValue := cols[2]
		if pathValue == "" {
			pathValue = "/"
		}
		if !strings.HasPrefix(pathValue, "/") {
			return nil, fmt.Errorf("cookies 第 %d 行 path 必须以 / 开头", lineNum)
		}
		secure, ok := parseCookieBool(cols[3])
		if !ok {
			return nil, fmt.Errorf("cookies 第 %d 行 secure 必须是 TRUE 或 FALSE", lineNum)
		}
		expires, err := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("cookies 第 %d 行 expires 必须是整数", lineNum)
		}
		name := cols[5]
		if !cookieNamePattern.MatchString(name) {
			return nil, fmt.Errorf("cookies 第 %d 行 Cookie 名称不合法", lineNum)
		}
		value := cols[6]
		row := operatorCookieRow{
			Domain: host, IncludeSubs: includeSubs || dotSubs, Path: pathValue,
			Secure: secure, Expires: expires, Name: name, Value: value, HTTPOnly: httpOnly,
		}
		key := host + "\x00" + pathValue + "\x00" + name
		if idx, exists := index[key]; exists {
			rows[idx] = row
			continue
		}
		index[key] = len(rows)
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, errors.New("cookies 没有可用的 Cookie 行")
	}
	return rows, nil
}

func parseCookieBool(raw string) (bool, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "TRUE":
		return true, true
	case "FALSE":
		return false, true
	default:
		return false, false
	}
}

func cleanOperatorCookieField(value string) string {
	return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(value)
}

func formatOperatorCookieFile(rows []operatorCookieRow) []byte {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Domain != rows[j].Domain {
			return rows[i].Domain < rows[j].Domain
		}
		if rows[i].Path != rows[j].Path {
			return rows[i].Path < rows[j].Path
		}
		return rows[i].Name < rows[j].Name
	})
	var b strings.Builder
	b.WriteString("# Netscape HTTP Cookie File\n")
	b.WriteString("# https://curl.se/docs/http-cookies.html\n")
	b.WriteString("# This file was generated by artex operator session injection.\n\n")
	for _, row := range rows {
		domain := row.Domain
		if row.IncludeSubs {
			domain = "." + domain
		}
		if row.HTTPOnly {
			domain = "#HttpOnly_" + domain
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			cleanOperatorCookieField(domain),
			strings.ToUpper(strconv.FormatBool(row.IncludeSubs)),
			cleanOperatorCookieField(row.Path),
			strings.ToUpper(strconv.FormatBool(row.Secure)),
			row.Expires, cleanOperatorCookieField(row.Name), cleanOperatorCookieField(row.Value))
	}
	return []byte(b.String())
}

func writeOperatorCookieFile(filePath string, content []byte) error {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cookies-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
