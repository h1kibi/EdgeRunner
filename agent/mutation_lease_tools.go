package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	leaseStatusToolName = "lease_status"
	waitLeaseToolName   = "wait_for_lease"
)

func isReadOnlyHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// classifyToolWriteHosts extracts the target hosts of a mutation performed
// through one of the controlled tool entry points. It returns the normalized,
// sorted, deduplicated host list (nil when the call is read-only or its target
// cannot be determined, so unknown/read-only commands are never locked).
func classifyToolWriteHosts(toolName string, in json.RawMessage) []string {
	switch toolName {
	case "http_request":
		return httpRequestWriteHosts(in)
	case "business_probe":
		return businessProbeWriteHosts(in)
	case "Bash":
		return bashWriteHosts(in)
	case "python_exec":
		return pythonExecWriteHosts(in)
	case "ssh_exec", "ssh_file_write", "ssh_process":
		return jsonHostWriteHosts(in)
	case "db_inspect":
		return dbInspectWriteHosts(in)
	default:
		return nil
	}
}

func jsonHostWriteHosts(in json.RawMessage) []string {
	var a struct {
		Host string `json:"host"`
	}
	if json.Unmarshal(in, &a) != nil {
		return nil
	}
	return normalizeLeaseHosts([]string{a.Host})
}

func dbInspectWriteHosts(in json.RawMessage) []string {
	var a struct {
		Host       string `json:"host"`
		AllowWrite bool   `json:"allow_write"`
	}
	if json.Unmarshal(in, &a) != nil || !a.AllowWrite {
		return nil
	}
	return normalizeLeaseHosts([]string{a.Host})
}

func httpRequestWriteHosts(in json.RawMessage) []string {
	var a struct {
		URL       string          `json:"url"`
		Method    string          `json:"method"`
		Multipart json.RawMessage `json:"multipart"`
	}
	if json.Unmarshal(in, &a) != nil {
		return nil
	}
	method := strings.TrimSpace(a.Method)
	multipart := len(a.Multipart) > 0 && strings.TrimSpace(string(a.Multipart)) != "null"
	if method == "" && multipart {
		method = http.MethodPost
	}
	if isReadOnlyHTTPMethod(method) && !multipart {
		return nil
	}
	if multipart && isReadOnlyHTTPMethod(method) {
		// A multipart upload is a write even when the model left the method unset.
		method = http.MethodPost
	}
	if isReadOnlyHTTPMethod(method) {
		return nil
	}
	return normalizeLeaseHosts([]string{a.URL})
}

func businessProbeWriteHosts(in json.RawMessage) []string {
	var a struct {
		Cases []businessProbeCase `json:"cases"`
	}
	if json.Unmarshal(in, &a) != nil {
		return nil
	}
	hosts := make([]string, 0, len(a.Cases))
	for _, c := range a.Cases {
		if isReadOnlyHTTPMethod(c.Method) && strings.TrimSpace(c.Body) == "" {
			continue
		}
		hosts = append(hosts, NormalizeLeaseHost(c.URL))
	}
	return normalizeLeaseHosts(hosts)
}

func bashWriteHosts(in json.RawMessage) []string {
	var a struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(in, &a) != nil {
		return nil
	}
	return extractBashWriteHosts(a.Command)
}

func pythonExecWriteHosts(in json.RawMessage) []string {
	var a struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(in, &a) != nil {
		return nil
	}
	return extractPythonWriteHosts(a.Code)
}

func extractBashWriteHosts(command string) []string {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	tokens := shellTokens(command)
	var hosts []string
	for i := 0; i < len(tokens); {
		start := i
		for i < len(tokens) && !isShellOperator(tokens[i]) {
			i++
		}
		segment := tokens[start:i]
		if i < len(tokens) {
			i++
		}
		hosts = append(hosts, curlWgetSegmentWriteHosts(segment)...)
	}
	return normalizeLeaseHosts(hosts)
}

func isShellOperator(tok string) bool {
	switch tok {
	case ";", "|", "&", "&&", "||", "\n":
		return true
	}
	return false
}

// shellTokens is a deliberately small POSIX-ish tokenizer (quotes, escapes and
// command separators) sufficient to recognize common curl/wget invocations. It
// does not expand variables, substitutions or globs.
func shellTokens(s string) []string {
	var tokens []string
	var b strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if b.Len() > 0 {
			tokens = append(tokens, b.String())
			b.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				b.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '\\' && i+1 < len(s) {
				next := s[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					i++
					b.WriteByte(next)
					continue
				}
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\\':
			escaped = true
		case ' ', '\t', '\r':
			flush()
		case '\n', ';', '|', '&':
			flush()
			op := string(c)
			if (c == '|' || c == '&') && i+1 < len(s) && s[i+1] == c {
				i++
				op += string(c)
			}
			tokens = append(tokens, op)
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return tokens
}

func commandBase(tok string) string {
	tok = strings.Trim(tok, `"'`)
	if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
		tok = tok[i+1:]
	}
	tok = strings.TrimSuffix(strings.ToLower(tok), ".exe")
	return tok
}

func curlWgetSegmentWriteHosts(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}
	idx := 0
	// Skip leading env assignments or wrappers such as `sudo`.
	for idx < len(tokens) && (strings.Contains(tokens[idx], "=") && !strings.Contains(tokens[idx], "://") || commandBase(tokens[idx]) == "sudo") {
		idx++
	}
	if idx >= len(tokens) {
		return nil
	}
	switch commandBase(tokens[idx]) {
	case "curl":
		return parseCurlWriteHosts(tokens[idx+1:])
	case "wget":
		return parseWgetWriteHosts(tokens[idx+1:])
	}
	return nil
}

func curlOptionTakesValue(opt string) bool {
	switch opt {
	case "-X", "--request", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
		"-F", "--form", "--form-string", "-T", "--upload-file", "--json", "--url",
		"-H", "--header", "-b", "--cookie", "-c", "--cookie-jar", "-u", "--user",
		"-A", "--user-agent", "-e", "--referer", "-o", "--output", "--output-dir",
		"-x", "--proxy", "--resolve", "--connect-to", "--cacert", "--capath", "--cert", "--key",
		"-m", "--max-time", "--connect-timeout", "--retry", "-w", "--write-out", "--max-redirs", "-r", "--range",
		"--stderr", "--trace", "--trace-ascii", "--dump-header", "--interface", "--limit-rate", "--retry-delay",
		"--retry-max-time", "--socks5", "--socks5-hostname", "--proxy-user", "--netrc-file", "--aws-sigv4", "--ciphers":
		return true
	}
	return false
}

func curlWriteDataOption(opt string) bool {
	switch opt {
	case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
		"-F", "--form", "--form-string", "-T", "--upload-file", "--json", "--post-data", "--post-file":
		return true
	}
	return false
}

func parseCurlWriteHosts(args []string) []string {
	method := ""
	writeBody := false
	forceGet := false
	var urls []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, val, hasVal := arg, "", false
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				name, val, hasVal = arg[:eq], arg[eq+1:], true
			}
			switch {
			case name == "--request":
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
					hasVal = true
				}
				if hasVal {
					method = strings.ToUpper(strings.TrimSpace(val))
				}
			case name == "--get":
				forceGet = true
			case curlWriteDataOption(name):
				writeBody = true
				if !hasVal && curlOptionTakesValue(name) && i+1 < len(args) {
					i++
				}
			case name == "--url":
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
					hasVal = true
				}
				if hasVal {
					urls = append(urls, val)
				}
			case curlOptionTakesValue(name):
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			chars := arg[1:]
			for j := 0; j < len(chars); j++ {
				opt := "-" + string(chars[j])
				var val string
				hasVal := j+1 < len(chars)
				if hasVal {
					val = chars[j+1:]
				}
				switch {
				case opt == "-X":
					if !hasVal && i+1 < len(args) {
						i++
						val = args[i]
						hasVal = true
					}
					if hasVal {
						method = strings.ToUpper(strings.TrimSpace(val))
					}
					j = len(chars)
				case opt == "-G":
					forceGet = true
				case curlWriteDataOption(opt):
					writeBody = true
					if !hasVal && curlOptionTakesValue(opt) && i+1 < len(args) {
						i++
					}
					j = len(chars)
				case curlOptionTakesValue(opt):
					if !hasVal && i+1 < len(args) {
						i++
					}
					j = len(chars)
				}
			}
			continue
		}
		if isRedirectionToken(arg) || (i > 0 && isRedirectionToken(args[i-1])) {
			continue
		}
		urls = append(urls, arg)
	}
	if forceGet {
		return nil
	}
	if method == "" {
		if writeBody {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}
	if isReadOnlyHTTPMethod(method) {
		return nil
	}
	return extractURLHosts(urls)
}

func wgetOptionTakesValue(opt string) bool {
	switch opt {
	case "-O", "--output-document", "-P", "--directory-prefix", "-o", "--output-file", "-a", "--append-output",
		"-U", "--user-agent", "--header", "--user", "--password", "--http-user", "--http-password",
		"--post-data", "--post-file", "--body-data", "--body-file", "--method",
		"-e", "--execute", "-t", "--tries", "-T", "--timeout", "-w", "--wait",
		"-i", "--input-file", "--load-cookies", "--save-cookies", "--ca-certificate", "--certificate", "--private-key":
		return true
	}
	return false
}

func wgetWriteDataOption(opt string) bool {
	switch opt {
	case "--post-data", "--post-file", "--body-data", "--body-file":
		return true
	}
	return false
}

func parseWgetWriteHosts(args []string) []string {
	method := ""
	writeBody := false
	var urls []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, val, hasVal := arg, "", false
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				name, val, hasVal = arg[:eq], arg[eq+1:], true
			}
			switch {
			case name == "--method":
				if !hasVal && i+1 < len(args) {
					i++
					val = args[i]
					hasVal = true
				}
				if hasVal {
					method = strings.ToUpper(strings.TrimSpace(val))
				}
			case wgetWriteDataOption(name):
				writeBody = true
				if !hasVal && i+1 < len(args) {
					i++
				}
			case wgetOptionTakesValue(name):
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			opt := arg
			hasVal := false
			if len(arg) > 2 {
				short := arg[:2]
				if wgetOptionTakesValue(short) {
					opt = short
					hasVal = true
				}
			}
			if opt == "-O" || opt == "-P" || opt == "-o" || opt == "-a" || opt == "-e" || opt == "-t" || opt == "-T" || opt == "-w" || opt == "-i" || opt == "-U" {
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if isRedirectionToken(arg) || (i > 0 && isRedirectionToken(args[i-1])) {
			continue
		}
		urls = append(urls, arg)
	}
	if method == "" {
		if writeBody {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}
	if isReadOnlyHTTPMethod(method) {
		return nil
	}
	return extractURLHosts(urls)
}

func isRedirectionToken(tok string) bool {
	if tok == "" {
		return false
	}
	if strings.HasPrefix(tok, ">") || strings.HasPrefix(tok, "<") {
		return true
	}
	// fd-prefixed redirection like 2> /dev/null
	if len(tok) > 1 && strings.ContainsAny(tok, "<>") {
		for _, c := range tok[:len(tok)-1] {
			if c < '0' || c > '9' {
				return false
			}
		}
		return tok[len(tok)-1] == '>' || tok[len(tok)-1] == '<'
	}
	return false
}

func extractURLHosts(values []string) []string {
	hosts := make([]string, 0, len(values))
	for _, raw := range values {
		s := strings.TrimSpace(strings.Trim(raw, `"'`))
		if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") {
			continue
		}
		if !strings.Contains(s, "://") {
			// Curl/wget also accept host[:port][/path]; reject local file names
			// unless they clearly look like a network host.
			probe := s
			if i := strings.IndexAny(probe, "/?#"); i >= 0 {
				probe = probe[:i]
			}
			if !strings.ContainsAny(probe, ".:") && !strings.EqualFold(probe, "localhost") {
				continue
			}
		}
		h := NormalizeLeaseHost(s)
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

var pythonWriteCallPattern = regexp.MustCompile(`(?m)\b(?:requests|httpx)\s*\.\s*(?:post|put|patch|delete)\s*\(`)

func extractPythonWriteHosts(code string) []string {
	if strings.TrimSpace(code) == "" {
		return nil
	}
	locs := pythonWriteCallPattern.FindAllStringIndex(code, -1)
	if len(locs) == 0 {
		return nil
	}
	var urls []string
	for _, loc := range locs {
		rest := strings.TrimSpace(code[loc[1]:])
		rest = strings.TrimLeft(rest, " \t\r\n")
		// Optional url= keyword (allow whitespace around =).
		if strings.HasPrefix(rest, "url") {
			after := strings.TrimLeft(rest[len("url"):], " \t\r\n")
			if strings.HasPrefix(after, "=") {
				rest = strings.TrimLeft(after[1:], " \t\r\n")
			}
		}
		// Optional string literal prefix (r/b/u/f combinations).
		prefix := 0
		for prefix < len(rest) && prefix < 2 && strings.ContainsRune("rRuUbBfF", rune(rest[prefix])) {
			prefix++
		}
		if prefix < len(rest) {
			rest = rest[prefix:]
		}
		if len(rest) == 0 || (rest[0] != '"' && rest[0] != '\'') {
			continue // URL is not a literal; do not guess/lock
		}
		quote := rest[0]
		var b strings.Builder
		escaped := false
		closed := false
		for i := 1; i < len(rest); i++ {
			c := rest[i]
			if escaped {
				b.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				closed = true
				break
			}
			b.WriteByte(c)
		}
		if !closed {
			continue
		}
		urls = append(urls, b.String())
	}
	return normalizeLeaseHosts(extractURLHosts(urls))
}

// leaseStatusTool returns the read-only lease_status tool.
func (t *ToolSet) leaseStatusTool() actool.CoreTool {
	schema := obj(map[string]any{
		"host": str("可选：只查看指定主机的租约（URL、host:port、IPv6 均可归一化）"),
	})
	return readTool(leaseStatusToolName,
		"查看当前任务的修改租约状态（host、holder_intent_id、acquired_at、age_seconds、last_heartbeat、last_heartbeat_age_seconds、ttl_seconds、stale）。只读，不占用写租约。",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host string `json:"host"`
			}
			_ = json.Unmarshal(in, &a)
			taskID, _ := leaseToolContextIDs(ctx, t)
			if taskID <= 0 {
				return actool.Errorf("lease_status 需要任务上下文：当前不在某个任务内运行"), nil
			}
			leases := t.resolveMutationLeaseManager(ctx, taskID)
			if leases == nil {
				return actool.Errorf("当前任务未启用修改租约管理"), nil
			}
			list := leases.Status(taskID, a.Host)
			return jsonResult(map[string]any{
				"task_id": taskID,
				"host":    NormalizeLeaseHost(a.Host),
				"count":   len(list),
				"leases":  list,
			})
		})
}

// waitForLeaseTool waits for a host lease using the worker's intent id.
func (t *ToolSet) waitForLeaseTool() actool.CoreTool {
	schema := obj(map[string]any{
		"host":             str("要获取修改租约的目标主机（URL、host:port、IPv6 均可归一化）"),
		"max_wait_seconds": map[string]any{"type": "integer", "default": 120, "description": "最长等待秒数，默认 120，范围 1-300"},
	}, "host")
	return writeTool(waitLeaseToolName,
		"等待目标主机的修改租约可用并在获得后返回结构化状态（默认等待 120 秒，最长 300 秒）。用于收到写租约冲突时等待其他 Intent 释放，不要在 Bash 中 sleep 轮询。",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host           string `json:"host"`
				MaxWaitSeconds int    `json:"max_wait_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("wait_for_lease 参数不是合法 JSON：" + err.Error()), nil
			}
			host := strings.TrimSpace(a.Host)
			if host == "" {
				return actool.Errorf("wait_for_lease 需要 host 参数"), nil
			}
			taskID, intentID := leaseToolContextIDs(ctx, t)
			if taskID <= 0 || intentID <= 0 {
				return actool.Errorf("wait_for_lease 需要任务与意图上下文：当前不在某个任务意图内运行"), nil
			}
			leases := t.resolveMutationLeaseManager(ctx, taskID)
			if leases == nil {
				return actool.Errorf("当前任务未启用修改租约管理"), nil
			}
			waitSec := a.MaxWaitSeconds
			if waitSec <= 0 {
				waitSec = int(defaultMutationLeaseWait / time.Second)
			}
			if waitSec < 1 {
				waitSec = 1
			}
			if waitSec > int(maxMutationLeaseWait/time.Second) {
				waitSec = int(maxMutationLeaseWait / time.Second)
			}
			normHost := NormalizeLeaseHost(host)
			status, err := leases.WaitForLease(ctx, taskID, normHost, intentID, time.Duration(waitSec)*time.Second)
			if err == nil {
				return jsonResult(map[string]any{
					"acquired":         true,
					"host":             status.Host,
					"holder_intent_id": status.HolderIntentID,
					"max_wait_seconds": waitSec,
					"lease":            status,
				})
			}
			if errorsIsContext(err) || err == context.Canceled || err == context.DeadlineExceeded {
				return jsonResult(map[string]any{
					"acquired":         false,
					"host":             normHost,
					"max_wait_seconds": waitSec,
					"reason":           "canceled",
					"error":            err.Error(),
				})
			}
			if errorsIsLeaseTimeout(err) {
				var current []MutationLeaseStatus
				if leases != nil {
					current = leases.Status(taskID, normHost)
				}
				return jsonResult(map[string]any{
					"acquired":         false,
					"host":             normHost,
					"max_wait_seconds": waitSec,
					"reason":           "timeout",
					"error":            err.Error(),
					"leases":           current,
				})
			}
			return actool.Errorf("等待修改租约失败：" + err.Error()), nil
		})
}

func leaseToolContextIDs(ctx context.Context, t *ToolSet) (taskID, intentID int64) {
	ri := RunInfoFrom(ctx)
	taskID = ri.TaskID
	if taskID <= 0 && t != nil {
		taskID = t.taskID
	}
	return taskID, ri.IntentID
}

func (t *ToolSet) resolveMutationLeaseManager(ctx context.Context, taskID int64) *MutationLeaseManager {
	if t != nil && t.mutationLeases != nil {
		return t.mutationLeases
	}
	if svc, ok := TaskRuntimeFrom(ctx, taskID); ok {
		return svc.MutationLeases
	}
	return nil
}

func errorsIsContext(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func errorsIsLeaseTimeout(err error) bool {
	return errors.Is(err, ErrMutationLeaseWaitTimeout)
}

// leaseGuardedTool decorates every worker tool so each call refreshes the current
// intent's heartbeats and mutation tools acquire per-host leases before running.
// All identity/schema/permission behavior delegates to the wrapped CoreTool.
type leaseGuardedTool struct {
	actool.CoreTool
	leases    *MutationLeaseManager
	leaseGate bool
}

func (g *leaseGuardedTool) AcceptsRawInput() bool {
	if r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (g *leaseGuardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ri := RunInfoFrom(ctx)
	leases := g.leases
	if leases == nil {
		if svc, ok := TaskRuntimeFrom(ctx, ri.TaskID); ok {
			leases = svc.MutationLeases
		}
	}
	if leases != nil && ri.TaskID > 0 && ri.IntentID > 0 {
		leases.Heartbeat(ri.TaskID, ri.IntentID)
		if g.leaseGate {
			if hosts := classifyToolWriteHosts(g.Name(), in); len(hosts) > 0 {
				if _, err := leases.AcquireAll(ri.TaskID, hosts, ri.IntentID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
		}
		defer leases.Heartbeat(ri.TaskID, ri.IntentID)
	}
	return g.CoreTool.Call(ctx, in, tc)
}

// wrapToolsWithMutationLease wraps the final tool list without changing any
// tool's name, description, schema, permission, concurrency or raw-input
// behavior. lease_status / wait_for_lease themselves are never lease-gated.
func wrapToolsWithMutationLease(tools []actool.CoreTool, leases *MutationLeaseManager) []actool.CoreTool {
	if len(tools) == 0 {
		return tools
	}
	out := make([]actool.CoreTool, len(tools))
	for i, tool := range tools {
		if tool == nil {
			continue
		}
		name := tool.Name()
		gate := name != leaseStatusToolName && name != waitLeaseToolName
		out[i] = &leaseGuardedTool{CoreTool: tool, leases: leases, leaseGate: gate}
	}
	return out
}
