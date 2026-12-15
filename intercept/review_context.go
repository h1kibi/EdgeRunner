package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
)

var secretRedactor struct {
	mu sync.RWMutex
	fn func(string) string
}

// RegisterSecretRedactor installs the process-wide secret scrubber applied to
// review arguments and background before they reach the judge. Passing nil
// removes the hook.
func RegisterSecretRedactor(fn func(string) string) {
	secretRedactor.mu.Lock()
	secretRedactor.fn = fn
	secretRedactor.mu.Unlock()
}

var inlineCredentialPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)\S+`), "${1}***"},
	{regexp.MustCompile(`(?i)((?:password|passwd|pwd)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;]+)`), "${1}***"},
	{regexp.MustCompile(`(?i)(secret_cipher\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;]+)`), "${1}***"},
	{regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"',;]+)`), "${1}***"},
}

// RedactSecrets 调用已注册的密钥替换器；未注册时原样返回。
func RedactSecrets(text string) string {
	if text == "" {
		return text
	}
	secretRedactor.mu.RLock()
	fn := secretRedactor.fn
	secretRedactor.mu.RUnlock()
	if fn == nil {
		return text
	}
	return fn(text)
}

func redactReviewText(text string) string {
	if text == "" {
		return text
	}
	text = RedactSecrets(text)
	for _, pattern := range inlineCredentialPatterns {
		text = pattern.re.ReplaceAllString(text, pattern.repl)
	}
	return text
}

const (
	redactedMarker    = "[REDACTED]"
	invalidAuditInput = `{"error":"invalid tool input"}`
)

// redactionPolicy selects the structural protections applied while walking a
// decoded JSON document. String leaves are always scrubbed.
type redactionPolicy struct {
	credentialCandidates bool
	credentialFields     bool
	rejectSecretKeys     bool
}

// RedactAuditInput returns one complete JSON document with registered secrets
// and credential fields removed. The original bytes are never returned when the
// document cannot be decoded as a single JSON value.
func RedactAuditInput(toolName string, raw []byte) []byte {
	policy := redactionPolicy{credentialCandidates: true}
	switch toolName {
	case "credential_add", "credential_verify", "ssh_exec", "db_inspect":
		policy.credentialFields = true
	}
	return redactArguments(raw, policy)
}

func redactArguments(raw []byte, policy redactionPolicy) []byte {
	if len(raw) == 0 {
		return raw
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return []byte(invalidAuditInput)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		// Trailing data means this is not one complete JSON value.
		return []byte(invalidAuditInput)
	}
	encoded, err := json.Marshal(redactJSONValue(value, policy))
	if err != nil {
		return []byte(invalidAuditInput)
	}
	return encoded
}

func redactJSONValue(value any, policy redactionPolicy) any {
	out, _, _ := redactJSONValueWith(value, policy, redactReviewText)
	return out
}

// RedactJSONStrings returns a copy of one decoded JSON document with every string
// leaf passed through the registered secret redactor. It never mutates value and
// shares containers that did not change; changed reports whether any leaf was
// rewritten. Only registered-secret scrubbing applies here — the credential-field
// rules of RedactAuditInput are not part of this entry point.
//
// secretKey reports an object key that itself contains a registered secret. A key
// cannot be rewritten without renaming a request parameter, so a caller that must
// keep the document's keys intact refuses the request instead.
//
// The traversal covers the types encoding/json produces (map[string]any, []any,
// json.Number) plus the []string enum lists used by tool input schemas. Numbers
// keep their exact representation.
func RedactJSONStrings(value any) (any, bool, bool) {
	return redactJSONValueWith(value, redactionPolicy{rejectSecretKeys: true}, RedactSecrets)
}

func redactJSONValueWith(value any, policy redactionPolicy, scrub func(string) string) (any, bool, bool) {
	switch v := value.(type) {
	case string:
		next := scrub(v)
		return next, next != v, false
	case []any:
		var out []any
		secretKey := false
		for i, item := range v {
			next, changed, keyHit := redactJSONValueWith(item, policy, scrub)
			secretKey = secretKey || keyHit
			if !changed {
				continue
			}
			if out == nil {
				out = slices.Clone(v)
			}
			out[i] = next
		}
		if out != nil {
			return out, true, secretKey
		}
		return v, false, secretKey
	case []string:
		var out []string
		for i, item := range v {
			next := scrub(item)
			if next == item {
				continue
			}
			if out == nil {
				out = slices.Clone(v)
			}
			out[i] = next
		}
		if out != nil {
			return out, true, false
		}
		return v, false, false
	case map[string]any:
		var out map[string]any
		copyOnce := func() {
			if out == nil {
				out = maps.Clone(v)
			}
		}
		secretKey := false
		for key, item := range v {
			if policy.rejectSecretKeys && scrub(key) != key {
				secretKey = true
			}
			if policy.credentialFields && isCredentialField(key) {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					copyOnce()
					out[key] = redactedMarker
					continue
				}
			}
			next, changed, keyHit := redactJSONValueWith(item, policy, scrub)
			secretKey = secretKey || keyHit
			if policy.credentialCandidates && key == "credential_candidates" {
				if list, ok := next.([]any); ok {
					nextList, listChanged := redactCredentialCandidates(list)
					if listChanged {
						next, changed = nextList, true
					}
				}
			}
			if changed {
				copyOnce()
				out[key] = next
			}
		}
		if out != nil {
			return out, true, secretKey
		}
		return v, false, secretKey
	default:
		return value, false, false
	}
}

func isCredentialField(key string) bool {
	switch key {
	case "secret", "password", "token", "private_key", "passwd":
		return true
	default:
		return false
	}
}

// redactCredentialCandidates masks non-empty candidate secrets, copying the list
// and each affected map so the caller's decoded value is never mutated.
func redactCredentialCandidates(list []any) ([]any, bool) {
	var out []any
	for i, candidate := range list {
		m, ok := candidate.(map[string]any)
		if !ok {
			continue
		}
		s, ok := m["secret"].(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		if out == nil {
			out = slices.Clone(list)
		}
		cloned := maps.Clone(m)
		cloned["secret"] = redactedMarker
		out[i] = cloned
	}
	if out != nil {
		return out, true
	}
	return list, false
}

const reviewTextLimit = 4000

// reviewConstraintsLimit bounds the task-constraint block. A task rarely declares
// more than a handful of sentences; the cap keeps a pathological task config from
// crowding out the call being reviewed while still fitting a realistic list.
const reviewConstraintsLimit = 4000

// reviewConstraintEntryLimit bounds ONE constraint entry, so a single verbose
// allowance cannot starve the rest of the list. Denials are still emitted first
// (see boundedConstraints), so truncation can never turn one into an omission.
const reviewConstraintEntryLimit = 500

const BackgroundUserMessage = "user_message"

// ReviewBackground is explicitly bound from the current human message. Generated
// Worker summaries are not accepted. Background cannot override review policy.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewInput contains only the current call, explicitly selected background and
// the task's own operation constraints.
//
// TaskConstraints is application-supplied configuration (task_constraints rows),
// not agent prose: it tells the judge what this engagement already forbids
// ("禁爆破", "仅测当前端口"), so a task-level prohibition is not silently allowed by
// the generic policy. It can only ADD restrictions — the boundary below says so
// explicitly, and an agent cannot inject it through tool arguments.
type ReviewInput struct {
	Version         int               `json:"version"`
	WorkingDir      string            `json:"working_directory,omitempty"`
	Background      *ReviewBackground `json:"background,omitempty"`
	TaskConstraints []string          `json:"task_constraints,omitempty"`
	Tool            string            `json:"tool_name"`
	Arguments       json.RawMessage   `json:"arguments"`
}

type reviewContextKey struct{}
type reviewEnvironment struct {
	workingDir  string
	background  ReviewBackground
	constraints []string
}

// WithReviewContext explicitly binds the permitted background for one run. Never
// fall back to the raw turn transcript: it may contain the full scheduler prompt.
// This is application wiring, not a model-callable tool.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	return context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir: workingDir, background: background})
}

// WithReviewWorkingDirectory preserves only explicitly selected background.
// Chat runs can be human-initiated or scheduled, so the Agent must not infer
// message provenance from the text it receives.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.workingDir = workingDir
	return context.WithValue(ctx, reviewContextKey{}, env)
}

// WithReviewConstraints binds this task's operation constraints to the review
// context. Blank entries are dropped; the list is capped and order-preserving so
// the judge sees a stable, bounded block.
func WithReviewConstraints(ctx context.Context, constraints []string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.constraints = boundedConstraints(constraints)
	return context.WithValue(ctx, reviewContextKey{}, env)
}

// boundedConstraints trims, drops empty entries and bounds BOTH each entry and the
// total budget — without ever dropping a restriction.
//
// The block is a task's declared limits, and the asymmetry between the two kinds is
// the whole point: a missing allow entry only makes the judge stricter, but a
// missing deny entry silently grants permission the operator never gave. So:
//
//   - deny-shaped entries come first in the output (they survive a tight budget);
//   - an over-long single entry is truncated, not skipped — a 2500-rune "禁止…"
//     must reach the judge as "禁止…" plus an ellipsis, never as nothing;
//   - the remaining budget is spent in the caller's order, truncating the last
//     entry that partially fits instead of stopping at it.
func boundedConstraints(in []string) []string {
	type entry struct {
		text string
		deny bool
	}
	entries := make([]entry, 0, len(in))
	for _, c := range in {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		entries = append(entries, entry{text: c, deny: isDenyConstraint(c)})
	}
	// Stable partition: restrictions first, everything else in original order.
	ordered := make([]entry, 0, len(entries))
	for _, e := range entries {
		if e.deny {
			ordered = append(ordered, e)
		}
	}
	for _, e := range entries {
		if !e.deny {
			ordered = append(ordered, e)
		}
	}

	out := make([]string, 0, len(ordered))
	used := 0
	for _, e := range ordered {
		remain := reviewConstraintsLimit - used
		if remain <= 0 {
			break
		}
		text := e.text
		if n := len([]rune(text)); n > reviewConstraintEntryLimit || n > remain {
			text = clipRunes(text, min(reviewConstraintEntryLimit, remain))
		}
		used += len([]rune(text))
		out = append(out, text)
	}
	return out
}

// isDenyConstraint reports whether an entry forbids something. Both the
// "deny: …" prefix written by the tool layer and a bare 禁止 phrasing qualify.
func isDenyConstraint(c string) bool {
	lower := strings.ToLower(strings.TrimSpace(c))
	if strings.HasPrefix(lower, "deny") {
		return true
	}
	return strings.Contains(c, "禁止") || strings.Contains(c, "不得") || strings.Contains(c, "不允许")
}

// clipRunes truncates s to limit runes, marking the cut so the judge knows the
// entry continues. A limit <= 0 yields "".
func clipRunes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit]) + "…"
}

func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("工具参数不是有效 JSON")
	}
	in := ReviewInput{Version: 5, Tool: tool, Arguments: redactArguments(arguments, redactionPolicy{})}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(redactReviewText(background.Text), reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
		if len(env.constraints) > 0 {
			in.TaskConstraints = append([]string(nil), env.constraints...)
		}
	}
	return in, nil
}
