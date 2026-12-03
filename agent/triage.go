package agent

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/html"
)

// Finding triage states recorded on a finding node's payload. They gate goal
// proof: a finding that is not `confirmed` cannot be used as evidence for
// prove_goal, so an unverified guess cannot end the task.
const (
	TriageConfirmed = "confirmed" // evidence verified deterministically
	TriageVerifying = "verifying" // accepted but its evidence was not corroborated
	TriageRejected  = "rejected"  // deterministic false-positive pattern
)

// TriageVerdict is the deterministic pre-check outcome for one report_finding call.
// Verifying is a real state, not a soft accept: the finding is stored for a human
// (and the retester) to settle, but it cannot prove a goal.
type TriageVerdict struct {
	State  string
	Reason string
	// Reject means the call must fail outright: the report is a known
	// false-positive shape with no salvageable content. State is then Rejected.
	Reject bool
}

// StrongEvidence counts evidence pointers that a human can re-check without
// trusting the model: captured traffic, an OAST callback, or a command transcript.
func strongEvidence(refs []string) (strong, weak int) {
	for _, ref := range refs {
		parsed, err := db.ParseEvidenceRef(ref)
		if err != nil {
			weak++
			continue
		}
		switch parsed.Kind {
		case "traffic", "oast", "activity", "listener", "db":
			strong++
		default:
			weak++
		}
	}
	return strong, weak
}

// hasImpactProvingRef reports whether any reference is impact-proving by
// construction (currently only a built-in OAST callback).
func hasImpactProvingRef(refs []string) bool {
	for _, ref := range refs {
		if parsed, err := db.ParseEvidenceRef(ref); err == nil && (parsed.Kind == "oast" || parsed.Kind == "listener") {
			return true
		}
	}
	return false
}

var (
	// Version-banner guesses: "Apache 2.4.49 detected" is a lead, not a finding.
	reVersionOnly   = []string{"版本号", "banner", "指纹判断", "version only", "只根据版本", "根据版本推断"}
	reGuessLanguage = []string{"可能", "疑似", "猜测", "推测", "probably", "might be", "may be", "不确定"}
	// Pure login-page shapes: a 200 response that is just the login form, or a
	// redirect back to it, proves nothing about access control.
	reLoginOnly = []string{"跳转回登录", "重定向到登录", "redirect to login", "302 to /login", "200 ok 登录页", "登录页返回 200", "回到登录页"}
)

// classifyFindingEvidence is the deterministic Auto-Triager gate. It answers one
// question before the finding reaches the graph: is this reportable at all, and if
// so, is its evidence strong enough to act on without a human?
//
// Rules are deliberately conservative in the reject direction: only patterns that
// are provably not a vulnerability (a login page bounce reported as access
// control, a banner reported as an exploit) are refused. Everything else is at
// worst `verifying`, which stores the claim but blocks goal proof.
func classifyFindingEvidence(vulnClass, summary, evidence, poc string, refs []string, boundTraffic int) TriageVerdict {
	text := strings.ToLower(strings.Join([]string{summary, evidence, poc}, " "))
	class := strings.ToLower(strings.TrimSpace(vulnClass))
	strong, _ := strongEvidence(refs)
	hasBinding := boundTraffic > 0
	substantive := strings.TrimSpace(evidence) != "" || strings.TrimSpace(poc) != ""
	if !substantive && !hasBinding && strong == 0 {
		return TriageVerdict{State: TriageRejected, Reject: true,
			Reason: "既没有 evidence 文本，也没有任何可回查证据（traffic/oast/activity）；空报告不能作为漏洞入库"}
	}

	contains := func(needles []string) bool {
		for _, n := range needles {
			if strings.Contains(text, n) {
				return true
			}
		}
		return false
	}
	// summaryOnly tests the summary alone: "the claim is a guess" must not be
	// satisfied by a hedge word inside otherwise solid reproduction output.
	summaryOnly := func(needles []string) bool {
		lowered := strings.ToLower(summary)
		for _, n := range needles {
			if strings.Contains(lowered, n) {
				return true
			}
		}
		return false
	}

	// Web access-control findings whose only evidence is "it answered 200" while
	// the response was really the login page are the single most common AI false
	// positive. Reject only when nothing else corroborates it.
	webClass := strings.Contains(class, "越权") || strings.Contains(class, "未授权") ||
		strings.Contains(class, "auth") || strings.Contains(class, "idor") || strings.Contains(class, "access") ||
		strings.Contains(class, "重定向") || strings.Contains(class, "redirect")
	if webClass && contains(reLoginOnly) && strong == 0 && !hasBinding {
		return TriageVerdict{State: TriageRejected, Reject: true,
			Reason: "访问控制类漏洞的证据只是「登录页返回 200 / 跳回登录页」，没有流量或命令证据能证明拿到了本不该拿到的内容；无鉴权差异的纯登录页响应不是漏洞"}
	}

	// A version banner with no exploit attempt is reconnaissance output.
	if summaryOnly(reVersionOnly) && strong == 0 && !hasBinding && thinEvidence(evidence, poc) {
		return TriageVerdict{State: TriageRejected, Reject: true,
			Reason: "报告只是版本号/banner 推断，没有对应的利用或验证证据；版本猜测属于侦察线索，请用 record_fact 记 observation/hypothesis，确证后再 report_finding"}
	}

	// Hedge language is only a red flag when the hedge IS the whole report.
	//
	// Non-HTTP findings (a binary / APK / an internal TCP service) have no traffic or
	// OAST pointer by construction, and their real evidence legitimately reads
	// "attackers can read the config, which may lead to lateral movement" — the
	// conclusion is hedged, the reproduction is not. Refusing those lost true
	// findings, so the gate demands the hedge be in the SUMMARY *and* the evidence be
	// thin: substantial command/reproduction output falls through to verifying
	// (stored, cannot prove a goal) instead of being rejected outright.
	if summaryOnly(reGuessLanguage) && strong == 0 && !hasBinding && thinEvidence(evidence, poc) {
		return TriageVerdict{State: TriageRejected, Reject: true,
			Reason: "摘要措辞为推测（可能/疑似/猜测）且没有任何可回查证据与实质复现输出；推测请用 record_fact 记 hypothesis，验证成功后再上报"}
	}

	// A bound traffic snapshot is NOT proof on its own: an access-control claim whose
	// snapshot is really a 200 login page is the most common AI false positive. The
	// write path cannot see the response body, so it hands the finding to the
	// background triager in `verifying` and lets the response bytes decide. A strong
	// reference that is inherently impact-proving (a blind callback that reached our
	// listener, a command transcript) still confirms immediately.
	if hasBinding {
		return TriageVerdict{State: TriageVerifying,
			Reason: "已绑定流量，但需后台核对响应体是否真的呈现了受影响内容（登录页/拒绝页的 200 不算漏洞）；核对通过前不能用于证明目标"}
	}
	// Only an OAST callback is impact-proving BY CONSTRUCTION: the target itself
	// reached our listener. A `traffic:`/`activity:` pointer merely proves that some
	// exchange or command exists — a 200 landing page is an exchange, `curl -i /login`
	// is an activity — so those must go to the background triager like any other
	// unverified claim. Confirming on "the reference resolves" is exactly the hole the
	// impact check exists to close.
	if hasImpactProvingRef(refs) {
		return TriageVerdict{State: TriageConfirmed,
			Reason: "已带带外回调证据（目标实际回连）"}
	}
	if strong > 0 {
		return TriageVerdict{State: TriageVerifying,
			Reason: fmt.Sprintf("引用了可回查的流量/活动记录（%d 条），但存在不等于证明影响；需后台核对响应体后确认", strong)}
	}

	// Text-only evidence: store it, but it cannot prove a goal until a human (or
	// the retester) confirms the transcript actually demonstrates the impact.
	return TriageVerdict{State: TriageVerifying,
		Reason: "只有文字证据（命令输出/复现步骤），没有绑定流量或带外回调；漏洞已登记但需复核后才能用于证明目标"}
}

// thinEvidence reports whether the report's own evidence is too slight to stand on
// its own. A PoC (a concrete request / payload) is substance by definition no matter
// how short, so its mere presence is enough; otherwise the evidence prose must carry
// at least 60 non-space runes. Above that bar the claim is backed by real output, so
// a hedged summary routes to verifying rather than being thrown away.
func thinEvidence(evidence, poc string) bool {
	if strings.TrimSpace(poc) != "" {
		return false
	}
	return len([]rune(strings.Join(strings.Fields(evidence), ""))) < 60
}

// ExtractEvidenceAnchors pulls the stretches of a finding's evidence that can
// serve as a real-output fingerprint: command input, generic HTTP headers, short
// tokens and pure natural-language summaries are dropped because they either never
// appear in tool output or match anything. A whole line is the primary anchor; an
// inline backtick span or a balanced JSON fragment inside a Chinese sentence is
// also admitted, so "执行 id 返回 `uid=0(root)`" can match the bare command echo.
// Long candidates are trimmed to their leading 160 runes so the anchor still fits
// inside a truncated activity summary.
func ExtractEvidenceAnchors(evidence string) []string {
	evidence = strings.ReplaceAll(evidence, "\r\n", "\n")
	evidence = strings.ReplaceAll(evidence, "\r", "\n")
	var out []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		// 箭头左侧是命令与请求输入，启动命令前缀的整行同样属于请求；只有不存在
		// 箭头且不是命令行时，整行才可能是真实回显。存在箭头时，左侧仍可能包含
		// 反引号、双引号或 JSON 形式的真实回显；行末的 “-> submit ok” 不能掩盖它。
		arrowSpans := extractArrowResponseSpans(line)
		isCmd := hasCommandPrefix(strings.ToLower(line))
		if len(arrowSpans) == 0 && !isCmd {
			// The whole line keeps the structured-short relaxation for compatibility;
			// inline fragments below are held to the strict length bar.
			appendEvidenceAnchor(&out, seen, line, true)
			for _, span := range extractInlineBacktickSpans(line) {
				appendEvidenceAnchor(&out, seen, span, false)
			}
			appendBalancedJSONAnchors(&out, seen, line)
			// 叙述行里用英文双引号包裹的机器回显单独抽取；JSON 对象内部的键值由平衡
			// 片段负责，这里跳过大括号内的引号，避免将单个字段提取为误配锚点。
			for _, span := range extractInlineDoubleQuotedSpans(line) {
				appendDoubleQuotedAnchorParts(&out, seen, span)
			}
		}
		if len(arrowSpans) > 0 {
			// 先看箭头左侧：模型常把真实回显写在前面，再用箭头补一句状态。
			left := line
			if i := firstArrowIndex(line); i > 0 {
				left = line[:i]
			}
			// A command prefix means the left side is request input; its backtick,
			// quoted and JSON fragments are inputs too and must not become evidence.
			if strings.TrimSpace(left) != "" && !hasCommandPrefix(asciiLower(left)) {
				appendEvidenceAnchor(&out, seen, left, true)
				for _, span := range extractInlineBacktickSpans(left) {
					appendEvidenceAnchor(&out, seen, span, false)
				}
				appendBalancedJSONAnchors(&out, seen, left)
				for _, span := range extractInlineDoubleQuotedSpans(left) {
					appendDoubleQuotedAnchorParts(&out, seen, span)
				}
			}
		}
		// 命令与回显写在同一行时，箭头右侧才是真实响应。右侧整体保留结构化短串
		// 放宽，响应正文引导词之后的取值单独提取，避免 "HTTP 200 body:" 前缀让
		// 正文无法在截断的回显中命中。
		for _, rhs := range arrowSpans {
			// 箭头右侧可能用分号并列多段：一段是 401/403 对照组时只跳过该段，
			// 不能影响同一行另一段真实的 200 成功回显。
			for _, clause := range splitEvidenceClauses(rhs) {
				clause = strings.TrimSpace(clause)
				// 箭头右侧若本身是拒绝响应，说明该段是对照组；同一行的“成功”描述
				// 不能借真实 401/403/404 对照回显获得佐证。
				if clause == "" || isHTTPRefusalResponse(clause) {
					continue
				}
				appendEvidenceAnchor(&out, seen, clause, true)
				if body := stripResponseBodyLabel(clause); body != "" {
					appendEvidenceAnchor(&out, seen, body, true)
				}
				appendBalancedJSONAnchors(&out, seen, clause)
				for _, span := range extractInlineBacktickSpans(clause) {
					appendEvidenceAnchor(&out, seen, span, false)
				}
				for _, span := range extractInlineDoubleQuotedSpans(clause) {
					appendDoubleQuotedAnchorParts(&out, seen, span)
				}
			}
		}
	}
	return out
}

// appendBalancedJSONAnchors 把一行里每个平衡 JSON 片段送入准入判断。对于包含
// 多个键的对象，额外送入去掉末尾右花括号、保留字段分隔逗号的同一段文本：报告
// 只节选前面的字段时，该前缀仍然能在更长的真实响应中按子串命中，末尾逗号要求
// 匹配发生在完整字段结束处，不会把数值 1 命中到 100 或把 "guest" 命中到
// "guest_admin"。
func appendBalancedJSONAnchors(out *[]string, seen map[string]bool, line string) {
	for _, span := range extractBalancedJSONSpans(line) {
		appendEvidenceAnchor(out, seen, span, false)
		if !strings.HasPrefix(span, "{") || !strings.HasSuffix(span, "}") {
			continue
		}
		if body, ok := trimJSONOmissionMarker(span); ok {
			prefix := strings.TrimRight(body, " \t") + ","
			if utf8.RuneCountInString(prefix) >= 22 && strings.Contains(prefix, `":`) {
				appendEvidenceAnchor(out, seen, prefix, false)
			}
			continue
		}
		if utf8.RuneCountInString(span) < 22 || strings.Count(span, `":`) < 2 {
			continue
		}
		prefix := strings.TrimRight(span[:len(span)-1], " \t") + ","
		appendEvidenceAnchor(out, seen, prefix, false)
	}
}

// trimJSONOmissionMarker 去掉模型手写在对象末尾的省略标记（如 ,...}、, ...}、
// ,…}），返回可补上字段分隔逗号的键值部分。
func trimJSONOmissionMarker(span string) (string, bool) {
	if !strings.HasSuffix(span, "}") {
		return "", false
	}
	inner := strings.TrimRight(span[:len(span)-1], " \t")
	for _, marker := range []string{",...", ", ...", ",…"} {
		if strings.HasSuffix(inner, marker) {
			return strings.TrimRight(inner[:len(inner)-len(marker)], " \t"), true
		}
	}
	return "", false
}

// asciiLower lowercases only 'A'..'Z'. The result is byte-for-byte the same
// length as s, so a position found in the lowered text indexes s safely.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// isHTTPRefusalResponse reports whether an arrow-right response starts with an
// explicit 3xx/4xx/5xx status line or a refusal status code. Such a span is a
// control-group echo and must never corroborate a success claim.
func isHTTPRefusalResponse(rhs string) bool {
	lowered := asciiLower(strings.TrimSpace(rhs))
	for _, prefix := range []string{
		"http/1.1 3", "http/1.1 4", "http/1.1 5",
		"http/1.0 3", "http/1.0 4", "http/1.0 5",
		"http/2 3", "http/2 4", "http/2 5",
		"http 3", "http 4", "http 5",
		"401 ", "401,", "401:", "403 ", "403,", "403:", "404 ", "404,", "404:",
		"407 ", "429 ", "500 ", "502 ", "503 ",
	} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	return false
}

// stripResponseBodyLabel 返回箭头右侧响应里显式正文引导词之后的取值。独立的
// URL 与通用 HTTP 头属于请求或包装信息，只有明确标注为正文的片段才继续参与
// 准入判断。URL 里的端口冒号与头的值冒号都不再被当作正文分隔符。
func stripResponseBodyLabel(rhs string) string {
	trimmed := strings.TrimSpace(rhs)
	if trimmed == "" || isBareURL(trimmed) {
		return ""
	}
	// 只做 ASCII 小写转换：多字节字符经 ToLower 改变字节长度后，下面的
	// 切片使用 lowered 的下标裁剪 trimmed 会错位。
	lowered := asciiLower(trimmed)
	if strings.HasPrefix(lowered, "http 2") {
		if idx := strings.Index(lowered, " body:"); idx >= 0 {
			return strings.TrimSpace(trimmed[idx+len(" body:"):])
		}
	}
	if hasGenericHTTPHeader(lowered) {
		return ""
	}
	for _, label := range []string{"http 200 body:", "http 201 body:", "http 200 ok body:", "body:", "response:", "output:"} {
		if strings.HasPrefix(lowered, label) {
			return strings.TrimSpace(trimmed[len(label):])
		}
	}
	return ""
}

// appendDoubleQuotedAnchorParts 处理双引号内的机器回显。整段先参与准入判断；
// 片段里带有字面量 \n 时，说明模型把多段回显压到一处，按换行切分后逐段送入。
// 省略号不在此处切分：含省略号的片段需要按顺序在同一段真实输出里匹配。
func appendDoubleQuotedAnchorParts(out *[]string, seen map[string]bool, span string) {
	appendEvidenceAnchor(out, seen, span, false)
	if !strings.Contains(span, `\n`) {
		return
	}
	for _, part := range strings.Split(span, `\n`) {
		appendEvidenceAnchor(out, seen, part, false)
	}
}

// evidenceArrowSeparators 是单行里常见的“命令 -> 响应”分隔符。
var evidenceArrowSeparators = []string{" -> ", " => ", " → "}

// firstArrowIndex returns the byte index of the earliest arrow separator, or -1.
func firstArrowIndex(line string) int {
	best := -1
	for _, sep := range evidenceArrowSeparators {
		if i := strings.Index(line, sep); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

// splitEvidenceClauses splits an arrow response on top-level semicolons. A
// semicolon inside a quoted string or a JSON object/array stays part of its
// clause, so a JSON echo is not cut in half.
func splitEvidenceClauses(s string) []string {
	var out []string
	depth := 0
	inString := false
	escaped := false
	start := 0
	for i, r := range s {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == '"' {
				inString = false
			}
			continue
		}
		switch r {
		case '"':
			inString = true
		case '{', '[':
			depth++
		case '}', ']':
			if depth > 0 {
				depth--
			}
		case ';', '；':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + len(string(r))
			}
		}
	}
	out = append(out, s[start:])
	return out
}

// extractArrowResponseSpans 返回一行中每个箭头标记右侧的文本，因此
// “curl ... -> HTTP 200 body: k=v -> trailing”会同时得到两段右侧内容。
func extractArrowResponseSpans(line string) []string {
	var spans []string
	for _, sep := range evidenceArrowSeparators {
		for from := 0; ; {
			idx := strings.Index(line[from:], sep)
			if idx < 0 {
				break
			}
			pos := from + idx
			if rhs := strings.TrimSpace(line[pos+len(sep):]); rhs != "" {
				spans = append(spans, rhs)
			}
			from = pos + len(sep)
		}
	}
	return spans
}

// extractInlineDoubleQuotedSpans 返回一行中英文双引号内部的文本，并正确处理反斜杠
// 转义。位于花括号或方括号内部的引号交给平衡 JSON 提取处理：嵌套深度大于零时不
// 记录该片段，避免把 JSON 对象里的单个字段值误当成独立证据。
func extractInlineDoubleQuotedSpans(line string) []string {
	var spans []string
	depth := 0
	inString := false
	escaped := false
	start := -1
	for i := range len(line) {
		c := line[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				if depth == 0 && start >= 0 {
					spans = append(spans, line[start:i])
				}
				inString = false
				start = -1
			}
			continue
		}
		switch c {
		case '{', '[':
			depth++
		case '}', ']':
			if depth > 0 {
				depth--
			}
		case '"':
			inString = true
			if depth == 0 {
				start = i + 1
			}
		}
	}
	return spans
}

// appendEvidenceAnchor applies the shared admission rules to one candidate: length
// floor, command/header/natural-language filtering, truncation and de-duplication.
func appendEvidenceAnchor(out *[]string, seen map[string]bool, candidate string, allowStructuredShort bool) {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return
	}
	n := utf8.RuneCountInString(candidate)
	if n < 16 {
		if !allowStructuredShort || n < 12 || !hasStructuredShortToken(candidate) {
			return
		}
	}
	lowered := strings.ToLower(candidate)
	if hasCommandPrefix(lowered) || hasGenericHTTPHeader(lowered) || isBareURL(candidate) || isBarePath(candidate) || !hasASCIIData(candidate) {
		return
	}
	if n > 200 {
		candidate = strings.TrimSpace(string([]rune(candidate)[:160]))
	}
	if candidate == "" || seen[candidate] {
		return
	}
	seen[candidate] = true
	*out = append(*out, candidate)
}

// extractInlineBacktickSpans returns the text inside single-backtick inline spans
// on one line. A run of two or more backticks is a fence marker, not an inline
// delimiter, and is skipped whole.
func extractInlineBacktickSpans(line string) []string {
	var spans []string
	i := 0
	for i < len(line) {
		if line[i] != '`' {
			i++
			continue
		}
		openStart := i
		for i < len(line) && line[i] == '`' {
			i++
		}
		if i-openStart >= 2 {
			continue
		}
		contentStart := i
		closeStart := contentStart
		for closeStart < len(line) && line[closeStart] != '`' {
			closeStart++
		}
		if closeStart >= len(line) {
			break
		}
		closeEnd := closeStart
		for closeEnd < len(line) && line[closeEnd] == '`' {
			closeEnd++
		}
		if closeEnd-closeStart >= 2 {
			i = closeEnd
			continue
		}
		spans = append(spans, line[contentStart:closeStart])
		i = closeStart + 1
	}
	return spans
}

// extractBalancedJSONSpans returns the top-level balanced {...} and [...] fragments
// on one line. String literals and escapes are honored, so a quote or bracket
// inside a value does not break nesting. A fragment must carry a structural
// delimiter so a plain parenthetical or bracketed note is not mistaken for JSON.
func extractBalancedJSONSpans(line string) []string {
	var spans []string
	for i := 0; i < len(line); i++ {
		if line[i] != '{' && line[i] != '[' {
			continue
		}
		span, end, ok := scanBalancedJSON(line, i)
		if !ok {
			continue
		}
		spans = append(spans, span)
		i = end
	}
	return spans
}

// scanBalancedJSON finds the balanced fragment that starts at s[start] and returns
// it with the index of its closing byte.
func scanBalancedJSON(s string, start int) (string, int, bool) {
	stack := []byte{s[start]}
	inString := false
	escaped := false
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			stack = append(stack, c)
		case '}', ']':
			open := stack[len(stack)-1]
			if (c == '}' && open != '{') || (c == ']' && open != '[') {
				return "", start, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				span := s[start : i+1]
				if !strings.ContainsAny(span, `:=",`) {
					return "", start, false
				}
				return span, i, true
			}
		}
	}
	return "", start, false
}

// hasStructuredShortToken reports whether a short line still carries a
// machine-checkable credential shape: a non-empty key=value / key: value pair
// whose value has no whitespace, or a braced identifier token with no inner
// whitespace. The shape is generic; no product or event name is matched.
func hasStructuredShortToken(line string) bool {
	if open := strings.IndexByte(line, '{'); open >= 0 {
		if close := strings.IndexByte(line[open+1:], '}'); close > 0 {
			inner := line[open+1 : open+1+close]
			return inner != "" && !strings.ContainsAny(inner, " \t")
		}
	}
	for _, sep := range []byte{'=', ':'} {
		i := strings.IndexByte(line, sep)
		if i <= 0 || i >= len(line)-1 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		value := strings.TrimSpace(line[i+1:])
		if key != "" && value != "" && !strings.ContainsAny(value, " \t") {
			return true
		}
	}
	return false
}

func hasCommandPrefix(lowered string) bool {
	for _, prefix := range []string{"$ ", "# ", "> ", "ps ", "curl ", "python ", "python3 ", "sqlmap ", "nmap ", "adb ", "jadx "} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	return false
}

// isBareURL reports whether s is a standalone request URL. Such a URL is the
// request input, never the response, so it must not become an evidence anchor even
// when a command quoted it and the real output echoed it back in a 404 line.
func isBareURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	return !strings.ContainsAny(lower, " \t")
}

func hasGenericHTTPHeader(lowered string) bool {
	for _, prefix := range []string{"http/1.", "http/2", "http ", "date:", "server:", "content-type:", "content-length:", "connection:", "transfer-encoding:", "cache-control:", "url:", "location:", "redirect_location:", "elapsed_ms:", "response_headers:", "cookies_saved:", "artifact_path:", "set-cookie:", "www-authenticate:", "x-powered-by:"} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	return false
}

// isBarePath reports whether s is a standalone interface path. Such a path is
// request input quoted by the model, never a response body, so it must not become
// an anchor even when a 404 line echoed the same URL back.
func isBarePath(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "../") && !strings.HasPrefix(s, "./") {
		return false
	}
	return !strings.ContainsAny(s, " \t:={\"'<>")
}

// hasASCIIData reports whether a line carries a machine-checkable ASCII signal:
// digits, punctuation used by JSON/SQL/config/paths, or a long identifier run.
// A Chinese conclusion sentence normally has none of these.
func hasASCIIData(line string) bool {
	run := 0
	for _, r := range line {
		if r > 127 {
			run = 0
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if r >= '0' && r <= '9' {
				return true
			}
			run++
			continue
		}
		if r == ' ' || r == '\t' {
			run = 0
			continue
		}
		switch r {
		case '=', ':', '{', '}', '/', '\\', '<', '>', '[', ']', '(', ')', '"', '\'', '_', '-', '.', '%', '|', '&', '?', '*', '+', '@', '#', '$', '^', '~', '`', ';', ',':
			return true
		}
		run = 0
	}
	return run >= 16
}

// MatchEvidenceInOutputs decides whether a reported vulnerability's evidence can be
// found in the real outputs of the tools that ran. A fabricated report has to match
// a line the model actually saw, so one long anchor is required, or two different
// shorter anchors. Login-form pages are ignored: they are a common capture that
// proves no impact.
func MatchEvidenceInOutputs(vulnClass, summary, evidence string, outputs []string) (bool, string) {
	if classifyFindingEvidence(vulnClass, summary, evidence, "", nil, 0).Reject {
		return false, ""
	}
	anchors := ExtractEvidenceAnchors(evidence)
	if len(anchors) == 0 {
		return false, ""
	}
	corpus := make([]string, 0, len(outputs))
	for _, out := range outputs {
		out = strings.ReplaceAll(out, "\r\n", "\n")
		out = strings.ReplaceAll(out, "\r", "\n")
		if isLoginFormOnly(out) {
			continue
		}
		corpus = append(corpus, out)
	}
	if len(corpus) == 0 {
		return false, ""
	}
	var matched []string
	best := ""
	for _, anchor := range anchors {
		found := false
		for _, out := range corpus {
			if strings.Contains(out, anchor) {
				found = true
				break
			}
			// 省略号不是通配符：只有至少两个有效分段在同一条真实输出里按先后
			// 顺序出现，才承认这条被压缩的证据行。
			if matchEllipsisAnchor(anchor, out) {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		matched = append(matched, anchor)
		if utf8.RuneCountInString(anchor) > utf8.RuneCountInString(best) {
			best = anchor
		}
	}
	if len(matched) == 0 {
		return false, ""
	}
	// A shorter anchor that is a substring of a longer matched anchor is the same
	// evidence, not a second independent hit: an arrow response and its colon
	// suffix would otherwise count twice and clear the two-anchor bar alone.
	hits := 0
	for i, anchor := range matched {
		nested := false
		for j, other := range matched {
			if i != j && utf8.RuneCountInString(other) > utf8.RuneCountInString(anchor) &&
				strings.Contains(other, anchor) {
				nested = true
				break
			}
		}
		if nested {
			continue
		}
		hits++
	}
	if utf8.RuneCountInString(best) >= 20 || hits >= 2 {
		return true, best
	}
	return false, ""
}

// matchEllipsisAnchor matches an anchor whose text was compressed with "..."
// or "…". It requires at least two valid segments in the same output, in the
// same order, at increasing positions. A single segment, or segments spread
// across different tool outputs, never counts.
func matchEllipsisAnchor(anchor, out string) bool {
	if !strings.Contains(anchor, "...") && !strings.Contains(anchor, "…") {
		return false
	}
	splitter := strings.NewReplacer("...", "\x00", "…", "\x00")
	var valid []string
	for _, seg := range strings.Split(splitter.Replace(anchor), "\x00") {
		if qualifiesEllipsisSegment(seg) {
			valid = append(valid, strings.TrimSpace(seg))
		}
	}
	if len(valid) < 2 {
		return false
	}
	pos := 0
	for _, seg := range valid {
		idx := strings.Index(out[pos:], seg)
		if idx < 0 {
			return false
		}
		pos += idx + len(seg)
	}
	return true
}

// qualifiesEllipsisSegment applies the evidence admission bar to one piece of a
// compressed anchor without the full-length rule, which the omission marker
// itself would defeat.
func qualifiesEllipsisSegment(seg string) bool {
	seg = strings.TrimSpace(seg)
	if utf8.RuneCountInString(seg) < 4 {
		return false
	}
	lowered := asciiLower(seg)
	return !hasCommandPrefix(lowered) &&
		!hasGenericHTTPHeader(lowered) &&
		!isBareURL(seg) && !isBarePath(seg) &&
		hasASCIIData(seg)
}

// hiddenHTMLTextTags are the elements whose text is not visible page content:
// form labels/errors, executable scripts, styles and the title.
var hiddenHTMLTextTags = map[string]bool{"form": true, "script": true, "style": true, "title": true}

// isLoginFormOnly reports whether out is an HTML page whose only meaningful
// content is a password login form. It scans with the HTML tokenizer so attribute
// quoting, case and nesting do not decide the answer. A page that embeds business
// data in a script is not a bare login page.
func isLoginFormOnly(out string) bool {
	lowered := strings.ToLower(out)
	if !strings.Contains(lowered, "<") || !strings.Contains(lowered, ">") || !strings.Contains(lowered, "password") {
		return false
	}
	z := html.NewTokenizer(strings.NewReader(out))
	var (
		hasPassword bool
		visible     int
		scriptData  bool
	)
	hidden := map[string]int{}
	hiddenTotal := 0
	for {
		switch tt := z.Next(); tt {
		case html.ErrorToken:
			return hasPassword && visible < 120 && !scriptData
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := strings.ToLower(string(name))
			if tt == html.StartTagToken && hiddenHTMLTextTags[tag] {
				hidden[tag]++
				hiddenTotal++
			}
			if tag == "input" {
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					if strings.EqualFold(string(k), "type") && strings.EqualFold(strings.TrimSpace(string(v)), "password") {
						hasPassword = true
					}
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			tag := strings.ToLower(string(name))
			if hidden[tag] > 0 {
				hidden[tag]--
				hiddenTotal--
			}
		case html.TextToken:
			text := string(z.Text())
			if hiddenTotal > 0 {
				if hidden["script"] > 0 && hasBusinessScriptData(text) {
					scriptData = true
				}
				continue
			}
			visible += len([]rune(strings.Join(strings.Fields(text), "")))
		}
	}
}

// hasBusinessScriptData recognizes a script block that carries application data
// rather than framework code: an assignment of a long literal, or inline JSON.
func hasBusinessScriptData(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	if i := strings.IndexByte(text, '='); i >= 0 {
		value := strings.TrimSpace(strings.TrimLeft(text[i+1:], `"'`))
		end := strings.IndexAny(value, "\"';,)} \t\r\n")
		if end < 0 {
			end = len(value)
		}
		if len([]rune(value[:end])) >= 16 {
			return true
		}
	}
	return strings.Contains(text, "{") && strings.Contains(text, "}") && strings.Contains(text, "\":")
}

// FindingEvidenceHook, if set by the host, is called in a detached goroutine right
// after a finding lands in state "verifying". The host corroborates the reported
// evidence out of band (re-reading the bound traffic snapshots, resolving the OAST
// callbacks) and promotes the finding to "confirmed" only when the evidence really
// shows an impact difference — so a text-only report never blocks on the model, and
// an unverifiable one never silently becomes proof.
//
// Arguments are the ids the host needs; evidenceRefs is the recorded pointer list
// (traffic/oast/activity/...). package-level so the per-run ToolSet stays free of
// host wiring, same pattern as EvidenceRefValidator.
var FindingEvidenceHook func(taskID, explorationID, findingID int64, evidenceRefs []string)

// TriageGateEnabled reports whether the deterministic gate is active. The host
// can switch it off for a task type where its heuristics misfire; nil = on.
var TriageGateDisabled func() bool

// triageFinding runs the gate unless the host disabled it.
func triageFinding(vulnClass, summary, evidence, poc string, refs []string, boundTraffic int) TriageVerdict {
	if TriageGateDisabled != nil && TriageGateDisabled() {
		return TriageVerdict{State: TriageConfirmed, Reason: "自动分诊已关闭"}
	}
	return classifyFindingEvidence(vulnClass, summary, evidence, poc, refs, boundTraffic)
}
