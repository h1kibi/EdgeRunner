package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The deterministic gate's decision table. Each row pins one documented
// false-positive shape or one accepted shape, so a future prompt tweak cannot
// quietly widen it.
func TestClassifyFindingEvidence(t *testing.T) {
	cases := []struct {
		name       string
		vulnClass  string
		summary    string
		evidence   string
		refs       []string
		traffic    int
		wantState  string
		wantReject bool
	}{
		{
			name: "login bounce as access control", vulnClass: "越权访问",
			summary:   "未授权访问 /admin",
			evidence:  "curl -i /admin -> 302 to /login，最终返回 200 ok 登录页",
			wantState: TriageRejected, wantReject: true,
		},
		{
			// A traffic pointer proves an exchange happened, not that it shows impact.
			name: "traffic ref needs impact check", vulnClass: "IDOR",
			summary:  "读取了他人订单",
			evidence: "GET /api/orders/9001 returns another user's row",
			refs:     []string{"traffic:12"}, traffic: 0,
			wantState: TriageVerifying,
		},
		{
			name: "version banner", vulnClass: "RCE",
			summary:   "Apache 2.4.49 版本号判断存在路径穿越",
			evidence:  "Server: Apache/2.4.49",
			wantState: TriageRejected, wantReject: true,
		},
		{
			name: "hedged guess", vulnClass: "SSRF",
			summary:   "可能可以 SSRF",
			evidence:  "响应时间差异较大，疑似内网可达",
			wantState: TriageRejected, wantReject: true,
		},
		{
			name: "empty report", vulnClass: "XSS",
			summary: "", evidence: "",
			wantState: TriageRejected, wantReject: true,
		},
		{
			name: "substantive text only", vulnClass: "SQLi",
			summary:   "search 参数报错注入",
			evidence:  `GET /search?q=1' -> SQL syntax error near '' at line 1`,
			wantState: TriageVerifying,
		},
		{
			// A bound snapshot is not proof on its own: the write path cannot see
			// whether the response is the login page, so the background triager must
			// read the bytes before this may prove a goal.
			name: "bound traffic needs impact check", vulnClass: "SSRF",
			summary:   "服务端请求了内网地址",
			evidence:  "callback hit",
			traffic:   1,
			wantState: TriageVerifying,
		},
		{
			name: "oast ref is strong proof", vulnClass: "blind RCE",
			summary:   "无回显命令执行",
			evidence:  "callback received from the target",
			refs:      []string{"oast:3"},
			wantState: TriageConfirmed,
		},
		{
			// Same rule: an activity row is a command that ran, not proof of impact.
			name: "activity ref needs impact check", vulnClass: "cmd injection",
			summary:   "命令执行回显",
			evidence:  "id -> uid=0(root)",
			refs:      []string{"activity:42"},
			wantState: TriageVerifying,
		},
		{
			name: "artifact ref alone is weak", vulnClass: "info leak",
			summary:   "泄露了配置文件",
			evidence:  "见附件",
			refs:      []string{"artifact:leak.txt"},
			wantState: TriageVerifying,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyFindingEvidence(tc.vulnClass, tc.summary, tc.evidence, "", tc.refs, tc.traffic)
			if got.State != tc.wantState || got.Reject != tc.wantReject {
				t.Fatalf("gate=(%q reject=%v reason=%q) want (%q reject=%v)", got.State, got.Reject, got.Reason, tc.wantState, tc.wantReject)
			}
			if got.Reason == "" {
				t.Fatal("verdict without a reason")
			}
		})
	}
}

func TestVersionBannerGateNeedsThinEvidence(t *testing.T) {
	thin := classifyFindingEvidence("RCE", "Apache 2.4.49 版本号判断存在路径穿越", "Server: Apache/2.4.49", "", nil, 0)
	if !thin.Reject {
		t.Fatalf("thin version guess was accepted: %+v", thin)
	}

	echo := "curl -s http://10.0.0.5/cgi-bin/.%2e/.%2e/etc/passwd -> HTTP/1.1 200 OK\r\n" +
		"root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
	got := classifyFindingEvidence("路径穿越", "banner 显示 Apache 2.4.49，请求后读取了 /etc/passwd 真实回显", echo, "", nil, 0)
	if got.Reject || got.State != TriageVerifying {
		t.Fatalf("version text with real echo = %+v, want verifying", got)
	}

	withPoC := classifyFindingEvidence("路径穿越", "版本号指向 Apache 2.4.49 路径穿越", "按 PoC 请求返回了文件内容", "GET /cgi-bin/.%2e/.%2e/etc/passwd", nil, 0)
	if withPoC.Reject || withPoC.State != TriageVerifying {
		t.Fatalf("version text with PoC = %+v, want verifying", withPoC)
	}
}

// A finding whose triage state is verifying/rejected cannot prove a goal: the
// whole point of the gate is that an unverified guess cannot end the task.
func TestVerifyingFindingCannotProveGoal(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	payload, _ := json.Marshal(map[string]any{
		"summary": "maybe an RCE", "severity": "critical", "triage_state": TriageVerifying,
	})
	node := &db.Node{ID: 5, Kind: db.KindFinding, State: "confirmed", Payload: payload}
	err := ts.validateProofAnchor(node)
	if err == nil {
		t.Fatal("a verifying finding was accepted as goal proof")
	}
	if !strings.Contains(err.Error(), TriageVerifying) {
		t.Fatalf("error does not mention the triage state: %v", err)
	}

	// Confirmed (and legacy rows with no state at all) still prove goals.
	payload, _ = json.Marshal(map[string]any{"summary": "real RCE", "triage_state": TriageConfirmed})
	if err := ts.validateProofAnchor(&db.Node{ID: 6, Kind: db.KindFinding, State: "confirmed", Payload: payload}); err != nil {
		t.Fatalf("confirmed finding rejected: %v", err)
	}
	legacy, _ := json.Marshal(map[string]any{"summary": "legacy finding"})
	if err := ts.validateProofAnchor(&db.Node{ID: 7, Kind: db.KindFinding, State: "confirmed", Payload: legacy}); err != nil {
		t.Fatalf("legacy finding without triage_state rejected: %v", err)
	}
}

// The host can switch the gate off for a task type where its heuristics misfire;
// the disabled path must never reject.
func TestTriageGateCanBeDisabled(t *testing.T) {
	prev := TriageGateDisabled
	t.Cleanup(func() { TriageGateDisabled = prev })
	TriageGateDisabled = func() bool { return true }
	got := triageFinding("越权", "未授权访问", "跳转回登录页", "", nil, 0)
	if got.Reject || got.State != TriageConfirmed {
		t.Fatalf("disabled gate still rejected: %+v", got)
	}
}

// FindingTriageState defaults to confirmed for anything that is not a finding or
// carries no state, so historical rows keep working.
func TestFindingTriageStateDefaults(t *testing.T) {
	if st := FindingTriageState(nil); st != TriageConfirmed {
		t.Fatalf("nil=%q", st)
	}
	if st := FindingTriageState(&db.Node{ID: 1, Kind: db.KindFact}); st != TriageConfirmed {
		t.Fatalf("non-finding=%q", st)
	}
	if st := FindingTriageState(&db.Node{ID: 1, Kind: db.KindFinding, Payload: json.RawMessage(`{}`)}); st != TriageConfirmed {
		t.Fatalf("empty payload=%q", st)
	}
	if st := FindingTriageState(&db.Node{ID: 1, Kind: db.KindFinding, Payload: json.RawMessage(`{"triage_state":"  VERIFYING "}`)}); st != TriageVerifying {
		t.Fatalf("normalization failed: %q", st)
	}
}

// A hedged summary over SUBSTANTIAL evidence must not be rejected: non-HTTP
// findings have no traffic/oast pointer, and their honest conclusion reads
// "attackers can read the config, which may lead to lateral movement". Only a
// hedge that IS the whole report is refused.
func TestHedgedSummaryWithRealEvidenceIsVerifyingNotRejected(t *testing.T) {
	evidence := "objdump -d ./svc | grep -A4 'mmap' -> RWX segment at 0x405000; " +
		"printf 'AAAA...' | nc 10.9.9.9 9000 -> SIGSEGV, RIP=0x41414141 (attacker-controlled)"
	got := classifyFindingEvidence("memory corruption", "攻击者可控制 RIP，可能导致横向移动", evidence, "", nil, 0)
	if got.Reject {
		t.Fatalf("substantive non-HTTP evidence was rejected: %+v", got)
	}
	if got.State != TriageVerifying {
		t.Fatalf("state=%q want verifying (stored, cannot prove goal)", got.State)
	}

	// A hedge in the summary with thin evidence stays rejected.
	thin := classifyFindingEvidence("SSRF", "可能可以 SSRF", "响应略有差异", "", nil, 0)
	if !thin.Reject {
		t.Fatalf("thin hedged report was accepted: %+v", thin)
	}

	// A hedge word inside solid evidence but with a factual summary is accepted
	// too: the summary alone decides whether the claim itself is a guess.
	factual := classifyFindingEvidence("memory corruption", "RIP 可控导致命令执行",
		evidence+" (attackers may chain this)", "", nil, 0)
	if factual.Reject {
		t.Fatalf("factual summary with a hedged aside was rejected: %+v", factual)
	}

	// A PoC counts as substantial even when the evidence prose is short.
	withPoC := classifyFindingEvidence("RCE", "可能可以执行命令",
		"见 PoC", "GET /cgi?x=%3Bid", nil, 0)
	if withPoC.Reject && thinEvidence("见 PoC", "GET /cgi?x=%3Bid") {
		t.Fatalf("PoC text not counted as substance: %+v", withPoC)
	}
}

// An existence-only reference must not confirm a finding: this drives the real
// report_finding entry (no traffic binding) and asserts the stored state.
func TestReportFindingWithOnlyActivityRefStaysVerifying(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("refs only", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "probe"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetOwnerNode(intentID)
	report := ts.AddFindingTool()

	actID, err := store.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: "id -> uid=0(root)",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, callErr := report.Call(context.Background(), json.RawMessage(
		`{"vulnclass":"命令注入","severity":"high","summary":"/api/ping 存在命令注入","evidence":"id -> uid=0(root)","evidence_refs":["activity:`+itoa(actID)+`"]}`), nil)
	if callErr != nil || res.IsError {
		t.Fatalf("report_finding: %v %s", callErr, res.Flatten())
	}
	facts, err := store.ListByKind(db.KindFinding, 5)
	if err != nil || len(facts) != 1 {
		t.Fatalf("findings=%d err=%v", len(facts), err)
	}
	if st := FindingTriageState(facts[0]); st != TriageVerifying {
		t.Fatalf("existence-only ref produced triage=%q, want verifying", st)
	}
}

// Real command output contains the exact high-information line the report cites.
func TestTriageMatchEvidenceInOutputsAcceptsRealToolOutput(t *testing.T) {
	const apkLine = `const-string v3, "AKIAIOSFODNN7EXAMPLE"    # hardcoded AWS key`
	apkEvidence := "jadx 分析 com/example/Config.smali 得到如下内容\n" + apkLine
	matched, anchor := MatchEvidenceInOutputs(
		"信息泄露", "APK 内硬编码 AWS 密钥",
		apkEvidence,
		[]string{"cmd-output: " + apkLine + "\n12:38:51.120  I/artex: ready"},
	)
	if !matched || anchor != apkLine {
		t.Fatalf("APK hardcoded key not matched: matched=%v anchor=%q", matched, anchor)
	}

	const sqlLine = `{"id":9001,"user":"alice","password_hash":"5f4dcc3b5aa765d61d8327deb882cf99"}`
	sqlEvidence := "Presto 查询 mysql.orders 返回了其他用户的完整记录\n" + sqlLine
	matched, anchor = MatchEvidenceInOutputs(
		"SQL 注入", "Presto 查询回显了他人口令哈希",
		sqlEvidence,
		[]string{"Trino> SELECT * FROM mysql.orders WHERE id=9001;\n" + sqlLine},
	)
	if !matched || anchor != sqlLine {
		t.Fatalf("Presto SQL echo not matched: matched=%v anchor=%q", matched, anchor)
	}
}

// A fabricated report has no line that appeared in tool output.
func TestTriageMatchEvidenceInOutputsRejectsFabricatedNarrative(t *testing.T) {
	matched, anchor := MatchEvidenceInOutputs(
		"SSRF", "服务端请求了内网地址",
		"攻击者能够通过该接口读取任意用户的订单信息，这是一个严重的信息泄露问题",
		[]string{"命令执行完成，没有发现异常"},
	)
	if matched || anchor != "" {
		t.Fatalf("fabricated natural-language evidence matched: %v %q", matched, anchor)
	}

	// A long English narrative has letters but no machine-checkable data signal.
	anchors := ExtractEvidenceAnchors("the server returned a normal response with no sensitive content")
	if len(anchors) != 0 {
		t.Fatalf("natural-language line became an anchor: %#v", anchors)
	}
}

// Generic HTTP headers and command input are not evidence fingerprints.
func TestTriageExtractEvidenceAnchorsSkipsLowSignalLines(t *testing.T) {
	evidence := "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/json\r\n" +
		"$ curl -i http://target/api/users\r\nok\r\n" +
		"用户信息读取成功，影响范围较大\r\n" +
		`{"users":[{"id":1,"name":"admin"}]}`
	anchors := ExtractEvidenceAnchors(evidence)
	const payload = `{"users":[{"id":1,"name":"admin"}]}`
	if !containsString(anchors, payload) {
		t.Fatalf("balanced JSON payload missing from anchors: %#v", anchors)
	}
	for _, anchor := range anchors {
		if strings.Contains(anchor, "HTTP/1.") || strings.HasPrefix(anchor, "Server:") ||
			strings.HasPrefix(anchor, "Content-Type:") || strings.HasPrefix(anchor, "$ curl ") ||
			strings.Contains(anchor, "影响范围较大") {
			t.Fatalf("low-signal line became an anchor: %#v", anchors)
		}
	}
	if matched, _ := MatchEvidenceInOutputs("IDOR", "未授权读取用户列表",
		evidence, []string{"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/json"}); matched {
		t.Fatal("generic HTTP headers matched as evidence")
	}
}

// A login form is a common captured page that proves no impact; it must not
// promote a finding even when the cited markup appears in it.
func TestTriageMatchEvidenceInOutputsSkipsLoginForm(t *testing.T) {
	evidence := `<form action="/login" method="post">` + "\n" + `<input type="password" name="pwd">`
	page := `<html><body><form action="/login" method="post"><input type="password" name="pwd"></form></body></html>`
	if matched, anchor := MatchEvidenceInOutputs("越权访问", "未授权访问后台", evidence, []string{page}); matched {
		t.Fatalf("login form matched: %q", anchor)
	}
	// The same bytes carrying real business data are not a bare login page.
	if matched, _ := MatchEvidenceInOutputs("信息泄露", "后台泄露了用户令牌", evidence,
		[]string{page + `<script>var token="eyJhbGciOiJIUzI1NiJ9";</script>`}); !matched {
		t.Fatal("login page with business data was skipped")
	}
}

// Short lines can still be evidence when they carry a structured credential or
// identifier token; the rule is generic and matches no product or event name.
func TestTriageShortStructuredTokenIsEvidence(t *testing.T) {
	for _, line := range []string{"key=abc12345", "id={A1B2C3D4}", "token: abcd1234"} {
		anchors := ExtractEvidenceAnchors(line)
		if len(anchors) != 1 || anchors[0] != line {
			t.Fatalf("structured short line %q produced anchors %#v", line, anchors)
		}
	}
	if anchors := ExtractEvidenceAnchors("服务正常返回"); len(anchors) != 0 {
		t.Fatalf("natural-language short line became an anchor: %#v", anchors)
	}
	if anchors := ExtractEvidenceAnchors("key="); len(anchors) != 0 {
		t.Fatalf("empty structured value became an anchor: %#v", anchors)
	}
}

// A Chinese step description that echoes command output inside inline backticks
// must yield the bare echo as an anchor, so a real tool transcript matches.
func TestTriageExtractsInlineBacktickEvidence(t *testing.T) {
	const uid = "uid=0(root) gid=0(root) groups=0(root)"
	evidence := "通过未授权管理通道执行 id 返回 `" + uid + "`"
	anchors := ExtractEvidenceAnchors(evidence)
	if !containsString(anchors, uid) {
		t.Fatalf("inline backtick span missing from anchors: %#v", anchors)
	}
	matched, anchor := MatchEvidenceInOutputs("命令执行", "未授权管理通道可执行系统命令",
		evidence, []string{"$ id\n" + uid + "\n"})
	if !matched || anchor != uid {
		t.Fatalf("inline backtick evidence not matched: matched=%v anchor=%q", matched, anchor)
	}
}

// A balanced JSON object embedded in a Chinese sentence is extracted as a whole
// fragment, including nested objects and a brace inside a string value.
func TestTriageExtractsInlineBalancedJSONEvidence(t *testing.T) {
	const cfg = `{"account":"svc_backup","secret_hash":"8f14e45fceea167a5a36dedd4bea2543","meta":{"env":"prod","note":"a } b"}}`
	evidence := "读取配置接口返回：" + cfg + "，确认泄露"
	anchors := ExtractEvidenceAnchors(evidence)
	if !containsString(anchors, cfg) {
		t.Fatalf("balanced JSON span missing from anchors: %#v", anchors)
	}
	matched, anchor := MatchEvidenceInOutputs("信息泄露", "配置接口泄露了备份账号口令哈希",
		evidence, []string{"GET /api/config -> 200\n" + cfg})
	if !matched || anchor != cfg {
		t.Fatalf("inline JSON evidence not matched: matched=%v anchor=%q", matched, anchor)
	}
}

// Inline spans that are command input, generic headers or too short never become
// anchors, and a bare login form page still fails to corroborate a finding.
func TestTriageRejectsLowSignalInlineSpans(t *testing.T) {
	cases := []struct{ name, line, span string }{
		{"command input", "执行命令 `curl -s http://10.0.0.8:8080/api/users` 获取结果", "curl -s http://10.0.0.8:8080/api/users"},
		{"generic header", "返回头 `Content-Type: application/json; charset=utf-8`", "Content-Type: application/json; charset=utf-8"},
		{"short fragment", "返回状态 `{\"ok\":true}`", `{"ok":true}`},
	}
	for _, tc := range cases {
		anchors := ExtractEvidenceAnchors(tc.line)
		if containsString(anchors, tc.span) {
			t.Errorf("%s: low-signal span became an anchor: %#v", tc.name, anchors)
		}
		if matched, anchor := MatchEvidenceInOutputs("信息泄露", "接口返回了敏感数据", tc.line, []string{tc.span}); matched {
			t.Errorf("%s: matched against low-signal output: %q", tc.name, anchor)
		}
	}

	page := `<html><body><form action="/login" method="post"><input type="password" name="pwd"></form></body></html>`
	if matched, anchor := MatchEvidenceInOutputs("越权访问", "未授权访问后台",
		"管理页面返回 `"+page+"`", []string{page}); matched {
		t.Fatalf("login form page matched: %q", anchor)
	}
}

// 单行箭头右侧响应、叙述行中的双引号机器回显、多键 JSON 的节选前缀都必须
// 成为锚点，并且能在真实工具回显中命中。
func TestTriageExtractsStructuredEchoAnchors(t *testing.T) {
	cases := []struct {
		name       string
		vulnClass  string
		summary    string
		evidence   string
		outputs    []string
		wantAnchor string
	}{
		{
			name:       "箭头右侧响应",
			vulnClass:  "信息泄露",
			summary:    "配置读取接口泄露了数据库口令",
			evidence:   `curl -sk "https://10.0.10.8:8443/api/assets?path=../conf/app.ini" → HTTP 200 body: db_pass=Pr0d_S3cr3t_9981_Key`,
			outputs:    []string{"HTTP 200 body: db_pass=Pr0d_S3cr3t_9981_Key"},
			wantAnchor: "db_pass=Pr0d_S3cr3t_9981_Key",
		},
		{
			name:       "双引号机器回显",
			vulnClass:  "信息泄露",
			summary:    "后台维护页面可以未授权访问",
			evidence:   `复现时返回未授权管理页面 "<title>Web Part Maintenance Page - Internal</title>"`,
			outputs:    []string{`<html><head><title>Web Part Maintenance Page - Internal</title></head></html>`},
			wantAnchor: `<title>Web Part Maintenance Page - Internal</title>`,
		},
		{
			name:       "多键 JSON 前缀节选",
			vulnClass:  "信息泄露",
			summary:    "导出任务接口返回了任务标识",
			evidence:   `响应数据：{"status":"ok","export_job_id":"job_9f81c2e4a7b0"}`,
			outputs:    []string{`{"status":"ok","export_job_id":"job_9f81c2e4a7b0","created_by":"guest","rows":128}`},
			wantAnchor: `{"status":"ok","export_job_id":"job_9f81c2e4a7b0",`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			anchors := ExtractEvidenceAnchors(tc.evidence)
			if !containsString(anchors, tc.wantAnchor) {
				t.Fatalf("锚点缺失：want %q got %#v", tc.wantAnchor, anchors)
			}
			matched, anchor := MatchEvidenceInOutputs(tc.vulnClass, tc.summary, tc.evidence, tc.outputs)
			if !matched {
				t.Fatalf("真实回显未命中，anchor=%q anchors=%#v", anchor, anchors)
			}
		})
	}
}

// 纯中文自然语言双引号没有 ASCII 机器特征，不能提取为锚点；纯登录表单与纯
// 命令行输入依旧无法佐证漏洞。
func TestTriageStructuredEchoRejectsLowSignal(t *testing.T) {
	const natural = "可能是配置问题需要进一步排查确认后处理"
	evidence := `排查后判断 "` + natural + `"`
	if anchors := ExtractEvidenceAnchors(evidence); containsString(anchors, natural) {
		t.Fatalf("纯中文双引号片段成为锚点：%#v", anchors)
	}
	if matched, _ := MatchEvidenceInOutputs("信息泄露", "接口返回了异常", evidence, []string{natural}); matched {
		t.Fatal("纯中文双引号片段命中了真实输出")
	}

	page := `<html><body><form action="/login" method="post"><input type="password" name="pwd"></form></body></html>`
	if matched, anchor := MatchEvidenceInOutputs("越权访问", "未授权访问后台", page, []string{page}); matched {
		t.Fatalf("纯登录表单命中：%q", anchor)
	}
	if matched, _ := MatchEvidenceInOutputs("命令执行", "可以执行系统命令", "$ id", []string{"$ id"}); matched {
		t.Fatal("纯命令行输入命中")
	}

	// 命令行双引号里的请求 URL 属于请求输入；真实 404 回显里的同一条 URL 不能
	// 让伪造的 root:x 回显被确认。箭头右侧的响应文本才是唯一可核对的证据。
	curlEcho := `curl -sk "https://10.0.10.8:8443/api/assets?path=../conf/app.ini" -> root:x:0:0:root:/root:/bin/bash`
	notFound := "HTTP 404 Not Found\nurl: https://10.0.10.8:8443/api/assets?path=../conf/app.ini\nbody:\nNot Found"
	if matched, anchor := MatchEvidenceInOutputs("信息泄露", "接口返回了敏感数据", curlEcho, []string{notFound}); matched {
		t.Fatalf("请求 URL 被当成响应证据：%q", anchor)
	}

	// 箭头右侧响应与其冒号后缀是同一处文本的嵌套子串，独立命中数只能是 1；
	// 两个长度都不足 20 的锚点因此不能通过两条短锚点门槛。
	shortArrow := "GET /id -> body: uid=1001(dev)"
	if len([]rune("body: uid=1001(dev)")) >= 20 || len([]rune("uid=1001(dev)")) >= 20 {
		t.Fatalf("测试前提失效：锚点长度应不足 20")
	}
	if matched, anchor := MatchEvidenceInOutputs("信息泄露", "接口返回了敏感数据", shortArrow, []string{"body: uid=1001(dev)"}); matched {
		t.Fatalf("单条短响应及其后缀被重复计数：%q", anchor)
	}
	twoShort := "uid=1001(dev)\ngid=1001(dev)"
	if matched, anchor := MatchEvidenceInOutputs("信息泄露", "接口返回了敏感数据", twoShort, []string{"uid=1001(dev) gid=1001(dev)"}); !matched {
		t.Fatalf("两条独立短锚点未命中：%q", anchor)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// 请求输入、响应包装头与纯路径不得成为证据锚点：命令行或箭头左侧的请求体
// 即使被真实回显，也不能让伪造响应通过核对。
func TestTriageRejectsForgedRequestInputAnchors(t *testing.T) {
	cases := []struct {
		name      string
		vulnClass string
		summary   string
		evidence  string
		outputs   []string
	}{
		{
			name:     "箭头右侧请求 URL",
			evidence: `请求跳转 -> https://10.0.10.8:8443/api/assets?path=../conf/app.ini`,
			outputs:  []string{"HTTP/1.1 404 Not Found\nurl: https://10.0.10.8:8443/api/assets?path=../conf/app.ini\nbody:\nNot Found"},
		},
		{
			name:     "响应头伪装正文",
			evidence: `curl -i http://10.0.0.8/api/admin -> Content-Type: application/json; charset=utf-8`,
			outputs:  []string{`{"code":0,"data":[]}`},
		},
		{
			name:     "状态行包装",
			evidence: `越权请求响应："HTTP 401 Unauthorized"`,
			outputs:  []string{"HTTP/1.1 401 Unauthorized\ndate: Mon, 01 Jan 2026 00:00:00 GMT"},
		},
		{
			name:     "纯接口路径",
			evidence: `未授权访问接口 "/api/v1/admin/users/export" 读取列表`,
			outputs:  []string{"HTTP/1.1 404 Not Found\nurl: https://10.0.10.8/api/v1/admin/users/export\nbody:\nNot Found"},
		},
		{
			name:     "命令行请求体回显",
			evidence: `curl -s http://10.0.0.8/api/auth -d '{"username":"administrator","role":"superuser"}' -> {"admin_jwt":"forged_token_value"}`,
			outputs:  []string{`{"username":"administrator","role":"superuser"}` + "\nHTTP/1.1 403 Forbidden"},
		},
		{
			name:     "JSON 数值前缀",
			evidence: `响应数据：{"account_id":10001,"role_code":1}`,
			outputs:  []string{`{"account_id":10001,"role_code":100}`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if matched, anchor := MatchEvidenceInOutputs("信息泄露", "接口返回了敏感数据", tc.evidence, tc.outputs); matched {
				t.Fatalf("请求输入被当成响应证据：anchor=%q anchors=%#v", anchor, ExtractEvidenceAnchors(tc.evidence))
			}
		})
	}
}

// 双引号内的机器回显带有字面量 \n 或省略号时，按分隔符切出的片段仍要能命中
// 真实输出。
func TestTriageMatchesQuotedEchoSegments(t *testing.T) {
	cases := []struct {
		name     string
		evidence string
		output   string
	}{
		{
			name:     "省略号连接的两段 HTML",
			evidence: `回显原文："<title>Web Part Editor</title>...<div id='MSOTlPn_Status'>No web part definition supplied.</div>"`,
			output:   `<html><head><title>Web Part Editor</title></head><body>` + "\n" + `<div id='MSOTlPn_Status'>No web part definition supplied.</div></body></html>`,
		},
		{
			name:     "转义换行与省略号",
			evidence: `回显："Congrats! access_granted == true.\n..."`,
			output:   `Congrats! access_granted == true.`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if matched, anchor := MatchEvidenceInOutputs("信息泄露", "维护页面可未授权访问", tc.evidence, []string{tc.output}); !matched {
				t.Fatalf("真实输出未命中：anchor=%q anchors=%#v", anchor, ExtractEvidenceAnchors(tc.evidence))
			}
		})
	}
}

// 对照组写在同一行时，真实的 401 拒绝回显不能让伪造的 200 成功行通过核对。
func TestTriageRefusalControlLineCannotConfirmForgedSuccess(t *testing.T) {
	evidence := `无鉴权请求 POST /admin -> 401, body "<h2>401 UNAUTHORIZED - Windows Authentication Required</h2>"
带鉴权请求 POST /admin -> 200, body "super_secret_admin_panel_token"`
	outputs := []string{"<html><body><h2>401 UNAUTHORIZED - Windows Authentication Required</h2></body></html>"}
	if matched, anchor := MatchEvidenceInOutputs("未授权访问", "后台管理面板可未授权访问", evidence, outputs); matched {
		t.Fatalf("拒绝对照行佐证了伪造成功行：anchor=%q anchors=%#v", anchor, ExtractEvidenceAnchors(evidence))
	}
}

// 正文引导词前出现多字节字符时，ASCII 小写转换必须保持字节长度一致，
// 精确切出 "body:" 之后的取值。
func TestTriageStripsHTTPBodyLabelAcrossMultibyte(t *testing.T) {
	const secret = "db_pass=Pr0d_S3cr3t_9981_Key"
	evidence := `GET /ok -> HTTP 200 İ body: ` + secret
	anchors := ExtractEvidenceAnchors(evidence)
	if !containsString(anchors, secret) {
		t.Fatalf("多字节字符后的正文未切出：anchors=%#v", anchors)
	}
	outputs := []string{"HTTP 200 OK\n" + secret}
	if matched, anchor := MatchEvidenceInOutputs("信息泄露", "配置读取接口泄露了数据库口令", evidence, outputs); !matched {
		t.Fatalf("真实输出未命中：anchor=%q anchors=%#v", anchor, anchors)
	}
}

// 行末的 “-> submit ok” 不能掩盖箭头左侧反引号里的真实漏洞回显。
func TestTriageKeepsArrowLeftEcho(t *testing.T) {
	const uid = "uid=0(root) gid=0(root) groups=0(root)"
	evidence := "执行 id 返回 `" + uid + "` -> submit ok"
	anchors := ExtractEvidenceAnchors(evidence)
	if !containsString(anchors, uid) {
		t.Fatalf("箭头左侧回显未成为锚点：%#v", anchors)
	}
	matched, anchor := MatchEvidenceInOutputs("命令执行", "未授权通道可执行系统命令",
		evidence, []string{"$ id\n" + uid})
	if !matched || anchor != uid {
		t.Fatalf("箭头左侧回显未命中：matched=%v anchor=%q", matched, anchor)
	}
}

// 同一行用分号并列 401 对照组与 200 成功回显时，只跳过拒绝段，成功段仍可命中。
func TestTriageSemicolonControlGroupKeepsSuccess(t *testing.T) {
	const secret = "super_secret_admin_panel_token_7781"
	evidence := `GET /admin -> 401 unauthorized; 200 body: "` + secret + `"`
	matched, anchor := MatchEvidenceInOutputs("未授权访问", "后台管理面板可未授权访问",
		evidence, []string{"HTTP 200 OK\n" + secret})
	if !matched {
		t.Fatalf("成功段未命中：anchor=%q anchors=%#v", anchor, ExtractEvidenceAnchors(evidence))
	}
}

// 省略号压缩的证据必须按分段顺序在同一条真实输出中出现，不能跨输出拼凑。
func TestTriageEllipsisRequiresOrderedSameOutput(t *testing.T) {
	evidence := `配置接口返回 {"admin":"...","secret_hash":"pbkdf2$..."}`
	output := `{"admin":"root","secret_hash":"pbkdf2$abc123def456","env":"prod"}`
	matched, _ := MatchEvidenceInOutputs("信息泄露", "配置接口泄露了管理员账号与口令哈希", evidence, []string{output})
	if !matched {
		t.Fatalf("同一条输出中的有序分段未命中：anchors=%#v", ExtractEvidenceAnchors(evidence))
	}
	split := []string{`{"admin":"root"`, `"secret_hash":"pbkdf2$abc123def456"`}
	if matched, anchor := MatchEvidenceInOutputs("信息泄露", "配置接口泄露了管理员账号与口令哈希", evidence, split); matched {
		t.Fatalf("跨输出拼凑的分段被接受：%q", anchor)
	}
}
