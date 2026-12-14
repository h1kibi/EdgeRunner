package agent

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A platform refusal is decided before any status or body evidence: the call
// never reached the target, so it cannot be counted as target resistance.
func TestClassifyToolErrorPolicyDenial(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{"guard read-only block", "Blocked by hook: 【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：任务处于只读模式，http_request 仅允许 GET/HEAD/OPTIONS：真实任务缺少授权边界。此操作被禁止。"},
		{"guard program profile block", "Blocked by hook: 【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：动作 exfil 不在 ProgramProfile 允许列表。此操作被禁止。"},
		{"guard emergency stop", "【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：操作者 EdgeRunner 紧急停止：疑似生产数据写入。此操作被禁止。"},
		{"guard approval channel", "Blocked by hook: 【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：确认意图依赖需要人工审批，但当前运行未配置审批通道。此操作被禁止。"},
		{"guard business health", "Blocked by hook: 【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：业务健康存在未复核异常：结账页 500。此操作被禁止。"},
		{"egress refusal", "出站检查拒绝：目标地址不在任务预授权内网范围内，已拒绝访问"},
		{"egress refusal inside a tool prefix", "credential_verify 被出站检查拒绝：目标主机名无法与预授权内网 CIDR 匹配"},
		{"refusal text beside target words", "【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：目标返回 403 forbidden 且 timeout。此操作被禁止。"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if kind := classifyToolError(tc.text); kind != db.ToolErrorPolicyDenied {
				t.Fatalf("classifyToolError(%q) = %q, want %q", tc.text, kind, db.ToolErrorPolicyDenied)
			}
		})
	}
}

// http_request writes its status as the first result line. That structured line
// decides the kind, and body text cannot override it.
func TestClassifyToolErrorUsesHTTPStatus(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"401", "HTTP 401 Unauthorized\nurl: https://app.example.test/\nbody:\nlogin required", db.ToolErrorAuthRejected},
		{"403", "HTTP 403 Forbidden\nurl: https://app.example.test/admin\nbody:\naccess denied", db.ToolErrorPermissionDenied},
		{"404", "HTTP 404 Not Found\nurl: https://app.example.test/missing\nbody:\nnot here", db.ToolErrorNotFound},
		{"429", "HTTP 429 Too Many Requests\nurl: https://app.example.test/\nbody:\nslow down", db.ToolErrorTargetDenied},
		{"500", "HTTP 500 Internal Server Error\nurl: https://app.example.test/\nbody:\nstack trace", db.ToolErrorDefect},
		{"503", "HTTP 503 Service Unavailable\nurl: https://app.example.test/\nbody:\nmaintenance", db.ToolErrorDefect},
		{"body text cannot override 5xx", "HTTP 502 Bad Gateway\nbody:\n403 forbidden page with a timeout note", db.ToolErrorDefect},
		{"body text cannot override 200", "HTTP 200 OK\nurl: https://app.example.test/\nbody:\nerror: timeout while rendering 403 page", db.ToolErrorUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if kind := classifyToolError(tc.text); kind != tc.want {
				t.Fatalf("classifyToolError(%q) = %q, want %q", tc.text, kind, tc.want)
			}
		})
	}
}

// Without a status line the classifier falls back to text, which is the only
// evidence a tool that renders no status gives it.
func TestClassifyToolErrorTextFallback(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"empty", "", db.ToolErrorUnknown},
		{"deadline", "context deadline exceeded", db.ToolErrorTimeout},
		{"refused", "dial tcp 10.0.0.5:3306: connect: connection refused", db.ToolErrorTransport},
		{"unresolved host", "dial tcp: lookup db.example.test: no such host", db.ToolErrorTransport},
		{"bad input", "http_request 入参不是合法 JSON: unexpected end of JSON input", db.ToolErrorParameter},
		{"not found", "目标页面 not found", db.ToolErrorNotFound},
		{"auth rejected", "401 unauthorized", db.ToolErrorAuthRejected},
		{"permission denied", "permission denied for table users", db.ToolErrorPermissionDenied},
		{"rate limited", "429 too many requests", db.ToolErrorTargetDenied},
		{"defect", "panic: runtime error: nil pointer dereference", db.ToolErrorDefect},
		{"health ledger failure is not a policy denial", "读取业务健康台账失败：connection refused", db.ToolErrorTransport},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if kind := classifyToolError(tc.text); kind != tc.want {
				t.Fatalf("classifyToolError(%q) = %q, want %q", tc.text, kind, tc.want)
			}
		})
	}
}

// The database driver still names its categories auth_fail/net_err/protocol/
// query_err; the attempt matrix must receive unified vocabulary values.
func TestClassifyDBAttemptUsesUnifiedErrorKind(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"deadline", errors.New("dial tcp 10.0.0.5:3306: i/o timeout"), db.ToolErrorTransport},
		{"tls negotiation", errors.New("tls: handshake failure"), db.ToolErrorTargetDenied},
		{"permission", errors.New("permission denied for table users"), db.ToolErrorPermissionDenied},
		{"unknown database", errors.New("Error 1049: Unknown database 'app'"), db.ToolErrorParameter},
		{"unclassified driver state", errors.New("driver returned an unexpected state"), db.ToolErrorDefect},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind := db.NormalizeToolErrorKind(classifyDBErrorKind(tc.err))
			if kind != tc.want {
				t.Fatalf("classifyDBErrorKind(%q) = %q, want %q", tc.err, kind, tc.want)
			}
			if again := db.NormalizeToolErrorKind(kind); again != kind {
				t.Fatalf("kind %q is outside the unified vocabulary (normalizes to %q)", kind, again)
			}
		})
	}
}
