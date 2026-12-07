package guard

import (
	"context"
	"encoding/json"
	"testing"
)

func TestHTTPRequestDefenseAttribution(t *testing.T) {
	g := New()
	hooks := g.Hooks()
	result := "HTTP 403 Forbidden\nurl: https://target.example/\nbody:\nForbidden"
	hooks.PostToolUse(context.Background(), "http_request", json.RawMessage(`{"url":"https://target.example/"}`), []byte(result), false)
	if got := g.Attributions(); got["blocked"] != 1 || got["waf"] != 1 {
		t.Fatalf("blocked/waf=%d/%d want 1/1 (%v)", got["blocked"], got["waf"], got)
	}

	hooks.PostToolUse(context.Background(), "http_request", json.RawMessage(`{"url":"https://target.example/"}`), []byte("HTTP 429 Too Many Requests\nbody:\nslow down"), false)
	if got := g.Attributions(); got["rate_limited"] != 1 {
		t.Fatalf("rate_limited=%d want 1 (%v)", got["rate_limited"], got)
	}

	// A normal page that merely mentions captcha is not a challenge page.
	hooks.PostToolUse(context.Background(), "http_request", json.RawMessage(`{"url":"https://target.example/"}`), []byte("HTTP 200 OK\nbody:\nlogin with captcha"), false)
	if got := g.Attributions(); got["blocked"] != 1 {
		t.Fatalf("ordinary captcha page counted as blocked: %v", got)
	}
}

func TestResponseDiffDefenseAttribution(t *testing.T) {
	g := New()
	hooks := g.Hooks()
	hooks.PostToolUse(context.Background(), "response_diff", json.RawMessage(`{"a":{"source":"https://x/"},"b":{"source":"https://x/"}}`),
		[]byte(`{"status_diff":{"a":429,"b":200,"changed":true},"note":""}`), false)
	if got := g.Attributions(); got["rate_limited"] != 1 {
		t.Fatalf("rate_limited=%d want 1 (%v)", got["rate_limited"], got)
	}
	hooks.PostToolUse(context.Background(), "response_diff", json.RawMessage(`{"a":{},"b":{}}`),
		[]byte(`{"status_diff":{"a":200,"b":403,"changed":true},"note":""}`), false)
	if got := g.Attributions(); got["blocked"] != 1 || got["waf"] != 1 {
		t.Fatalf("blocked/waf=%d/%d want 1/1 (%v)", got["blocked"], got["waf"], got)
	}
}

func TestHTTPPlatformBlockNotAttributedToTarget(t *testing.T) {
	g := New()
	hooks := g.Hooks()
	result := "【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：命中资产拦截规则。HTTP 403 Forbidden"
	hooks.PostToolUse(context.Background(), "http_request", json.RawMessage(`{"url":"https://x/"}`), []byte(result), false)
	if got := g.Attributions(); len(got) != 0 {
		t.Fatalf("platform block attributed to target: %v", got)
	}
}
