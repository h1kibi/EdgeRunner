package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMCPTokenLifecycleAndAuthentication(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var tokenIDs []int64
	cleanup := func() {
		for _, id := range tokenIDs {
			_, _ = d.Exec(`DELETE FROM mcp_call_audit WHERE token_id=$1`, id)
			_, _ = d.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, id)
		}
	}
	defer cleanup()

	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	plain, tok, err := d.CreateMCPToken("db-token-"+suffix,
		[]string{MCPScopeRead, MCPScopeTaskControl, MCPScopeRead},
		[]int64{3, 3, 5}, []string{"10.0.0.0/8", "2001:db8::/32"}, &expires, "tester")
	if err != nil {
		t.Fatal(err)
	}
	tokenIDs = append(tokenIDs, tok.ID)
	if !strings.HasPrefix(plain, "artex_mcp_") || len(plain) < 40 {
		t.Fatalf("unexpected plaintext token format: %q", plain)
	}
	wantHash := hashMCPToken(plain)
	if tok.TokenHash != wantHash {
		t.Fatalf("create token hash = %q, want %q", tok.TokenHash, wantHash)
	}
	if tok.Name != "db-token-"+suffix || len(tok.Scopes) != 2 ||
		len(tok.AllowedTaskIDs) != 2 || len(tok.AllowedCIDRs) != 2 {
		t.Fatalf("unexpected token metadata: %+v", tok)
	}

	var storedHash string
	if err := d.QueryRow(`SELECT token_hash FROM mcp_tokens WHERE id=$1`, tok.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != wantHash || storedHash == plain {
		t.Fatalf("stored hash = %q, want sha256 hex (not plaintext)", storedHash)
	}
	var rawRow string
	if err := d.QueryRow(`SELECT row_to_json(t)::text FROM mcp_tokens t WHERE id=$1`, tok.ID).Scan(&rawRow); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawRow, plain) {
		t.Fatal("plaintext token was persisted in mcp_tokens")
	}

	list, err := d.ListMCPTokens()
	if err != nil {
		t.Fatal(err)
	}
	var listed *MCPToken
	for _, item := range list {
		if item.ID == tok.ID {
			listed = item
			break
		}
	}
	if listed == nil {
		t.Fatal("created token missing from ListMCPTokens")
	}
	if listed.TokenHash != "" {
		t.Fatal("ListMCPTokens returned token hash")
	}
	if strings.Join(listed.Scopes, ",") != "read,task_control" ||
		len(listed.AllowedTaskIDs) != 2 || listed.AllowedTaskIDs[0] != 3 || listed.AllowedTaskIDs[1] != 5 {
		t.Fatalf("listed token metadata = %+v", listed)
	}
	if listed.ExpiresAt == nil || !listed.ExpiresAt.Equal(expires) || listed.RevokedAt != nil || listed.LastUsedAt != nil {
		t.Fatalf("listed token timestamps = expires:%v revoked:%v last_used:%v", listed.ExpiresAt, listed.RevokedAt, listed.LastUsedAt)
	}

	before := time.Now().Add(-time.Second)
	auth, err := d.AuthenticateMCPToken(plain)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if auth.ID != tok.ID || auth.Name != tok.Name || auth.LastUsedAt == nil || auth.LastUsedAt.Before(before) {
		t.Fatalf("authenticated token = %+v", auth)
	}
	if _, err := d.AuthenticateMCPToken("artex_mcp_not-a-real-token"); !errors.Is(err, ErrMCPTokenInvalid) {
		t.Fatalf("wrong token err = %v, want ErrMCPTokenInvalid", err)
	}

	// token_hash UNIQUE：直接插入重复摘要必须失败。
	if _, err := d.Exec(`INSERT INTO mcp_tokens(name, token_hash) VALUES ($1, $2)`, "dup-"+suffix, storedHash); err == nil {
		t.Fatal("duplicate token_hash was accepted")
	}

	past := time.Now().Add(-time.Hour)
	plainExpired, expiredTok, err := d.CreateMCPToken("expired-"+suffix, []string{MCPScopeRead}, nil, nil, &past, "")
	if err != nil {
		t.Fatal(err)
	}
	tokenIDs = append(tokenIDs, expiredTok.ID)
	if _, err := d.AuthenticateMCPToken(plainExpired); !errors.Is(err, ErrMCPTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrMCPTokenExpired", err)
	}

	revoked1, err := d.RevokeMCPToken(tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked1.RevokedAt == nil {
		t.Fatal("revoke did not set revoked_at")
	}
	firstRevokedAt := *revoked1.RevokedAt
	time.Sleep(10 * time.Millisecond)
	revoked2, err := d.RevokeMCPToken(tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked2.RevokedAt == nil || !revoked2.RevokedAt.Equal(firstRevokedAt) {
		t.Fatalf("idempotent revoke changed revoked_at: %v -> %v", firstRevokedAt, revoked2.RevokedAt)
	}
	if _, err := d.AuthenticateMCPToken(plain); !errors.Is(err, ErrMCPTokenRevoked) {
		t.Fatalf("revoked token err = %v, want ErrMCPTokenRevoked", err)
	}
	if _, err := d.RevokeMCPToken(999999999); !errors.Is(err, ErrMCPTokenNotFound) {
		t.Fatalf("revoke missing err = %v, want ErrMCPTokenNotFound", err)
	}

	for _, tc := range []struct {
		name   string
		token  string
		scopes []string
		tasks  []int64
		cidrs  []string
	}{
		{"空名称", "", []string{MCPScopeRead}, nil, nil},
		{"控制字符", "bad\x01name", []string{MCPScopeRead}, nil, nil},
		{"超长名称", strings.Repeat("a", 101), []string{MCPScopeRead}, nil, nil},
		{"空 scopes", "x-" + suffix, nil, nil, nil},
		{"未知 scope", "x-" + suffix, []string{"admin"}, nil, nil},
		{"负任务 id", "x-" + suffix, []string{MCPScopeRead}, []int64{-1}, nil},
		{"非法 CIDR", "x-" + suffix, []string{MCPScopeRead}, nil, []string{"not-a-cidr"}},
	} {
		if _, _, err := d.CreateMCPToken(tc.token, tc.scopes, tc.tasks, tc.cidrs, nil, ""); !errors.Is(err, ErrMCPTokenInvalid) {
			t.Fatalf("%s: err = %v, want ErrMCPTokenInvalid", tc.name, err)
		}
	}
}

func TestMCPAuditCallRedactionAndFailure(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tokenID := time.Now().UnixNano()
	defer d.Exec(`DELETE FROM mcp_call_audit WHERE token_id=$1`, tokenID)

	args := map[string]any{
		"task_id":  json.Number("42"),
		"text":     "正常内容",
		"password": "pw-secret-value",
		"nested": map[string]any{
			"cookie": "session=abc",
			"token":  "tok-123",
			"safe":   "ok",
		},
		"items": []any{map[string]any{"secret": "s1", "value": "v1"}},
	}
	if err := d.AuditCall(MCPCallAudit{
		TokenID: tokenID, TokenName: "audit-token", Tool: "get_task", TaskID: 42,
		Arguments: args, Allowed: true, Status: "ok", DurationMs: 12, SourceIP: "192.0.2.5",
	}); err != nil {
		t.Fatal(err)
	}
	audits, err := d.ListMCPAudits(100)
	if err != nil {
		t.Fatal(err)
	}
	var got *MCPCallAudit
	for _, item := range audits {
		if item.TokenID == tokenID {
			got = item
			break
		}
	}
	if got == nil {
		t.Fatal("audit row not returned by ListMCPAudits")
	}
	if got.Tool != "get_task" || got.TaskID != 42 || !got.Allowed || got.Status != "ok" ||
		got.DurationMs != 12 || got.SourceIP != "192.0.2.5" || got.TokenName != "audit-token" {
		t.Fatalf("audit fields = %+v", got)
	}
	if got.Arguments["password"] != "***" || got.Arguments["text"] != "正常内容" {
		t.Fatalf("top-level redaction = %+v", got.Arguments)
	}
	nested, _ := got.Arguments["nested"].(map[string]any)
	if nested["cookie"] != "***" || nested["token"] != "***" || nested["safe"] != "ok" {
		t.Fatalf("nested redaction = %+v", nested)
	}
	items, _ := got.Arguments["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("items redaction = %+v", items)
	}
	item, _ := items[0].(map[string]any)
	if item["secret"] != "***" || item["value"] != "v1" {
		t.Fatalf("array redaction = %+v", item)
	}
	var raw string
	if err := d.QueryRow(`SELECT arguments::text FROM mcp_call_audit WHERE id=$1`, got.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"pw-secret-value", "session=abc", "tok-123", "s1"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit args leaked %q: %s", secret, raw)
		}
	}

	broken, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.Close(); err != nil {
		t.Fatal(err)
	}
	if err := broken.AuditCall(MCPCallAudit{TokenID: tokenID, Tool: "get_task"}); err == nil {
		t.Fatal("AuditCall on closed DB should fail")
	}
}
