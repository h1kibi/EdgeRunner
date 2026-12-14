package agent

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/egress"
)

func TestCheckHTTPEgressRejectsMissingGuard(t *testing.T) {
	target, err := url.Parse("https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	_, err = checkHTTPEgress(context.Background(), HTTPRequestConfig{TaskID: 12}, target, "", egress.ModeDirect, 0)
	if err == nil || !strings.Contains(err.Error(), "缺少出站检查实例") {
		t.Fatalf("nil egress guard was not refused: %v", err)
	}
}

func TestHTTPRequestWithoutEgressGuardIsRefused(t *testing.T) {
	tool := NewHTTPRequestTool(HTTPRequestConfig{})
	res, err := tool.Call(context.Background(), json.RawMessage(`{"url":"https://app.example.test/"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "缺少出站检查实例") {
		t.Fatalf("ordinary request without a guard = %q isErr=%v", res.Flatten(), res.IsError)
	}
}

func TestTaskRunRejectsMissingGuardOnLoopback(t *testing.T) {
	target, err := url.Parse("http://127.0.0.1:9/")
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7})
	_, err = checkHTTPEgress(ctx, HTTPRequestConfig{}, target, "", egress.ModeDirect, 0)
	if err == nil || !strings.Contains(err.Error(), "缺少出站检查实例") {
		t.Fatalf("task run reached loopback without a guard: %v", err)
	}
}
