package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEnvBlockedVerdict(t *testing.T) {
	cases := []struct {
		name string
		snap RunSnapshot
		want bool
	}{
		{"platform control", RunSnapshot{SlowPathSummary: "【ARTEX 平台管控·非目标防御】此请求被平台拦截"}, true},
		{"egress refusal", RunSnapshot{SlowPathEvidence: []string{"出站检查拒绝 10.0.0.5:80：目标未授权"}}, true},
		{"allow rule missing", RunSnapshot{ProviderError: "allow_not_configured"}, true},
		{"allow rule message", RunSnapshot{SlowPathSummary: "任务未配置启用的 allow 规则"}, true},
		{"envelope missing", RunSnapshot{ProviderError: "envelope_not_configured"}, true},
		{"envelope mismatch", RunSnapshot{SlowPathSummary: "目标地址不在任务预授权内网范围内，已拒绝访问"}, true},
		{"provider overloaded", RunSnapshot{ProviderError: "overloaded_error from upstream"}, true},
		{"deadline", RunSnapshot{SlowPathEvidence: []string{"context deadline exceeded"}}, true},
		{"reset", RunSnapshot{ProviderError: "read tcp: connection reset by peer"}, true},
		{"bare timeout is target evidence", RunSnapshot{SlowPathSummary: "dial timeout"}, false},
		{"ordinary target evidence", RunSnapshot{SlowPathSummary: "403 from the target WAF", SlowPathEvidence: []string{"admin page returned 200"}}, false},
		{"empty", RunSnapshot{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, got := envBlockedVerdict(tc.snap)
			if got != tc.want {
				t.Fatalf("envBlockedVerdict=%v reason=%q want %v", got, reason, tc.want)
			}
			if got && (reason == "" || len([]rune(reason)) > 200) {
				t.Fatalf("reason=%q", reason)
			}
		})
	}
}

func TestApplyEnvBlockedOverride(t *testing.T) {
	snap := RunSnapshot{
		CycleNo:         3,
		SlowPathSummary: "平台返回 403：【ARTEX 平台管控】目标不在授权范围",
	}
	terminate := cycleDecision{Action: cycleActionTerminate, TerminalState: "stopped", Reason: "慢速判断要求终止"}

	got := applyEnvBlockedOverride(terminate, snap, cycleAnswerNone)
	if got.Action != cycleActionRequest || got.NextCycle != 4 ||
		got.RequestKind != db.WatchdogRequestAsk || got.DefaultRule != "blocked_by_env" {
		t.Fatalf("override = %+v", got)
	}
	if !strings.Contains(got.Reason, "blocked_by_env") || !strings.Contains(got.Reason, "环境或授权阻塞") {
		t.Fatalf("reason = %q", got.Reason)
	}

	if rejected := applyEnvBlockedOverride(terminate, snap, cycleAnswerNo); rejected.Action != cycleActionTerminate {
		t.Fatalf("explicit stop was overridden: %+v", rejected)
	}
	if unchanged := applyEnvBlockedOverride(cycleDecision{Action: cycleActionNext}, snap, cycleAnswerNone); unchanged.Action != cycleActionNext {
		t.Fatalf("non-terminate changed: %+v", unchanged)
	}
	if unchanged := applyEnvBlockedOverride(terminate, RunSnapshot{SlowPathSummary: "ordinary failure"}, cycleAnswerNone); unchanged.Action != cycleActionTerminate {
		t.Fatalf("non-environment terminate changed: %+v", unchanged)
	}
}

func TestKeepRunningOnEnvBlockedAskFailure(t *testing.T) {
	cases := []struct {
		decision cycleDecision
		want     bool
	}{
		{cycleDecision{Action: cycleActionRequest, DefaultRule: "blocked_by_env"}, true},
		{cycleDecision{Action: cycleActionRequest, DefaultRule: "c1_plus_terminate"}, false},
		{cycleDecision{Action: cycleActionTerminate, DefaultRule: "blocked_by_env"}, true},
	}
	for _, tc := range cases {
		if got := keepRunningOnEnvBlockedAskFailure(tc.decision); got != tc.want {
			t.Fatalf("decision=%+v got=%v want=%v", tc.decision, got, tc.want)
		}
	}
}
