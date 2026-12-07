package server

import (
	"strconv"
	"strings"
	"testing"
)

func TestExtractDescriptionSecrets(t *testing.T) {
	cases := []struct {
		description string
		want        string
	}{
		{"X-CUSTOM_TOKEN: 341b658c-e848-43c1-a1cf-f6d4017d1786", "341b658c-e848-43c1-a1cf-f6d4017d1786"},
		{"使用凭据341b658c-e848-43c1-a1cf-f6d4017d1786去测试平台", "341b658c-e848-43c1-a1cf-f6d4017d1786"},
		{"api_key=AbCdEf123456", "AbCdEf123456"},
		{"no secret here", ""},
	}
	for _, tc := range cases {
		got := extractDescriptionSecrets(tc.description)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("extract(%q) = %v, want none", tc.description, got)
			}
			continue
		}
		found := false
		for _, value := range got {
			if value == tc.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("extract(%q) = %v, want %q", tc.description, got, tc.want)
		}
	}
}

func TestRedactDescriptionSecrets(t *testing.T) {
	secret := "341b658c-e848-43c1-a1cf-f6d4017d1786"
	m := &Manager{descriptionSecrets: map[int64][]string{1: {secret}}}
	got := m.redactKnownSecrets("token " + secret + " end")
	if strings.Contains(got, secret) || !strings.Contains(got, "REDACTED") {
		t.Fatalf("redacted = %q", got)
	}
}

func TestRedactKnownSecretsMasksLongerDescriptionTokenWhole(t *testing.T) {
	const (
		taskID = int64(1)
		credID = int64(7)
		short  = "AbCd1234"
		tail   = "567890xyz"
		long   = short + tail
	)
	m := &Manager{}
	m.rememberTaskSecret(taskID, credID, short)
	m.rememberDescriptionSecrets(taskID, "X-CUSTOM_TOKEN: "+long)

	got := m.redactKnownSecrets("普通内容 " + short + " 以及 " + long + " 结束")
	if strings.Contains(got, long) || strings.Contains(got, tail) {
		t.Fatalf("较长的描述令牌未整体遮盖，尾部仍有残留")
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("较长的描述令牌未被描述通道整体遮盖")
	}
	if !strings.Contains(got, "credential:7") {
		t.Fatalf("已登记凭据的受控引用未保留")
	}
	if !strings.Contains(got, "普通内容") || !strings.Contains(got, "结束") {
		t.Fatalf("普通内容未保留")
	}
	if strings.Contains(got, short) {
		t.Fatalf("已登记凭据未被替换为受控引用")
	}
}

func TestRedactKnownSecretsReflectsCredentialChanges(t *testing.T) {
	const (
		taskID = int64(1)
		first  = "FirstCredentialAAAA"
		second = "SecondCredentialBBBB"
	)
	m := &Manager{}
	m.rememberTaskSecret(taskID, 1, first)

	before := m.redactKnownSecrets("连接 " + first)
	if strings.Contains(before, first) || !strings.Contains(before, "credential:1") {
		t.Fatalf("登记凭据后未替换为受控引用")
	}

	m.rememberTaskSecret(taskID, 2, second)
	both := m.redactKnownSecrets("连接 " + first + " 和 " + second)
	if strings.Contains(both, first) || strings.Contains(both, second) {
		t.Fatalf("后续新增凭据未反映到脱敏结果")
	}
	if !strings.Contains(both, "credential:1") || !strings.Contains(both, "credential:2") {
		t.Fatalf("新增凭据的受控引用缺失")
	}

	m.forgetTaskSecret(taskID, 1)
	after := m.redactKnownSecrets("连接 " + first + " 和 " + second)
	if !strings.Contains(after, first) || strings.Contains(after, "credential:1") {
		t.Fatalf("删除凭据后仍返回旧的脱敏结果")
	}
	if strings.Contains(after, second) || !strings.Contains(after, "credential:2") {
		t.Fatalf("未删除的凭据脱敏结果被一并清除")
	}
}

func TestParseTaskDescriptionCredentials(t *testing.T) {
	const secret = "341b658c-e848-43c1-a1cf-f6d4017d1786"
	sanitized, items := parseTaskDescriptionCredentials("X-CUSTOM_TOKEN: " + secret + " 测试 https://internal.example.test")
	if strings.Contains(sanitized, secret) {
		t.Fatalf("sanitized description leaks secret: %q", sanitized)
	}
	if !strings.Contains(sanitized, "[credential-ref-1]") {
		t.Fatalf("missing inert placeholder: %q", sanitized)
	}
	if len(items) != 1 {
		t.Fatalf("items = %+v, want one", items)
	}
	if items[0].Role != "x-custom_token" || items[0].HeaderName != "X-CUSTOM_TOKEN" || items[0].Kind != "token" {
		t.Fatalf("classification = %+v", items[0])
	}
	if items[0].Endpoint != "https://internal.example.test" || items[0].Protocol != "https" {
		t.Fatalf("endpoint = %q protocol = %q", items[0].Endpoint, items[0].Protocol)
	}
}

func TestParseDescriptionCredentialKeepsExplicitCustomHeader(t *testing.T) {
	const secret = "341b658c-e848-43c1-a1cf-f6d4017d1786"
	_, items := parseTaskDescriptionCredentials("使用凭据" + secret + "去测试平台https://internal.example.test")
	if len(items) != 1 || items[0].HeaderName != "" || items[0].Role != "credential" {
		t.Fatalf("items = %+v", items)
	}
}

func TestPrepareTaskCredentialsSanitizesGoal(t *testing.T) {
	const secret = "341b658c-e848-43c1-a1cf-f6d4017d1786"
	description, goal, items := prepareTaskCredentials("X-CUSTOM_TOKEN: "+secret, "用 "+secret+" 调接口 https://internal.example.test")
	if strings.Contains(description, secret) || strings.Contains(goal, secret) {
		t.Fatalf("seed text leaked secret: description=%q goal=%q", description, goal)
	}
	if len(items) != 1 || !strings.Contains(description, items[0].Placeholder) || !strings.Contains(goal, items[0].Placeholder) {
		t.Fatalf("items=%+v description=%q goal=%q", items, description, goal)
	}
}

func TestCreateTaskRegistersDescriptionCredential(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	const secret = "341b658c-e848-43c1-a1cf-f6d4017d1786"
	task, err := m.CreateTask("X-CUSTOM_TOKEN: "+secret+" 访问 https://internal.example.test", "用 "+secret+" 确认平台可用", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if strings.Contains(task.Description, secret) || !strings.Contains(task.Description, "credential:") {
		t.Fatalf("task description = %q", task.Description)
	}
	if strings.Contains(task.Goal, secret) || !strings.Contains(task.Goal, "credential:") {
		t.Fatalf("task goal = %q", task.Goal)
	}
	creds, err := m.pg.ListTaskCredentials(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Role != "x-custom_token" || creds[0].HeaderName != "X-CUSTOM_TOKEN" {
		t.Fatalf("credentials = %+v", creds)
	}
	var rootText string
	if err := m.pg.QueryRow(`SELECT payload::text FROM exploration_nodes WHERE exploration_id=$1 AND state='origin'`, task.ExpID).Scan(&rootText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rootText, secret) || !strings.Contains(rootText, "credential:") {
		t.Fatalf("root fact = %s", rootText)
	}
	if !strings.Contains(rootText, "\"goal\":") {
		t.Fatalf("root fact lost goal: %s", rootText)
	}
	if _, err := m.pg.GetTask(taskID); err != nil {
		t.Fatal(err)
	}
}
