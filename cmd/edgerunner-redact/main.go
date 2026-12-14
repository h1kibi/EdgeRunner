// Command edgerunner-redact audits and removes known secret values from a task's
// historical activity and LLM records. It defaults to a dry-run. Applying is
// destructive and requires -backup-confirmed; the command records an audit row
// with before/after counts and verifies that no occurrence remains.
//
// The operator remains responsible for the database backup, the scope of the
// selected tasks and the decision that the listed values are secrets. This tool
// never prints a secret value. Its output lists the covered columns and the
// stores it does not touch, so a zero residual is not read as a clean database.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type replacementInput struct {
	Find    string `json:"find"`
	Replace string `json:"replace"`
}

type secretsFile struct {
	Replacements []replacementInput `json:"replacements"`
}

func main() {
	dsn := flag.String("dsn", os.Getenv("ARTEX_PG_DSN"), "PostgreSQL DSN")
	tasksSpec := flag.String("tasks", "", "comma-separated task ids to clean")
	secretsPath := flag.String("secrets", "", "JSON file with replacements [{find,replace}]")
	apply := flag.Bool("apply", false, "apply the replacement (default: dry-run)")
	backupConfirmed := flag.Bool("backup-confirmed", false, "confirm the database backup exists; required with -apply")
	operator := flag.String("operator", "artex-redact", "audit operator")
	reason := flag.String("reason", "历史敏感数据清理", "audit reason")
	asJSON := flag.Bool("json", true, "JSON output; false = text")
	flag.Parse()

	taskIDs, err := parseTaskIDs(*tasksSpec)
	if err != nil {
		fail(2, err)
	}
	if len(taskIDs) == 0 {
		fail(2, fmt.Errorf("-tasks 必填"))
	}
	replacements, err := loadReplacements(*secretsPath)
	if err != nil {
		fail(2, err)
	}
	if *apply && !*backupConfirmed {
		fail(2, fmt.Errorf("-apply 需要同时提供 -backup-confirmed；先完成数据库备份"))
	}
	if strings.TrimSpace(*operator) == "" {
		fail(2, fmt.Errorf("-operator 不能为空"))
	}
	if strings.TrimSpace(*reason) == "" {
		fail(2, fmt.Errorf("-reason 不能为空"))
	}
	if *dsn == "" {
		resolved, _, derr := db.DSN()
		if derr != nil {
			fail(2, derr)
		}
		*dsn = resolved
	}
	d, err := db.Open(*dsn)
	if err != nil {
		fail(1, err)
	}
	defer d.Close()

	type taskReport struct {
		TaskID            int64  `json:"task_id"`
		ActivityBefore    int64  `json:"activity_before"`
		ActivityAfter     int64  `json:"activity_after"`
		LLMBefore         int64  `json:"llm_before"`
		LLMAfter          int64  `json:"llm_after"`
		Applied           bool   `json:"applied"`
		ResidualRemaining bool   `json:"residual_remaining"`
		AuditID           int64  `json:"audit_id,omitempty"`
		Error             string `json:"error,omitempty"`
	}
	report := struct {
		DryRun       bool         `json:"dry_run"`
		Operator     string       `json:"operator"`
		Reason       string       `json:"reason"`
		Replacements int          `json:"replacements"`
		Tasks        []taskReport `json:"tasks"`
		Covered      []string     `json:"covered"`
		NotCovered   []string     `json:"not_covered"`
		Verification string       `json:"verification"`
	}{
		DryRun: !*apply, Operator: *operator, Reason: *reason, Replacements: len(replacements),
		Tasks: []taskReport{},
		Covered: []string{
			"activity.summary", "activity.detail",
			"llm_records.request_body", "llm_records.response_body",
			"llm_records.raw_request", "llm_records.raw_response",
		},
		NotCovered: []string{
			"traffic 请求/响应正文与请求头",
			"exploration 节点 payload（事实、漏洞、复现步骤）",
			"findings 报告文本与证据引用",
			"磁盘 artifact/downloads 与导出归档",
			"task_credentials 密文与凭据台账",
			"notification_events 快照",
			"应用日志与 LLM 供应商侧留存",
		},
	}

	failed := false
	for _, taskID := range taskIDs {
		item := taskReport{TaskID: taskID}
		for _, replacement := range replacements {
			n, cerr := d.CountActivitySecretMatches(taskID, replacement.Find)
			if cerr != nil {
				item.Error = cerr.Error()
				failed = true
				break
			}
			item.ActivityBefore += n
			n, cerr = d.CountLLMRecordSecretMatches(taskID, replacement.Find)
			if cerr != nil {
				item.Error = cerr.Error()
				failed = true
				break
			}
			item.LLMBefore += n
		}
		if item.Error != "" {
			report.Tasks = append(report.Tasks, item)
			continue
		}
		if *apply {
			item.Applied = true
			if _, err := d.RedactActivitySecrets(taskID, replacements); err != nil {
				item.Error = "activity redaction: " + err.Error()
				failed = true
			}
			if _, err := d.RedactLLMRecordSecrets(taskID, replacements); err != nil {
				item.Error = "llm record redaction: " + err.Error()
				failed = true
			}
			for _, replacement := range replacements {
				n, cerr := d.CountActivitySecretMatches(taskID, replacement.Find)
				if cerr != nil {
					item.Error = "activity verification: " + cerr.Error()
					failed = true
					break
				}
				item.ActivityAfter += n
				n, cerr = d.CountLLMRecordSecretMatches(taskID, replacement.Find)
				if cerr != nil {
					item.Error = "llm verification: " + cerr.Error()
					failed = true
					break
				}
				item.LLMAfter += n
			}
			item.ResidualRemaining = item.ActivityAfter > 0 || item.LLMAfter > 0
			if item.ResidualRemaining {
				failed = true
			}
			change, aerr := d.RecordTaskPolicyChange(taskID, "secret_redaction", *operator, *reason,
				[]string{fmt.Sprintf("activity=%d", item.ActivityBefore), fmt.Sprintf("llm_records=%d", item.LLMBefore)},
				[]string{fmt.Sprintf("activity=%d", item.ActivityAfter), fmt.Sprintf("llm_records=%d", item.LLMAfter)})
			if aerr != nil {
				item.Error = appendError(item.Error, "audit: "+aerr.Error())
				failed = true
			} else {
				item.AuditID = change.ID
			}
		}
		report.Tasks = append(report.Tasks, item)
	}
	if *apply {
		report.Verification = "after=0 才表示替换后未再命中；不等于数据库备份/应用层脱敏已完成"
	} else {
		report.Verification = "dry-run 只统计命中行数，未修改任何数据；应用需 -apply -backup-confirmed"
	}
	if *asJSON {
		data, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(data))
	} else {
		for _, item := range report.Tasks {
			fmt.Printf("task=%d activity=%d->%d llm=%d->%d applied=%v residual=%v audit=%d %s\n",
				item.TaskID, item.ActivityBefore, item.ActivityAfter, item.LLMBefore, item.LLMAfter,
				item.Applied, item.ResidualRemaining, item.AuditID, item.Error)
		}
		fmt.Println("覆盖：" + strings.Join(report.Covered, "、"))
		fmt.Println("未覆盖：" + strings.Join(report.NotCovered, "、"))
		fmt.Println(report.Verification)
	}
	if failed {
		os.Exit(1)
	}
}

func parseTaskIDs(raw string) ([]int64, error) {
	seen := map[int64]bool{}
	out := []int64{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("task id %q 无效", part)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

func loadReplacements(path string) ([]db.SecretReplacement, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("-secrets 必填")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file secretsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		var list []replacementInput
		if err2 := json.Unmarshal(raw, &list); err2 != nil {
			return nil, fmt.Errorf("secrets file 必须为 {\"replacements\":[...]} 或 [...] 形式")
		}
		file.Replacements = list
	}
	out := make([]db.SecretReplacement, 0, len(file.Replacements))
	for i, item := range file.Replacements {
		find := strings.TrimSpace(item.Find)
		if find == "" {
			return nil, fmt.Errorf("replacements[%d].find 不能为空", i)
		}
		replace := item.Replace
		if replace == "" {
			replace = "[REDACTED]"
		}
		if find == replace {
			return nil, fmt.Errorf("replacements[%d] 的 find 与 replace 相同", i)
		}
		out = append(out, db.SecretReplacement{Find: find, Replace: replace})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("secrets file 没有有效替换项")
	}
	return out, nil
}

func appendError(current, next string) string {
	if current == "" {
		return next
	}
	return current + "; " + next
}

func fail(code int, err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(code)
}
