package db

import (
	"errors"
	"strconv"
	"strings"
)

// SecretReplacement is one ordered text replacement applied to historical
// activity rows.
type SecretReplacement struct {
	Find    string
	Replace string
}

// RedactActivitySecrets replaces known secret values in a task's existing
// activity summary/detail rows. The write path redacts new rows; this closes the
// gap for rows written before the secret was registered. It returns the number
// of updated rows summed over replacements (a row matching two secrets counts
// twice).
func (d *DB) RedactActivitySecrets(taskID int64, replacements []SecretReplacement) (int64, error) {
	if d == nil {
		return 0, nil
	}
	if taskID <= 0 {
		return 0, errors.New("activity redaction requires task id")
	}
	var total int64
	for _, replacement := range replacements {
		if strings.TrimSpace(replacement.Find) == "" || replacement.Find == replacement.Replace {
			continue
		}
		res, err := d.Exec(`
UPDATE activity SET
  summary = replace(summary, $2, $3),
  detail  = replace(detail, $2, $3)
WHERE exploration_id = (SELECT exploration_id FROM tasks WHERE id = $1)
  AND (position($2 in COALESCE(summary,'')) > 0 OR position($2 in COALESCE(detail,'')) > 0)`,
			taskID, replacement.Find, replacement.Replace)
		if err != nil {
			return total, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += affected
	}
	return total, nil
}

// RedactLLMRecordSecrets replaces known secret values in a task's recorded LLM
// request/response bodies. The recording path redacts new rows; this closes the
// gap for rows written before the secret was registered. It returns the number
// of updated rows summed over replacements (a row matching two secrets counts
// twice).
func (d *DB) RedactLLMRecordSecrets(taskID int64, replacements []SecretReplacement) (int64, error) {
	if d == nil {
		return 0, nil
	}
	if taskID <= 0 {
		return 0, errors.New("llm record redaction requires task id")
	}
	var total int64
	for _, replacement := range replacements {
		if strings.TrimSpace(replacement.Find) == "" || replacement.Find == replacement.Replace {
			continue
		}
		res, err := d.Exec(`
UPDATE llm_records SET
  request_body  = replace(request_body, $2, $3),
  response_body = replace(response_body, $2, $3),
  raw_request   = replace(raw_request, $2, $3),
  raw_response  = replace(raw_response, $2, $3)
WHERE task_id = $1::text
  AND (position($2 in COALESCE(request_body,'')) > 0
    OR position($2 in COALESCE(response_body,'')) > 0
    OR position($2 in COALESCE(raw_request,'')) > 0
    OR position($2 in COALESCE(raw_response,'')) > 0)`,
			strconv.FormatInt(taskID, 10), replacement.Find, replacement.Replace)
		if err != nil {
			return total, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += affected
	}
	return total, nil
}

// CountActivitySecretMatches counts activity rows containing find for one task.
// It never returns the matched text, only the row count, so an audit can run
// before a destructive replacement.
func (d *DB) CountActivitySecretMatches(taskID int64, find string) (int64, error) {
	if d == nil {
		return 0, nil
	}
	if taskID <= 0 {
		return 0, errors.New("activity redaction requires task id")
	}
	find = strings.TrimSpace(find)
	if find == "" {
		return 0, nil
	}
	var count int64
	err := d.QueryRow(`SELECT COUNT(*) FROM activity
WHERE exploration_id = (SELECT exploration_id FROM tasks WHERE id=$1)
  AND (position($2 in COALESCE(summary,'')) > 0 OR position($2 in COALESCE(detail,'')) > 0)`,
		taskID, find).Scan(&count)
	return count, err
}

// CountLLMRecordSecretMatches counts recorded LLM rows containing find for one
// task. It never returns the matched text.
func (d *DB) CountLLMRecordSecretMatches(taskID int64, find string) (int64, error) {
	if d == nil {
		return 0, nil
	}
	if taskID <= 0 {
		return 0, errors.New("llm record redaction requires task id")
	}
	find = strings.TrimSpace(find)
	if find == "" {
		return 0, nil
	}
	var count int64
	err := d.QueryRow(`SELECT COUNT(*) FROM llm_records
WHERE task_id=$1::text
  AND (position($2 in COALESCE(request_body,'')) > 0
    OR position($2 in COALESCE(response_body,'')) > 0
    OR position($2 in COALESCE(raw_request,'')) > 0
    OR position($2 in COALESCE(raw_response,'')) > 0)`,
		strconv.FormatInt(taskID, 10), find).Scan(&count)
	return count, err
}
