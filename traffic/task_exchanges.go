package traffic

import (
	"errors"
	"net"
	"strings"
)

const (
	taskExchangesDefaultLimit = 100
	taskExchangesMaxLimit     = 500
)

// applyHostFilter appends the same host/port constraint traffic_search uses.
// The returned path is the URL path named by a full-URL argument (empty for a
// bare host/host:port), which callers may use as an additional contains filter.
func applyHostFilter(q string, args []any, host string) (string, []any, string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return q, args, "", nil
	}
	hostName, port, err := normalizeSearchHost(host)
	if err != nil {
		return q, args, "", err
	}
	q += ` AND host=?`
	args = append(args, hostName)
	if port != "" {
		authority := net.JoinHostPort(hostName, port)
		alts := []string{"%://" + authority + "/%", "%://" + authority + "?%", "%://" + authority}
		if isDefaultPort(hostName, port) {
			alts = append(alts, "%://"+hostName+"/%", "%://"+hostName+"?%", "%://"+hostName)
		}
		q += ` AND (` + strings.Repeat(`url LIKE ? OR `, len(alts)-1) + `url LIKE ?)`
		for _, a := range alts {
			args = append(args, a)
		}
	}
	return q, args, urlPathOf(host), nil
}

// TaskExchanges returns recorded exchange metadata for one task only, newest
// first. host is optional and accepts the same host/host:port/URL forms as
// traffic_search. limit defaults to 100 and is capped at 500. Bodies are never
// read; no matching rows yields an empty slice.
func (t *Traffic) TaskExchanges(taskID int64, host string, limit int) ([]ExchangeMeta, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("流量索引不可用")
	}
	if taskID <= 0 {
		return nil, errors.New("task_id 必须为正整数")
	}
	if limit <= 0 {
		limit = taskExchangesDefaultLimit
	}
	if limit > taskExchangesMaxLimit {
		limit = taskExchangesMaxLimit
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path,task_id,intent_id FROM exchanges WHERE task_id=?`
	args := []any{taskID}
	var err error
	q, args, _, err = applyHostFilter(q, args, host)
	if err != nil {
		return nil, err
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ExchangeMeta, 0)
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &m.TaskID, &m.IntentID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
