package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// TaskCyberspaceCandidate is one passive space-search result. It carries only
// provider-returned evidence; it is never an asset or an execution grant.
type TaskCyberspaceCandidate struct {
	ID                int64           `json:"id"`
	TaskID            int64           `json:"task_id"`
	Source            string          `json:"source"`
	Target            string          `json:"target"`
	Kind              string          `json:"kind"`
	RootDomain        string          `json:"root_domain"`
	IP                string          `json:"ip"`
	Port              *int            `json:"port"`
	Service           string          `json:"service"`
	OwnershipEvidence json.RawMessage `json:"ownership_evidence"`
	DNSEvidence       json.RawMessage `json:"dns_evidence"`
	ProviderUpdatedAt *time.Time      `json:"provider_updated_at"`
	ObservedAt        time.Time       `json:"observed_at"`
	Status            string          `json:"status"`
	Reason            string          `json:"reason"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	QueryID           *int64          `json:"query_id"`
	ProviderJobID     string          `json:"provider_job_id"`
}

// TaskCyberspaceCandidateInput is the write form. Status is computed by the
// caller from task scope and provider evidence.
type TaskCyberspaceCandidateInput struct {
	TaskID            int64
	Source            string
	Target            string
	Kind              string
	RootDomain        string
	IP                string
	Port              *int
	Service           string
	OwnershipEvidence map[string]any
	DNSEvidence       map[string]any
	ProviderUpdatedAt *time.Time
	Status            string
	Reason            string
	QueryID           int64
	ProviderJobID     string
}

type TaskCyberspaceCandidatePage struct {
	Items    []TaskCyberspaceCandidate `json:"items"`
	Total    int                       `json:"total"`
	Page     int                       `json:"page"`
	PageSize int                       `json:"page_size"`
}

// TaskCyberspaceScope is the set of task-owned roots, hosts, addresses and
// networks a passive query may derive from. Candidates never extend it.
type TaskCyberspaceScope struct {
	Roots   []string
	Domains []string
	IPs     []string
	CIDRs   []string
}

var (
	ErrTaskCyberspaceCandidateNotFound = errors.New("cyberspace candidate not found")
	ErrTaskCyberspaceCandidateInvalid  = errors.New("invalid cyberspace candidate")
)

const taskCyberspaceCandidateColumns = `id, task_id, source, target, kind, root_domain, ip, COALESCE(port,0),
COALESCE(service,''), ownership_evidence::text, dns_evidence::text, provider_updated_at,
observed_at, status, reason, created_at, updated_at, query_id, COALESCE(provider_job_id,'')`

func scanTaskCyberspaceCandidate(sc interface{ Scan(...any) error }) (*TaskCyberspaceCandidate, error) {
	var (
		c            TaskCyberspaceCandidate
		port         int
		ownership    string
		dns          string
		providerTime sql.NullTime
		queryID      sql.NullInt64
	)
	if err := sc.Scan(&c.ID, &c.TaskID, &c.Source, &c.Target, &c.Kind, &c.RootDomain, &c.IP,
		&port, &c.Service, &ownership, &dns, &providerTime, &c.ObservedAt, &c.Status,
		&c.Reason, &c.CreatedAt, &c.UpdatedAt, &queryID, &c.ProviderJobID); err != nil {
		return nil, err
	}
	if port > 0 {
		c.Port = &port
	}
	if queryID.Valid {
		id := queryID.Int64
		c.QueryID = &id
	}
	if providerTime.Valid {
		t := providerTime.Time
		c.ProviderUpdatedAt = &t
	}
	c.OwnershipEvidence = json.RawMessage(ownership)
	c.DNSEvidence = json.RawMessage(dns)
	if len(c.OwnershipEvidence) == 0 {
		c.OwnershipEvidence = json.RawMessage(`{}`)
	}
	if len(c.DNSEvidence) == 0 {
		c.DNSEvidence = json.RawMessage(`{}`)
	}
	return &c, nil
}

func validCyberspaceEngine(engine string) bool {
	switch engine {
	case "fofa", "shodan", "hunter", "daydaymap", "censys":
		return true
	default:
		return false
	}
}

func validCyberspaceSource(source string) bool {
	return validCyberspaceEngine(source)
}

func validCyberspaceKind(kind string) bool {
	switch kind {
	case "subdomain", "ip", "service", "related_ip":
		return true
	default:
		return false
	}
}

func validCyberspaceStatus(status string) bool {
	switch status {
	case "pending", "auto_accepted", "approved", "rejected":
		return true
	default:
		return false
	}
}

func normalizeCyberspaceEvidence(value map[string]any) (json.RawMessage, error) {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: evidence encode: %v", ErrTaskCyberspaceCandidateInvalid, err)
	}
	return raw, nil
}

// UpsertTaskCyberspaceCandidate stores one passive result. An existing operator
// decision (approved/rejected) is preserved when the same provider result is
// fetched again; evidence is refreshed either way.
func (d *DB) UpsertTaskCyberspaceCandidate(input TaskCyberspaceCandidateInput) (*TaskCyberspaceCandidate, error) {
	if d == nil {
		return nil, errors.New("cyberspace candidate store unavailable")
	}
	if input.TaskID <= 0 || !validCyberspaceSource(input.Source) || !validCyberspaceKind(input.Kind) ||
		!validCyberspaceStatus(input.Status) || strings.TrimSpace(input.Target) == "" {
		return nil, ErrTaskCyberspaceCandidateInvalid
	}
	ownership, err := normalizeCyberspaceEvidence(input.OwnershipEvidence)
	if err != nil {
		return nil, err
	}
	dns, err := normalizeCyberspaceEvidence(input.DNSEvidence)
	if err != nil {
		return nil, err
	}
	var port any
	if input.Port != nil && *input.Port > 0 {
		port = *input.Port
	}
	var queryID any
	if input.QueryID > 0 {
		queryID = input.QueryID
	}
	query := `
INSERT INTO task_cyberspace_candidates(
    task_id, source, target, kind, root_domain, ip, port, service,
    ownership_evidence, dns_evidence, provider_updated_at, status, reason,
    query_id, provider_job_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13,$14,$15)
ON CONFLICT (task_id, source, target, (COALESCE(port,0))) DO UPDATE SET
    kind=EXCLUDED.kind,
    root_domain=EXCLUDED.root_domain,
    ip=EXCLUDED.ip,
    service=EXCLUDED.service,
    ownership_evidence=EXCLUDED.ownership_evidence,
    dns_evidence=EXCLUDED.dns_evidence,
    provider_updated_at=EXCLUDED.provider_updated_at,
    query_id=EXCLUDED.query_id,
    provider_job_id=EXCLUDED.provider_job_id,
    observed_at=now(),
    status=CASE WHEN task_cyberspace_candidates.status IN ('approved','rejected')
                THEN task_cyberspace_candidates.status ELSE EXCLUDED.status END,
    reason=CASE WHEN task_cyberspace_candidates.status IN ('approved','rejected')
                THEN task_cyberspace_candidates.reason ELSE EXCLUDED.reason END,
    updated_at=now()
RETURNING ` + taskCyberspaceCandidateColumns
	row := d.QueryRow(query, input.TaskID, input.Source, strings.TrimSpace(input.Target), input.Kind,
		input.RootDomain, input.IP, port, input.Service, string(ownership), string(dns),
		input.ProviderUpdatedAt, input.Status, input.Reason, queryID, input.ProviderJobID)
	return scanTaskCyberspaceCandidate(row)
}

// ListTaskCyberspaceCandidates returns one task's candidates with optional
// status filtering. Another task's rows are never readable through this call.
func (d *DB) ListTaskCyberspaceCandidates(taskID int64, status string, page, pageSize int) (*TaskCyberspaceCandidatePage, error) {
	if d == nil || taskID <= 0 {
		return &TaskCyberspaceCandidatePage{Items: []TaskCyberspaceCandidate{}}, nil
	}
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	status = strings.TrimSpace(status)
	if status != "" && !validCyberspaceStatus(status) {
		return nil, ErrTaskCyberspaceCandidateInvalid
	}
	where := `task_id=$1`
	args := []any{taskID}
	if status != "" {
		where += ` AND status=$2`
		args = append(args, status)
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM task_cyberspace_candidates WHERE `+where, args...).Scan(&total); err != nil {
		return nil, err
	}
	limitAt := len(args) + 1
	query := `SELECT ` + taskCyberspaceCandidateColumns + ` FROM task_cyberspace_candidates WHERE ` + where +
		fmt.Sprintf(` ORDER BY id DESC LIMIT $%d OFFSET $%d`, limitAt, limitAt+1)
	rows, err := d.Query(query, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []TaskCyberspaceCandidate{}
	for rows.Next() {
		candidate, err := scanTaskCyberspaceCandidate(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *candidate)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &TaskCyberspaceCandidatePage{Items: items, Total: total, Page: page, PageSize: pageSize}, nil
}

// SetTaskCyberspaceCandidateStatus changes only the candidate's disposition.
// It never writes assets, task scope, authorized CIDRs, intercept rules or
// intents.
func (d *DB) SetTaskCyberspaceCandidateStatus(taskID, candidateID int64, status, reason string) (*TaskCyberspaceCandidate, error) {
	if d == nil || taskID <= 0 || candidateID <= 0 || (status != "approved" && status != "rejected") {
		return nil, ErrTaskCyberspaceCandidateInvalid
	}
	row := d.QueryRow(`
UPDATE task_cyberspace_candidates
SET status=$3, reason=$4, updated_at=now()
WHERE task_id=$1 AND id=$2
RETURNING `+taskCyberspaceCandidateColumns, taskID, candidateID, status, strings.TrimSpace(reason))
	candidate, err := scanTaskCyberspaceCandidate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskCyberspaceCandidateNotFound
	}
	return candidate, err
}

// TaskCyberspaceScope collects the task-owned query roots, hosts, addresses and
// networks. It reads task_scope, company_scope for company rows and the task's
// linked assets; it never reads cyberspace candidates.
func (d *DB) TaskCyberspaceScope(taskID int64) (TaskCyberspaceScope, error) {
	out := TaskCyberspaceScope{}
	roots := map[string]bool{}
	domains := map[string]bool{}
	ips := map[string]bool{}
	cidrs := map[string]bool{}
	addDomain := func(domain string) {
		domain = DomainKey(domain)
		if domain == "" {
			return
		}
		root, _ := RootDomain(domain)
		if root != "" {
			roots[root] = true
		}
		domains[domain] = true
	}
	addNet := func(network string) {
		network = strings.TrimSpace(network)
		if network == "" {
			return
		}
		if strings.Contains(network, "/") {
			cidrs[network] = true
			return
		}
		ips[network] = true
	}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,'')
FROM task_scope WHERE task_id=$1`, taskID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var kind, domain, network string
		if err := rows.Scan(&kind, &domain, &network); err != nil {
			rows.Close()
			return out, err
		}
		switch kind {
		case "root_domain", "subdomain":
			addDomain(domain)
		case "ip", "cidr":
			addNet(network)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	rows, err = d.Query(`SELECT scope.kind, COALESCE(scope.domain,''), COALESCE(scope.net::text,'')
FROM task_scope task_scope
JOIN company_scope scope ON scope.company_id=task_scope.company_id
WHERE task_scope.task_id=$1 AND task_scope.kind='company'`, taskID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var kind, domain, network string
		if err := rows.Scan(&kind, &domain, &network); err != nil {
			rows.Close()
			return out, err
		}
		switch kind {
		case "domain":
			addDomain(domain)
		case "ip", "cidr":
			addNet(network)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	rows, err = d.Query(`SELECT COALESCE(asset.root_domain,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
FROM task_asset_links link JOIN assets asset ON asset.id=link.asset_id
WHERE link.task_id=$1`, taskID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var root, domain, ip string
		if err := rows.Scan(&root, &domain, &ip); err != nil {
			rows.Close()
			return out, err
		}
		if root != "" {
			addDomain(root)
		}
		if domain != "" {
			addDomain(domain)
		}
		if ip != "" {
			ip = strings.TrimSpace(ip)
			if ip != "" {
				ips[ip] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	out.Roots = sortedSet(roots)
	out.Domains = sortedSet(domains)
	out.IPs = sortedSet(ips)
	out.CIDRs = sortedSet(cidrs)
	return out, nil
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
