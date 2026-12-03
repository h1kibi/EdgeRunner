package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// InternalNIC records interface configuration (direct) or a verified host
// observation (probed). A configured prefix does not prove reachability.
type InternalNIC struct {
	Iface  string `json:"iface"`
	CIDR   string `json:"cidr"`
	IP     string `json:"ip"`
	Source string `json:"source"`
}

// TaskFoothold is a task-owned pivot with its verified internal networks.
type TaskFoothold struct {
	ID           int64         `json:"id"`
	TaskID       int64         `json:"task_id"`
	AssetID      int64         `json:"asset_id"`
	Kind         string        `json:"kind"`
	Privilege    string        `json:"privilege"`
	InternalNICs []InternalNIC `json:"internal_nics"`
	SelfIPs      []string      `json:"self_ips"`
	GatewayIPs   []string      `json:"gateway_ips"`
	PivotName    string        `json:"pivot_name"`
	State        string        `json:"state"`
	HealthNote   string        `json:"health_note"`
	// InstanceEpoch and EntryFingerprint detect a reused entry address behind a
	// rebuilt container. A new epoch/fingerprint supersedes the old row instead of
	// letting it authorize a different instance.
	InstanceEpoch    int64      `json:"instance_epoch,omitempty"`
	EntryFingerprint string     `json:"entry_fingerprint,omitempty"`
	LastVerifiedAt   *time.Time `json:"last_verified_at,omitempty"`
	SourceFactID     *int64     `json:"source_fact_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at,omitempty"`
}

const taskFootholdCols = `id, task_id, asset_id, kind, privilege, internal_nics,
 self_ips, gateway_ips, pivot_name, state, health_note, instance_epoch, entry_fingerprint,
 last_verified_at, source_fact_id, created_at, updated_at`

func normalizeIPList(ips []string) ([]string, error) {
	out := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return nil, fmt.Errorf("invalid ip %q", raw)
		}
		canonical := ip.String()
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func mergeIPLists(existing, incoming []string) []string {
	out := make([]string, 0, len(existing)+len(incoming))
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			raw = ip.String()
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	for _, raw := range existing {
		add(raw)
	}
	for _, raw := range incoming {
		add(raw)
	}
	return out
}

func decodeIPList(raw []byte) ([]string, error) {
	out := []string{}
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func normalizeInternalNIC(nic InternalNIC) (InternalNIC, error) {
	nic.Iface = strings.TrimSpace(nic.Iface)
	nic.IP = strings.TrimSpace(nic.IP)
	nic.Source = strings.ToLower(strings.TrimSpace(nic.Source))
	if nic.Source != "direct" && nic.Source != "probed" && nic.Source != "interface" {
		return InternalNIC{}, fmt.Errorf("internal nic source %q must be direct, interface or probed", nic.Source)
	}
	cidr := strings.TrimSpace(nic.CIDR)
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return InternalNIC{}, fmt.Errorf("internal nic cidr %q: %w", cidr, err)
	}
	ones, bits := network.Mask.Size()
	if ones == 0 {
		return InternalNIC{}, fmt.Errorf("internal nic cidr %q is a default route", cidr)
	}
	if nic.Source == "probed" && ones != bits {
		return InternalNIC{}, errors.New("probed CIDR must identify a single address")
	}
	if nic.IP != "" && net.ParseIP(nic.IP) == nil {
		return InternalNIC{}, fmt.Errorf("internal nic ip %q is invalid", nic.IP)
	}
	nic.CIDR = network.String()
	return nic, nil
}

func mergeInternalNICs(existing, incoming []InternalNIC) []InternalNIC {
	out := make([]InternalNIC, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))
	add := func(nic InternalNIC) {
		if i, ok := index[nic.CIDR]; ok {
			out[i] = nic
			return
		}
		index[nic.CIDR] = len(out)
		out = append(out, nic)
	}
	for _, nic := range existing {
		add(nic)
	}
	for _, nic := range incoming {
		add(nic)
	}
	return out
}

func normalizeInternalNICs(in []InternalNIC) ([]InternalNIC, error) {
	out := make([]InternalNIC, 0, len(in))
	for _, nic := range in {
		normalized, err := normalizeInternalNIC(nic)
		if err != nil {
			return nil, err
		}
		out = mergeInternalNICs(out, []InternalNIC{normalized})
	}
	return out, nil
}

func scanTaskFoothold(sc interface{ Scan(...any) error }) (TaskFoothold, error) {
	var f TaskFoothold
	var nics, selfIPs, gatewayIPs []byte
	var fact sql.NullInt64
	var verified sql.NullTime
	if err := sc.Scan(&f.ID, &f.TaskID, &f.AssetID, &f.Kind, &f.Privilege, &nics,
		&selfIPs, &gatewayIPs, &f.PivotName, &f.State, &f.HealthNote,
		&f.InstanceEpoch, &f.EntryFingerprint, &verified, &fact, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return TaskFoothold{}, err
	}
	if verified.Valid {
		f.LastVerifiedAt = &verified.Time
	}
	if len(nics) > 0 {
		if err := json.Unmarshal(nics, &f.InternalNICs); err != nil {
			return TaskFoothold{}, fmt.Errorf("decode foothold %d internal nics: %w", f.ID, err)
		}
	}
	var err error
	if f.SelfIPs, err = decodeIPList(selfIPs); err != nil {
		return TaskFoothold{}, fmt.Errorf("decode foothold %d self ips: %w", f.ID, err)
	}
	if f.GatewayIPs, err = decodeIPList(gatewayIPs); err != nil {
		return TaskFoothold{}, fmt.Errorf("decode foothold %d gateway ips: %w", f.ID, err)
	}
	if fact.Valid {
		f.SourceFactID = &fact.Int64
	}
	return f, nil
}

// UpsertTaskFoothold creates or refreshes a foothold and merges verified
// internal networks, deduplicated by canonical CIDR.
func (d *DB) UpsertTaskFoothold(in TaskFoothold) (TaskFoothold, error) {
	if in.TaskID <= 0 || in.AssetID <= 0 {
		return TaskFoothold{}, errors.New("foothold requires task_id and asset_id")
	}
	if strings.TrimSpace(in.Kind) == "" {
		return TaskFoothold{}, errors.New("foothold requires kind")
	}
	nics, err := normalizeInternalNICs(in.InternalNICs)
	if err != nil {
		return TaskFoothold{}, err
	}
	encoded, err := json.Marshal(nics)
	if err != nil {
		return TaskFoothold{}, err
	}
	selfIPs, err := normalizeIPList(in.SelfIPs)
	if err != nil {
		return TaskFoothold{}, fmt.Errorf("foothold self ips: %w", err)
	}
	gatewayIPs, err := normalizeIPList(in.GatewayIPs)
	if err != nil {
		return TaskFoothold{}, fmt.Errorf("foothold gateway ips: %w", err)
	}
	selfEncoded, err := json.Marshal(selfIPs)
	if err != nil {
		return TaskFoothold{}, err
	}
	gatewayEncoded, err := json.Marshal(gatewayIPs)
	if err != nil {
		return TaskFoothold{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskFoothold{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	var stored, storedSelf, storedGateway []byte
	err = tx.QueryRow(`SELECT id, internal_nics, self_ips, gateway_ips FROM task_footholds
WHERE task_id=$1 AND asset_id=$2 AND kind=$3 AND pivot_name=$4
  AND state IN ('active','degraded') FOR UPDATE`,
		in.TaskID, in.AssetID, in.Kind, in.PivotName).Scan(&id, &stored, &storedSelf, &storedGateway)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		out, err := scanTaskFoothold(tx.QueryRow(`INSERT INTO task_footholds(
 task_id, asset_id, kind, privilege, internal_nics, self_ips, gateway_ips,
 pivot_name, state, health_note, instance_epoch, entry_fingerprint, last_verified_at, source_fact_id)
VALUES($1,$2,$3,COALESCE(NULLIF($4,''),'user'),$5,$6,$7,$8,COALESCE(NULLIF($9,''),'active'),$10,
       $11,$12,CASE WHEN COALESCE(NULLIF($9,''),'active') IN ('active','degraded') THEN now() END,$13)
RETURNING `+taskFootholdCols,
			in.TaskID, in.AssetID, in.Kind, in.Privilege, string(encoded),
			string(selfEncoded), string(gatewayEncoded), in.PivotName,
			in.State, in.HealthNote, in.InstanceEpoch, in.EntryFingerprint, in.SourceFactID))
		if err != nil {
			return TaskFoothold{}, err
		}
		if err := tx.Commit(); err != nil {
			return TaskFoothold{}, err
		}
		return out, nil
	case err != nil:
		return TaskFoothold{}, err
	}

	var existing []InternalNIC
	if len(stored) > 0 {
		if err := json.Unmarshal(stored, &existing); err != nil {
			return TaskFoothold{}, fmt.Errorf("decode foothold %d internal nics: %w", id, err)
		}
	}
	merged, err := json.Marshal(mergeInternalNICs(existing, nics))
	if err != nil {
		return TaskFoothold{}, err
	}
	existingSelf, err := decodeIPList(storedSelf)
	if err != nil {
		return TaskFoothold{}, fmt.Errorf("decode foothold %d self ips: %w", id, err)
	}
	existingGateway, err := decodeIPList(storedGateway)
	if err != nil {
		return TaskFoothold{}, fmt.Errorf("decode foothold %d gateway ips: %w", id, err)
	}
	mergedSelf, err := json.Marshal(mergeIPLists(existingSelf, selfIPs))
	if err != nil {
		return TaskFoothold{}, err
	}
	mergedGateway, err := json.Marshal(mergeIPLists(existingGateway, gatewayIPs))
	if err != nil {
		return TaskFoothold{}, err
	}
	out, err := scanTaskFoothold(tx.QueryRow(`UPDATE task_footholds SET
 internal_nics=$2, self_ips=$3, gateway_ips=$4, privilege=COALESCE(NULLIF($5,''),privilege),
 state=COALESCE(NULLIF($9,''),state),
 instance_epoch=CASE WHEN $6 > 0 THEN $6 ELSE instance_epoch END,
 entry_fingerprint=CASE WHEN NULLIF($7,'') IS NOT NULL THEN $7 ELSE entry_fingerprint END,
 last_verified_at=CASE WHEN COALESCE(NULLIF($9,''),state) IN ('active','degraded') THEN now() ELSE last_verified_at END,
 source_fact_id=COALESCE($8,source_fact_id), updated_at=now()
WHERE id=$1 RETURNING `+taskFootholdCols,
		id, string(merged), string(mergedSelf), string(mergedGateway), in.Privilege,
		in.InstanceEpoch, in.EntryFingerprint, in.SourceFactID, in.State))
	if err != nil {
		return TaskFoothold{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskFoothold{}, err
	}
	return out, nil
}

// ListTaskFootholds returns every foothold owned by a task.
func (d *DB) ListTaskFootholds(taskID int64) ([]TaskFoothold, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+taskFootholdCols+` FROM task_footholds WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskFoothold
	for rows.Next() {
		f, err := scanTaskFoothold(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListActiveFootholdCIDRs returns interface and verified host observations for
// active footholds. An empty pivotName includes every active foothold of the
// task. Degraded sessions contribute nothing: a channel that just failed must not
// keep authorizing new lateral targets. Interface CIDRs describe configured
// reachability; probed CIDRs prove a live response.
func (d *DB) ListActiveFootholdCIDRs(taskID int64, pivotName string) ([]*net.IPNet, error) {
	if taskID <= 0 {
		return nil, nil
	}
	query := `SELECT internal_nics FROM task_footholds WHERE task_id=$1 AND state='active'`
	args := []any{taskID}
	if pivotName != "" {
		query += ` AND pivot_name=$2`
		args = append(args, pivotName)
	}
	rows, err := d.Query(query+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*net.IPNet
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var nics []InternalNIC
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &nics); err != nil {
				return nil, err
			}
		}
		for _, nic := range nics {
			if nic.Source != "probed" && nic.Source != "interface" && nic.Source != "direct" {
				continue
			}
			_, network, err := net.ParseCIDR(nic.CIDR)
			if err != nil {
				return nil, fmt.Errorf("foothold cidr %q: %w", nic.CIDR, err)
			}
			if ones, bits := network.Mask.Size(); ones == bits {
				out = append(out, network)
			}
		}
	}
	return out, rows.Err()
}

// UpdateTaskFootholdState records the lifecycle state and its health note.
func (d *DB) UpdateTaskFootholdState(taskID int64, pivotName, state, healthNote string) error {
	switch state {
	case "active", "degraded", "lost", "expired", "superseded":
	default:
		return fmt.Errorf("foothold state %q must be active, degraded, lost, expired or superseded", state)
	}
	res, err := d.Exec(`UPDATE task_footholds SET state=$3, health_note=$4,
last_verified_at=CASE WHEN $3 IN ('active','degraded') THEN now() ELSE last_verified_at END,
updated_at=now()
WHERE task_id=$1 AND pivot_name=$2 AND state IN ('active','degraded')`, taskID, pivotName, state, healthNote)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("foothold %q for task %d not found", pivotName, taskID)
	}
	return nil
}

// MarkTaskFootholdsLostExcept expires active rows whose pivot session no longer
// exists. The process that owned a pivot cannot restore it after a restart, so a
// manager created with no live sessions must purge the ledger before it is used
// as an observation grant.
func (d *DB) MarkTaskFootholdsLostExcept(taskID int64, live []string, reason string) (int64, error) {
	if taskID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`UPDATE task_footholds SET state='lost', health_note=$3, updated_at=now()
WHERE task_id=$1 AND state='active' AND NOT (pivot_name = ANY($2::text[]))`,
		taskID, marshalStringArray(live), reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SupersedeTaskFootholdsForAsset marks older active footholds for one entry asset
// superseded when a rebuilt instance is observed. The current pivot name is
// exempt; a non-empty fingerprint only supersedes rows whose fingerprint differs
// or was never recorded, so restarting the same instance is idempotent.
func (d *DB) SupersedeTaskFootholdsForAsset(taskID, assetID int64, exceptPivot, fingerprint string) (int64, error) {
	if d == nil || taskID <= 0 || assetID <= 0 {
		return 0, nil
	}
	fingerprint = strings.TrimSpace(fingerprint)
	query := `UPDATE task_footholds
SET state='superseded', health_note='入口实例已更新，旧立足点归档', updated_at=now()
WHERE task_id=$1 AND asset_id=$2 AND state IN ('active','degraded')
  AND (pivot_name <> $3`
	args := []any{taskID, assetID, strings.TrimSpace(exceptPivot)}
	if fingerprint != "" {
		query += ` OR (pivot_name = $3 AND (entry_fingerprint = '' OR entry_fingerprint <> $4))`
		args = append(args, fingerprint)
	}
	query += `)`
	res, err := d.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AppendFootholdProbedCIDR records a single observed address for the given
// pivot. Re-appending the same host prefix leaves the list unchanged.
func (d *DB) AppendFootholdProbedCIDR(taskID int64, pivotName, cidrStr string) error {
	nic, err := normalizeInternalNIC(InternalNIC{CIDR: cidrStr, Source: "probed"})
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.Query(`SELECT id, internal_nics FROM task_footholds
WHERE task_id=$1 AND pivot_name=$2 FOR UPDATE`, taskID, pivotName)
	if err != nil {
		return err
	}
	type target struct {
		id  int64
		raw []byte
	}
	var targets []target
	for rows.Next() {
		var item target
		if err := rows.Scan(&item.id, &item.raw); err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("foothold %q for task %d not found", pivotName, taskID)
	}
	for _, item := range targets {
		var existing []InternalNIC
		if len(item.raw) > 0 {
			if err := json.Unmarshal(item.raw, &existing); err != nil {
				return err
			}
		}
		merged, err := json.Marshal(mergeInternalNICs(existing, []InternalNIC{nic}))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE task_footholds SET internal_nics=$2, updated_at=now() WHERE id=$1`, item.id, string(merged)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
