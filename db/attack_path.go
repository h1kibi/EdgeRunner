package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Attack path node kinds. Every node is materialized from one persisted row;
// the graph never synthesizes a node for a subject that has no row of its own.
const (
	AttackPathKindAsset      = "asset"
	AttackPathKindFoothold   = "foothold"
	AttackPathKindCredential = "credential"
	AttackPathKindChannel    = "channel"
	AttackPathKindCapability = "capability"
	AttackPathKindFinding    = "finding"
)

// Attack path relations.
const (
	AttackPathRelationReachableVia    = "reachable_via"
	AttackPathRelationAuthenticatedAs = "authenticated_as"
	AttackPathRelationHasChannel      = "has_channel"
	AttackPathRelationGrantsPrivilege = "grants_privilege"
	AttackPathRelationAffectedBy      = "affected_by"
	// AttackPathRelationRequires links a capability to a condition its holder
	// still had to satisfy. The edge direction is capability -> prerequisite, so
	// "A requires B" reads directly; the condition is not an executable path.
	AttackPathRelationRequires = "requires"
	// AttackPathRelationViaChannel records the transport a capability was
	// actually obtained through. It is observed only when the capability row
	// names a persisted pivot channel.
	AttackPathRelationViaChannel = "via_channel"
	// AttackPathRelationViaInstance records the entry instance (a foothold row)
	// a capability was obtained through, so a rebuilt entry stays distinguishable.
	AttackPathRelationViaInstance = "via_instance"
)

// Attack path edge assertions. Observed edges come from a persisted structured
// reference; verified edges were confirmed by an executed action (an auth_ok
// attempt); inferred edges only match labels or names and are discovery
// candidates, never executable paths.
const (
	AttackPathAssertionObserved = "observed"
	AttackPathAssertionInferred = "inferred"
	AttackPathAssertionVerified = "verified"
)

func attackPathConfidence(assertion string) float64 {
	if assertion == AttackPathAssertionInferred {
		return 0.5
	}
	return 1
}

// AttackPathNode is one control-plane entity. ID is stable across rebuilds so a
// planner can diff two snapshots without relying on row order.
type AttackPathNode struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Label        string   `json:"label"`
	TrustZone    string   `json:"trust_zone"`
	Status       string   `json:"status"`
	Privilege    string   `json:"privilege"`
	EvidenceRefs []string `json:"evidence_refs"`
	// Instance names the entry instance recorded on the row (capability:
	// foothold:<id> or fingerprint; foothold: its epoch). Empty means unknown.
	Instance string `json:"instance,omitempty"`
	// LastVerifiedAt carries the ledger's verification time. A closed local
	// channel does not clear it; it describes the last observed success.
	LastVerifiedAt *time.Time `json:"last_verified_at,omitempty"`
}

// AttackPathEdge is one persisted relation between two nodes. Evidence names
// the row and column that produced the edge; Confidence is 1 for a reference
// stored on the row and lower only for a derived name match.
type AttackPathEdge struct {
	From       string  `json:"from"`
	To         string  `json:"to"`
	Relation   string  `json:"relation"`
	Evidence   string  `json:"evidence,omitempty"`
	Assertion  string  `json:"assertion"`
	Confidence float64 `json:"confidence,omitempty"`
}

// AttackPathGraph is the task-scoped control-plane view.
type AttackPathGraph struct {
	TaskID    int64            `json:"task_id"`
	Nodes     []AttackPathNode `json:"nodes"`
	Edges     []AttackPathEdge `json:"edges"`
	Truncated bool             `json:"truncated"`
}

const attackPathQueryLimit = 5000

type attackPathAsset struct {
	ID            int64
	Type          string
	NetworkZone   string
	Domain        string
	RootDomain    string
	IP            string
	URL           string
	AppName       string
	ServiceName   string
	ViaAssetID    sql.NullInt64
	ViaFootholdID sql.NullInt64
}

type attackPathBuilder struct {
	nodes   []AttackPathNode
	edges   []AttackPathEdge
	exists  map[string]bool
	edgeSet map[string]bool
	// Ordered host/identity keys. Values are node ids so one subject can map to
	// more than one persisted row (for example an IP seen in two task zones).
	assets      map[string][]string
	footholds   map[string][]string
	credentials map[string][]string
	channels    map[string][]string
	// pivotChannels indexes only pivot channels. A capability records its
	// transport as pivot:<name>, so a listener/account with the same name must
	// not be linked as the capability's channel.
	pivotChannels map[string][]string
}

func attackPathNodeID(kind string, id int64) string {
	return kind + ":" + strconv.FormatInt(id, 10)
}

func attackPathAssetLabel(a attackPathAsset) string {
	switch {
	case a.URL != "":
		return a.URL
	case a.AppName != "":
		return a.AppName
	case a.IP != "":
		return a.IP
	case a.Domain != "":
		return a.Domain
	case a.RootDomain != "":
		return a.RootDomain
	case a.ServiceName != "":
		return a.ServiceName
	default:
		return fmt.Sprintf("%s asset", a.Type)
	}
}

func attackPathKey(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func appendAttackPathIndex(index map[string][]string, key, nodeID string) {
	key = attackPathKey(key)
	if key == "" {
		return
	}
	for _, existing := range index[key] {
		if existing == nodeID {
			return
		}
	}
	index[key] = append(index[key], nodeID)
}

func (b *attackPathBuilder) addNode(node AttackPathNode) {
	if node.EvidenceRefs == nil {
		node.EvidenceRefs = []string{}
	}
	if b.exists[node.ID] {
		return
	}
	b.exists[node.ID] = true
	b.nodes = append(b.nodes, node)
}

func (b *attackPathBuilder) addEdge(from, to, relation, evidence, assertion string) {
	if from == "" || to == "" || from == to || !b.exists[from] || !b.exists[to] {
		return
	}
	key := from + "\x00" + relation + "\x00" + to
	if b.edgeSet[key] {
		// A verified observation outranks a name-based candidate for the same
		// relation; never downgrade an existing edge.
		if assertion == AttackPathAssertionVerified {
			for i := range b.edges {
				if b.edges[i].From == from && b.edges[i].To == to && b.edges[i].Relation == relation &&
					b.edges[i].Assertion != AttackPathAssertionVerified {
					b.edges[i].Assertion = AttackPathAssertionVerified
					b.edges[i].Confidence = attackPathConfidence(assertion)
				}
			}
		}
		return
	}
	b.edgeSet[key] = true
	b.edges = append(b.edges, AttackPathEdge{
		From: from, To: to, Relation: relation, Evidence: evidence,
		Assertion: assertion, Confidence: attackPathConfidence(assertion),
	})
}

// resolveSubject maps a capability subject or channel location back to the
// persisted nodes it names. Node-id references win over host/identity keys.
func (b *attackPathBuilder) resolveSubject(subject string) (nodes []string, direct bool) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return nil, false
	}
	if b.exists[subject] {
		return []string{subject}, true
	}
	key := attackPathKey(subject)
	out := make([]string, 0, 2)
	seen := map[string]bool{}
	appendIDs := func(ids []string) {
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, index := range []map[string][]string{b.assets, b.footholds, b.credentials, b.channels} {
		appendIDs(index[key])
	}
	// The control plane registers some capabilities as username@host while the
	// asset index is keyed by the host alone. Only after the exact key misses,
	// retry the asset index with the part after the last @. The edge stays an
	// inferred name match.
	if len(out) == 0 {
		if at := strings.LastIndex(subject, "@"); at >= 0 {
			if host := strings.TrimSpace(subject[at+1:]); host != "" {
				appendIDs(b.assets[attackPathKey(host)])
			}
		}
	}
	return out, false
}

func (d *DB) listAttackPathAssets(taskID int64) ([]attackPathAsset, error) {
	rows, err := d.Query(`
SELECT id, type, COALESCE(network_zone,'global'),
       COALESCE(domain,''), COALESCE(root_domain,''), COALESCE(ip,''),
       COALESCE(url,''), COALESCE(app_name,''), COALESCE(service_name,''),
       via_asset_id, via_foothold_id
FROM assets
WHERE $1 = ANY(task_ids)
   OR id IN (SELECT asset_id FROM task_footholds WHERE task_id=$1)
   OR id IN (SELECT source_asset_id FROM task_credentials WHERE task_id=$1 AND source_asset_id IS NOT NULL)
   OR id IN (
       SELECT (jsonb_array_elements_text(asset_ids))::bigint
       FROM findings
       WHERE task_id=$1 AND jsonb_typeof(asset_ids) = 'array'
   )
ORDER BY id LIMIT 5000`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]attackPathAsset, 0, 16)
	for rows.Next() {
		var a attackPathAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.NetworkZone, &a.Domain, &a.RootDomain, &a.IP,
			&a.URL, &a.AppName, &a.ServiceName, &a.ViaAssetID, &a.ViaFootholdID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) listAttackPathCredentialAttempts(taskID int64) ([]CredentialAttempt, error) {
	rows, err := d.Query(`SELECT id, task_id, credential_id, target_host, target_port, protocol,
 status, last_error, attempt_count, updated_at
 FROM credential_attempts WHERE task_id=$1 ORDER BY id LIMIT 5000`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CredentialAttempt, 0, 8)
	for rows.Next() {
		var a CredentialAttempt
		if err := rows.Scan(&a.ID, &a.TaskID, &a.CredentialID, &a.TargetHost, &a.TargetPort,
			&a.Protocol, &a.Status, &a.LastError, &a.AttemptCount, &a.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (d *DB) listAttackPathChannels(taskID int64) ([]TaskChannel, error) {
	rows, err := d.Query(`SELECT `+taskChannelCols+` FROM task_channels
WHERE task_id=$1 ORDER BY id LIMIT 5000`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TaskChannel, 0, 8)
	for rows.Next() {
		channel, err := scanTaskChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, channel)
	}
	return out, rows.Err()
}

func (d *DB) listAttackPathCapabilities(taskID int64) ([]CapabilityEntry, error) {
	rows, err := d.Query(`SELECT `+capabilityCols+` FROM capability_ledger
WHERE task_id=$1 ORDER BY id LIMIT 5000`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CapabilityEntry, 0, 8)
	for rows.Next() {
		entry, err := scanCapabilityEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

type attackPathFinding struct {
	ID           int64
	Name         string
	VulnClass    string
	Status       string
	AssetIDs     []int64
	EvidenceRefs []string
}

func (d *DB) listAttackPathFindings(taskID int64) ([]attackPathFinding, error) {
	rows, err := d.Query(`SELECT id, COALESCE(name,''), vulnclass, COALESCE(status,'pending'),
       asset_ids::text, COALESCE(array_to_json(triage_refs),'[]')::text
FROM findings WHERE task_id=$1 ORDER BY id LIMIT 5000`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]attackPathFinding, 0, 8)
	for rows.Next() {
		var f attackPathFinding
		var assetIDsJSON, refsJSON string
		if err := rows.Scan(&f.ID, &f.Name, &f.VulnClass, &f.Status, &assetIDsJSON, &refsJSON); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(assetIDsJSON), &f.AssetIDs); err != nil {
			return nil, fmt.Errorf("finding %d asset ids: %w", f.ID, err)
		}
		if err := json.Unmarshal([]byte(refsJSON), &f.EvidenceRefs); err != nil {
			return nil, fmt.Errorf("finding %d evidence refs: %w", f.ID, err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AttackPath returns the task-scoped control-plane graph persisted by the
// foothold, credential, channel, capability and finding ledgers. Unknown or
// deleted tasks return an empty graph instead of an error.
func (d *DB) AttackPath(taskID int64) (*AttackPathGraph, error) {
	graph := &AttackPathGraph{TaskID: taskID, Nodes: []AttackPathNode{}, Edges: []AttackPathEdge{}}
	if d == nil || taskID <= 0 {
		return graph, nil
	}
	var alive bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&alive); err != nil {
		return nil, err
	}
	if !alive {
		return graph, nil
	}

	assets, err := d.listAttackPathAssets(taskID)
	if err != nil {
		return nil, err
	}
	footholds, footholdsTruncated, err := d.listTaskFootholdsLimit(taskID, attackPathQueryLimit)
	if err != nil {
		return nil, err
	}
	credentials, credentialsTruncated, err := d.listTaskCredentialsLimit(taskID, attackPathQueryLimit)
	if err != nil {
		return nil, err
	}
	if len(assets) >= attackPathQueryLimit || footholdsTruncated || credentialsTruncated {
		graph.Truncated = true
	}
	attempts, err := d.listAttackPathCredentialAttempts(taskID)
	if err != nil {
		return nil, err
	}
	channels, err := d.listAttackPathChannels(taskID)
	if err != nil {
		return nil, err
	}
	if len(attempts) >= attackPathQueryLimit || len(channels) >= attackPathQueryLimit {
		graph.Truncated = true
	}
	capabilities, err := d.listAttackPathCapabilities(taskID)
	if err != nil {
		return nil, err
	}
	if len(capabilities) >= attackPathQueryLimit {
		graph.Truncated = true
	}
	findings, err := d.listAttackPathFindings(taskID)
	if err != nil {
		return nil, err
	}
	if len(findings) >= attackPathQueryLimit {
		graph.Truncated = true
	}

	b := &attackPathBuilder{
		nodes:         make([]AttackPathNode, 0, len(assets)+len(footholds)+len(credentials)+len(channels)+len(capabilities)+len(findings)),
		edges:         make([]AttackPathEdge, 0, len(assets)+len(footholds)+len(attempts)+len(channels)+len(capabilities)+len(findings)),
		exists:        make(map[string]bool, len(assets)+len(footholds)+len(credentials)+len(channels)+len(capabilities)+len(findings)),
		edgeSet:       make(map[string]bool),
		assets:        make(map[string][]string),
		footholds:     make(map[string][]string),
		credentials:   make(map[string][]string),
		channels:      make(map[string][]string),
		pivotChannels: make(map[string][]string),
	}
	assetZones := make(map[int64]string, len(assets))

	for _, a := range assets {
		id := attackPathNodeID(AttackPathKindAsset, a.ID)
		assetZones[a.ID] = a.NetworkZone
		b.addNode(AttackPathNode{
			ID: id, Kind: AttackPathKindAsset, Label: attackPathAssetLabel(a),
			TrustZone: a.NetworkZone, Status: "observed",
			EvidenceRefs: []string{id},
		})
		for _, key := range []string{a.IP, a.Domain, a.RootDomain, a.URL, a.AppName, a.ServiceName} {
			appendAttackPathIndex(b.assets, key, id)
		}
	}

	for _, f := range footholds {
		id := attackPathNodeID(AttackPathKindFoothold, f.ID)
		refs := []string{id}
		if f.SourceFactID != nil {
			refs = append(refs, "exploration_node:"+strconv.FormatInt(*f.SourceFactID, 10))
		}
		label := f.PivotName
		if label == "" {
			label = f.Kind
		}
		footholdNode := AttackPathNode{
			ID: id, Kind: AttackPathKindFoothold, Label: label,
			TrustZone: assetZones[f.AssetID], Status: f.State, Privilege: f.Privilege,
			EvidenceRefs: refs,
		}
		if f.InstanceEpoch != 0 {
			footholdNode.Instance = "epoch:" + strconv.FormatInt(f.InstanceEpoch, 10)
		}
		footholdNode.LastVerifiedAt = f.LastVerifiedAt
		b.addNode(footholdNode)
		appendAttackPathIndex(b.footholds, f.PivotName, id)
		appendAttackPathIndex(b.footholds, id, id)
		for _, ip := range f.SelfIPs {
			appendAttackPathIndex(b.footholds, ip, id)
		}
	}

	for _, c := range credentials {
		id := attackPathNodeID(AttackPathKindCredential, c.ID)
		refs := []string{id}
		if c.SourceFactID != nil {
			refs = append(refs, "exploration_node:"+strconv.FormatInt(*c.SourceFactID, 10))
		}
		if c.SourceActivityID != nil {
			refs = append(refs, "activity:"+strconv.FormatInt(*c.SourceActivityID, 10))
		}
		zone := ""
		if c.SourceAssetID != nil {
			refs = append(refs, attackPathNodeID(AttackPathKindAsset, *c.SourceAssetID))
			zone = assetZones[*c.SourceAssetID]
		}
		label := c.Role
		if c.Username != "" {
			label += "/" + c.Username
		}
		if c.Protocol != "" {
			label += " (" + c.Protocol + ")"
		}
		b.addNode(AttackPathNode{
			ID: id, Kind: AttackPathKindCredential, Label: label,
			TrustZone: zone, Status: c.Health, EvidenceRefs: refs,
		})
		appendAttackPathIndex(b.credentials, c.Role, id)
		appendAttackPathIndex(b.credentials, c.Username, id)
		appendAttackPathIndex(b.credentials, id, id)
	}

	for _, channel := range channels {
		id := attackPathNodeID(AttackPathKindChannel, channel.ID)
		b.addNode(AttackPathNode{
			ID: id, Kind: AttackPathKindChannel, Label: channel.Kind + "/" + channel.Name,
			Status: channel.State, EvidenceRefs: []string{id},
			LastVerifiedAt: channel.LastVerifiedAt,
		})
		appendAttackPathIndex(b.channels, channel.Name, id)
		appendAttackPathIndex(b.channels, channel.Location, id)
		appendAttackPathIndex(b.channels, id, id)
		if channel.Kind == "pivot" {
			appendAttackPathIndex(b.pivotChannels, channel.Name, id)
		}
	}

	for _, entry := range capabilities {
		id := attackPathNodeID(AttackPathKindCapability, entry.ID)
		refs := entry.EvidenceRefs
		if len(refs) == 0 {
			refs = []string{id}
		}
		label := entry.Capability
		if entry.Subject != "" {
			label += " @ " + entry.Subject
		}
		b.addNode(AttackPathNode{
			ID: id, Kind: AttackPathKindCapability, Label: label,
			TrustZone: entry.TrustZone, Status: entry.Status, Privilege: entry.Privilege,
			EvidenceRefs: refs, Instance: entry.Instance,
			LastVerifiedAt: entry.LastVerifiedAt,
		})
	}

	for _, f := range findings {
		id := attackPathNodeID(AttackPathKindFinding, f.ID)
		refs := f.EvidenceRefs
		if len(refs) == 0 {
			refs = []string{id}
		}
		label := f.Name
		if label == "" {
			label = f.VulnClass
		}
		b.addNode(AttackPathNode{
			ID: id, Kind: AttackPathKindFinding, Label: label,
			Status: f.Status, EvidenceRefs: refs,
		})
	}

	// Reachability: assets record the foothold or parent asset through which they
	// were discovered.
	for _, a := range assets {
		assetID := attackPathNodeID(AttackPathKindAsset, a.ID)
		if a.ViaFootholdID.Valid {
			b.addEdge(assetID, attackPathNodeID(AttackPathKindFoothold, a.ViaFootholdID.Int64),
				AttackPathRelationReachableVia,
				fmt.Sprintf("assets:%d.via_foothold_id", a.ID), AttackPathAssertionObserved)
		}
		if a.ViaAssetID.Valid {
			b.addEdge(assetID, attackPathNodeID(AttackPathKindAsset, a.ViaAssetID.Int64),
				AttackPathRelationReachableVia,
				fmt.Sprintf("assets:%d.via_asset_id", a.ID), AttackPathAssertionObserved)
		}
	}

	// Credentials: a definite auth_ok cell means the target asset authenticated as
	// that credential; the source asset records where the credential was found.
	for _, a := range attempts {
		if a.Status != AttemptOK {
			continue
		}
		credentialID := attackPathNodeID(AttackPathKindCredential, a.CredentialID)
		for _, assetID := range b.assets[attackPathKey(a.TargetHost)] {
			b.addEdge(assetID, credentialID, AttackPathRelationAuthenticatedAs,
				fmt.Sprintf("credential_attempts:%d", a.ID), AttackPathAssertionVerified)
		}
	}
	for _, c := range credentials {
		if c.SourceAssetID == nil {
			continue
		}
		b.addEdge(attackPathNodeID(AttackPathKindCredential, c.ID),
			attackPathNodeID(AttackPathKindAsset, *c.SourceAssetID),
			AttackPathRelationReachableVia,
			fmt.Sprintf("task_credentials:%d.source_asset_id", c.ID), AttackPathAssertionObserved)
	}

	// Channels: pivot rows and channel rows share the pivot name; a channel that
	// records its location as an asset host also belongs to that asset.
	for _, f := range footholds {
		if f.PivotName == "" {
			continue
		}
		footholdID := attackPathNodeID(AttackPathKindFoothold, f.ID)
		for _, channelID := range b.channels[attackPathKey(f.PivotName)] {
			// The foothold and channel rows only share a pivot name; that is a
			// candidate relationship until a transfer through it is observed.
			b.addEdge(footholdID, channelID, AttackPathRelationHasChannel,
				fmt.Sprintf("task_footholds:%d.pivot_name", f.ID), AttackPathAssertionInferred)
		}
	}
	for _, channel := range channels {
		if channel.Location == "" {
			continue
		}
		channelID := attackPathNodeID(AttackPathKindChannel, channel.ID)
		for _, assetID := range b.assets[attackPathKey(channel.Location)] {
			b.addEdge(assetID, channelID, AttackPathRelationHasChannel,
				fmt.Sprintf("task_channels:%d.location", channel.ID), AttackPathAssertionInferred)
		}
	}

	// Capabilities grant their recorded privilege on the persisted subject. A
	// required/closed capability is a gap, not a granted privilege, so it has no
	// grants_privilege edge.
	for _, entry := range capabilities {
		if entry.Status != CapabilityHeld {
			continue
		}
		capabilityID := attackPathNodeID(AttackPathKindCapability, entry.ID)
		targets, direct := b.resolveSubject(entry.Subject)
		assertion := AttackPathAssertionInferred
		if direct {
			// The subject names a persisted node id, so the row's reference is
			// observed; a host or identity string is only a name match.
			assertion = AttackPathAssertionObserved
		}
		for _, targetID := range targets {
			b.addEdge(capabilityID, targetID, AttackPathRelationGrantsPrivilege,
				fmt.Sprintf("capability_ledger:%d", entry.ID), assertion)
		}
	}

	// Capability provenance and prerequisites: the row's execution channel and
	// entry instance are structured references, while each precondition is
	// resolved against the persisted ledgers. A subject-qualified capability
	// reference is exact; a name-only reference is a candidate that may cover
	// several alternative sources. Neither direction makes a required/closed
	// capability executable.
	for _, entry := range capabilities {
		capabilityID := attackPathNodeID(AttackPathKindCapability, entry.ID)
		if channelName := capabilityPathPivotName(entry.Channel); channelName != "" {
			for _, channelID := range b.pivotChannels[attackPathKey(channelName)] {
				b.addEdge(capabilityID, channelID, AttackPathRelationViaChannel,
					fmt.Sprintf("capability_ledger:%d.channel", entry.ID), AttackPathAssertionObserved)
			}
		}
		if kind, value := splitCapabilityInstance(entry.Instance); kind == "foothold" {
			if id, err := strconv.ParseInt(value, 10, 64); err == nil {
				b.addEdge(capabilityID, attackPathNodeID(AttackPathKindFoothold, id),
					AttackPathRelationViaInstance,
					fmt.Sprintf("capability_ledger:%d.instance", entry.ID), AttackPathAssertionObserved)
			}
		}
		for _, ref := range entry.Preconditions {
			kind, value, ok := strings.Cut(strings.TrimSpace(ref), ":")
			if !ok {
				continue
			}
			evidence := fmt.Sprintf("capability_ledger:%d.preconditions", entry.ID)
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "capability":
				name, subject, hasSubject := strings.Cut(value, "@")
				name = strings.TrimSpace(name)
				subject = strings.TrimSpace(subject)
				for _, candidate := range capabilities {
					if !strings.EqualFold(candidate.Capability, name) {
						continue
					}
					if hasSubject && !strings.EqualFold(candidate.Subject, subject) {
						continue
					}
					assertion := AttackPathAssertionInferred
					if hasSubject {
						// The reference names both capability and subject, so it
						// resolves to an exact ledger pair rather than a name match.
						assertion = AttackPathAssertionObserved
					}
					b.addEdge(capabilityID, attackPathNodeID(AttackPathKindCapability, candidate.ID),
						AttackPathRelationRequires, evidence, assertion)
				}
			case "credential":
				if id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
					b.addEdge(capabilityID, attackPathNodeID(AttackPathKindCredential, id),
						AttackPathRelationRequires, evidence, AttackPathAssertionObserved)
				}
			case "foothold":
				if id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
					b.addEdge(capabilityID, attackPathNodeID(AttackPathKindFoothold, id),
						AttackPathRelationRequires, evidence, AttackPathAssertionObserved)
				}
			case "channel":
				// channel:<name> is a label match; the current syntax has no row
				// id form, so every match stays an inferred candidate. The
				// capability's own transport edge above is the observed reference.
				for _, channelID := range b.channels[attackPathKey(value)] {
					b.addEdge(capabilityID, channelID, AttackPathRelationRequires,
						evidence, AttackPathAssertionInferred)
				}
			}
		}
	}

	// Findings affect every asset referenced by their structured asset_ids.
	for _, f := range findings {
		findingID := attackPathNodeID(AttackPathKindFinding, f.ID)
		for _, assetID := range f.AssetIDs {
			b.addEdge(attackPathNodeID(AttackPathKindAsset, assetID), findingID,
				AttackPathRelationAffectedBy,
				fmt.Sprintf("findings:%d.asset_ids", f.ID), AttackPathAssertionObserved)
		}
	}

	graph.Nodes = b.nodes
	graph.Edges = b.edges
	return graph, nil
}
