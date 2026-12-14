package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ObservationContext records the conditions that a fact's judgment depends on.
// Two observations with the same target/object but a different identity, channel
// or instance are not interchangeable evidence.
//
// Target holds the canonical host form (see NormalizeObservationTarget): an
// optional port and IPv6 brackets are removed so the same host recorded from a
// service URL still matches a target_closed/target_reopened event. Instance holds
// the canonical instance reference; a pivot session is PivotObservationInstance.
type ObservationContext struct {
	Target     string `json:"target,omitempty"`
	Object     string `json:"object,omitempty"`
	Identity   string `json:"identity,omitempty"`
	Channel    string `json:"channel,omitempty"`
	Instance   string `json:"instance,omitempty"`
	Action     string `json:"action,omitempty"`
	Result     string `json:"result,omitempty"`
	ResultKind string `json:"result_kind,omitempty"`
}

// Structured result kinds keep "the target rejected this attempt" separate from
// "the direction is gone". A 403, 404, timeout and authentication rejection have
// different implications and must not collapse into one free-text field.
const (
	ObservationResultSuccess      = "success"
	ObservationResultHTTP403      = "http_403"
	ObservationResultHTTP404      = "http_404"
	ObservationResultTimeout      = "timeout"
	ObservationResultAuthRejected = "auth_rejected"
	ObservationResultNotFound     = "not_found"
	ObservationResultNetworkError = "network_error"
	ObservationResultOther        = "other"
)

var ObservationResultKinds = []string{
	ObservationResultSuccess, ObservationResultHTTP403, ObservationResultHTTP404,
	ObservationResultTimeout, ObservationResultAuthRejected, ObservationResultNotFound,
	ObservationResultNetworkError, ObservationResultOther,
}

// NormalizeObservationResultKind canonicalizes a declared result kind.
func NormalizeObservationResultKind(raw string) (string, bool) {
	value := strings.ToLower(strings.TrimSpace(raw))
	for _, kind := range ObservationResultKinds {
		if value == kind {
			return value, true
		}
	}
	return "", false
}

// Review states live inside a fact payload, so historical observations and the
// graph schema stay unchanged.
const (
	ObservationReviewNeedsReview = "needs_review"
	observationReviewKey         = "review_state"
	// observedNodeFilter selects the judgements a review may mark. Origin facts
	// and checkpoints anchor the graph and stay as they are.
	observedNodeFilter = `kind IN ('fact','finding')
  AND NOT (kind='fact' AND (state='origin' OR COALESCE(payload->>'fact_type','')='checkpoint'))`
)

// ReviewState reports the latest review marker on a node. Empty means the node
// has never been invalidated and keeps its original judgment.
func ReviewState(n *Node) (state, reason string, triggerID int64) {
	if n == nil || len(n.Payload) == 0 {
		return "", "", 0
	}
	var p struct {
		ReviewState *struct {
			State     string `json:"state"`
			Reason    string `json:"reason"`
			TriggerID int64  `json:"trigger_node_id"`
		} `json:"review_state"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil || p.ReviewState == nil {
		return "", "", 0
	}
	return p.ReviewState.State, p.ReviewState.Reason, p.ReviewState.TriggerID
}

// ObservationContextOf reads the recorded observation conditions. Facts created
// before this field existed return the zero value.
func ObservationContextOf(n *Node) ObservationContext {
	if n == nil || len(n.Payload) == 0 {
		return ObservationContext{}
	}
	var p struct {
		Observation *ObservationContext `json:"observation_context"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil || p.Observation == nil {
		return ObservationContext{}
	}
	return *p.Observation
}

// NormalizeObservationTarget reduces a target host to the canonical closure key:
// an optional port and IPv6 brackets are removed and a literal address takes its
// canonical spelling. Target closures use the same form, so a fact recorded as
// "app.example:8443" still matches a closure of "app.example" and a closure
// recorded as "[2001:0db8::1]:443" matches "2001:db8::1".
func NormalizeObservationTarget(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	if value, _, err := net.SplitHostPort(host); err == nil {
		return canonicalObservationHost(value)
	}
	return canonicalObservationHost(host)
}

// canonicalObservationHost unwraps brackets and canonicalizes a literal address.
// A hostname, a zone-scoped address and any other spelling stay as written.
func canonicalObservationHost(value string) string {
	host := strings.Trim(value, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

// PivotObservationInstance is the stable instance reference a pivot-scoped
// observation should carry. The epoch is the session's StartedAt in unix nanos.
func PivotObservationInstance(pivotName string, epoch int64) string {
	name := strings.TrimSpace(pivotName)
	if name == "" {
		return ""
	}
	if epoch <= 0 {
		return "pivot:" + name
	}
	return fmt.Sprintf("pivot:%s@%d", name, epoch)
}

// PivotObservationInstances lists every spelling that identifies one pivot
// session in observation_context.instance. record_fact accepts the canonical
// pivot:<name>@<epoch>, pivot:<name>, or the bare session name, so a session
// change must match all three of that old session and none of another epoch.
func PivotObservationInstances(pivotName string, epoch int64) []string {
	name := strings.TrimSpace(pivotName)
	if name == "" {
		return nil
	}
	out := make([]string, 0, 3)
	seen := map[string]bool{}
	for _, value := range []string{PivotObservationInstance(name, epoch), "pivot:" + name, name} {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// MarkNodesNeedsReview marks the given facts/findings and every node that depends
// on them as needing review. The update is recursive in one statement: a claim
// that cites an observation, a hypothesis that cites the claim, and a decision
// that cites the hypothesis all inherit the invalidation. Historical payloads are
// kept; only the review marker is added.
//
// Returns the ids newly marked. Nodes already marked are not counted again, and
// triggerNodeID (the new observation that caused the review) is never marked.
func (s *ExplorationStore) MarkNodesNeedsReview(ids []int64, reason string, triggerNodeID int64) ([]int64, error) {
	if s == nil || len(ids) == 0 {
		return nil, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("review reason is required")
	}
	return s.markNeedsReview(reason, triggerNodeID,
		`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND id = ANY($2::bigint[]) AND (`+observedNodeFilter+`)`,
		ids)
}

// ClearNeedsReview resolves the review marker on explicitly selected observation
// nodes after an operator re-checks them. The whole prior marker is appended to
// review_history, and the resolved record names the operator who cleared it, so
// the invalidation and its resolution can both be audited; resolved is not
// needs_review, so proof/anchor checks may use the node.
func (s *ExplorationStore) ClearNeedsReview(ids []int64, reason, resolvedBy string) (int64, error) {
	if s == nil || len(ids) == 0 {
		return 0, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return 0, errors.New("clear review reason is required")
	}
	resolvedBy = strings.TrimSpace(resolvedBy)
	if resolvedBy == "" {
		return 0, errors.New("clear review operator is required")
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(
      jsonb_set(payload, '{review_history}',
        COALESCE(payload->'review_history', '[]'::jsonb) || jsonb_build_array(payload->'review_state'), true),
      '{review_state}', jsonb_build_object(
      'state', 'resolved',
      'reason', $3::text,
      'resolved_by', $4::text,
      'previous_reason', COALESCE(payload->'review_state'->>'reason',''),
      'trigger_node_id', COALESCE(payload->'review_state'->>'trigger_node_id','0')::bigint,
      'resolved_at', now()
    ), true), updated_at=now()
WHERE exploration_id=$1 AND id = ANY($2::bigint[])
  AND payload ? 'review_state'
  AND (`+observedNodeFilter+`)`, s.expID, ids, reason, resolvedBy)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// MarkObservationsNeedsReview marks observations whose recorded conditions match
// a non-empty selector field. It is used when the environment changes for a known
// object/identity/instance and the old judgment may no longer hold.
func (s *ExplorationStore) MarkObservationsNeedsReview(selector ObservationContext, reason string, triggerNodeID int64) ([]int64, error) {
	if s == nil {
		return nil, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("review reason is required")
	}
	fields := []struct {
		name  string
		value string
	}{
		{"target", NormalizeObservationTarget(selector.Target)},
		{"object", selector.Object},
		{"identity", selector.Identity},
		{"channel", selector.Channel},
		{"instance", selector.Instance},
		{"action", selector.Action},
	}
	conditions := make([]string, 0, len(fields))
	args := make([]any, 0, len(fields)+1)
	args = append(args, s.expID)
	for _, field := range fields {
		value := strings.TrimSpace(field.value)
		if value == "" {
			continue
		}
		args = append(args, value)
		conditions = append(conditions,
			fmt.Sprintf("payload->'observation_context'->>'%s' = $%d", field.name, len(args)))
	}
	if len(conditions) == 0 {
		return nil, errors.New("observation review selector is empty")
	}
	seed := `SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND (` + observedNodeFilter + `)
  AND ` + strings.Join(conditions, " AND ")
	return s.markNeedsReview(reason, triggerNodeID, seed, args[1:]...)
}

// defaultCredentialReviewReason is recorded when a credential invalidation
// gives no specific reason.
const defaultCredentialReviewReason = "凭据已删除或轮换，使用该身份的观察需要重新确认"

// ReviewCredentialObservations marks facts/findings recorded under one credential
// identity as needing review after the credential is deleted or rotated. Only an
// exact identity match is marked: another credential or a user identity that was
// recorded for the same target keeps its original judgment.
func (s *ExplorationStore) ReviewCredentialObservations(credentialID int64, reason string) ([]int64, error) {
	if credentialID <= 0 {
		return nil, errors.New("credential id is required")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = defaultCredentialReviewReason
	}
	return s.MarkObservationsNeedsReview(
		ObservationContext{Identity: "credential:" + strconv.FormatInt(credentialID, 10)}, reason, 0)
}

// MarkPivotObservationsNeedsReview marks observations bound to one pivot session
// instance, whatever channel carried them and whichever accepted spelling the
// writer used. A new session with the same name but another epoch is a different
// instance and is not marked. triggerNodeID=0 marks every matching node, including
// the old session's source fact.
func (s *ExplorationStore) MarkPivotObservationsNeedsReview(pivotName string, epoch int64, reason string, triggerNodeID int64) ([]int64, error) {
	if s == nil {
		return nil, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("review reason is required")
	}
	instances := PivotObservationInstances(pivotName, epoch)
	if len(instances) == 0 {
		return nil, errors.New("pivot observation instance is empty")
	}
	seed := `SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND (` + observedNodeFilter + `)
  AND COALESCE(payload->'observation_context'->>'instance','') = ANY($2::text[])`
	return s.markNeedsReview(reason, triggerNodeID, seed, instances)
}

// reviewQueryer runs the recursive review update. Both the shared connection
// pool and an open transaction satisfy it, so a foothold replacement can
// invalidate the session it supersedes in the same transaction.
type reviewQueryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// FootholdInstanceReviewReason is the review marker reason for a foothold row
// replaced by another instance of the same pivot name.
func FootholdInstanceReviewReason(pivotName string, epoch int64) string {
	return "立足点实例已变化（" + PivotObservationInstance(pivotName, epoch) + "）"
}

// markFootholdSessionNeedsReview marks one replaced pivot session: every fact
// that opened it, every observation conditioned on its instance and the nodes
// that depend on them. The new session is a runtime object rather than a graph
// node, so there is no trigger to exclude and the old source facts are marked
// with the rest of their history.
func markFootholdSessionNeedsReview(q reviewQueryer, expID int64, pivotName string, epoch int64, sourceFactIDs []int64, reason string) error {
	if expID <= 0 {
		return nil
	}
	if instances := PivotObservationInstances(pivotName, epoch); len(instances) > 0 {
		seed := `SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND (` + observedNodeFilter + `)
  AND COALESCE(payload->'observation_context'->>'instance','') = ANY($2::text[])`
		if _, err := runNeedsReview(q, expID, reason, 0, seed, instances); err != nil {
			return err
		}
	}
	if len(sourceFactIDs) == 0 {
		return nil
	}
	seed := `SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND id = ANY($2::bigint[]) AND (` + observedNodeFilter + `)`
	_, err := runNeedsReview(q, expID, reason, 0, seed, sourceFactIDs)
	return err
}

// markNeedsReview runs the recursive dependency update. seedArgs are parameters
// after exploration_id and may include a bigint[] directly.
func (s *ExplorationStore) markNeedsReview(reason string, triggerNodeID int64, seed string, seedArgs ...any) ([]int64, error) {
	return runNeedsReview(s.db, s.expID, reason, triggerNodeID, seed, seedArgs...)
}

// runNeedsReview performs the recursive review update described by
// MarkNodesNeedsReview on the given connection or transaction.
func runNeedsReview(q reviewQueryer, expID int64, reason string, triggerNodeID int64, seed string, seedArgs ...any) ([]int64, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("review reason is required")
	}
	args := []any{expID}
	args = append(args, seedArgs...)
	// $1 is exploration_id, then seed parameters, then reason/at/trigger.
	reasonPos := len(args) + 1
	atPos := reasonPos + 1
	triggerPos := atPos + 1
	at := time.Now().UTC().Format(time.RFC3339Nano)
	args = append(args, reason, at, triggerNodeID)

	query := fmt.Sprintf(`
WITH RECURSIVE impacted(id) AS (
    %s
    UNION
    SELECT n.id
    FROM exploration_nodes n
    JOIN impacted i ON true
    WHERE n.exploration_id=$1 AND n.kind IN ('fact','finding')
      AND (
        EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(n.payload->'observation_ids','[]'::jsonb)) x WHERE x.value::bigint=i.id)
        OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(n.payload->'claim_ids','[]'::jsonb)) x WHERE x.value::bigint=i.id)
        OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(n.payload->'hypothesis_ids','[]'::jsonb)) x WHERE x.value::bigint=i.id)
        OR EXISTS (
          SELECT 1
          FROM jsonb_array_elements_text(COALESCE(n.payload->'evidence_refs','[]'::jsonb)) ref(value)
          WHERE CASE
            WHEN ref.value ~ '^node:[0-9]{1,18}$' THEN
              substring(ref.value FROM 6)::bigint = i.id
            WHEN ref.value ~ '^finding:[0-9]{1,18}$' THEN
              -- finding:<id> names a findings row visible in this scope, the
              -- same rule ProofSources.Finding applies; only a number with no
              -- visible row falls back to a finding node id. Resolving both
              -- number spaces at once would invalidate an unrelated node whose
              -- id collides with a findings row.
              CASE WHEN EXISTS (
                SELECT 1 FROM findings f
                  JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
                 WHERE f.id=substring(ref.value FROM 9)::bigint
                   AND (t.exploration_id=$1 OR EXISTS (
                     SELECT 1 FROM tasks owner
                       JOIN task_relations r ON r.task_id=owner.id
                      WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
                        AND r.source_task_id=t.id)))
              THEN i.id = (SELECT f.node_id FROM findings f
                            WHERE f.id=substring(ref.value FROM 9)::bigint)
              ELSE (i.id = substring(ref.value FROM 9)::bigint
                    AND EXISTS (SELECT 1 FROM exploration_nodes fn
                                 WHERE fn.exploration_id=$1 AND fn.id=i.id
                                   AND fn.kind='finding'))
              END
            ELSE false
          END
        )
      )
)
UPDATE exploration_nodes AS n
SET payload=jsonb_set(COALESCE(n.payload,'{}'::jsonb), '{%s}',
        jsonb_build_object('state','%s','reason',$%d::text,'at',to_jsonb($%d::text),'trigger_node_id',$%d::bigint), true),
    content_version=content_version+1
WHERE n.exploration_id=$1
  AND n.id IN (SELECT id FROM impacted)
  AND n.id <> $%d
  AND NOT (COALESCE(n.payload,'{}'::jsonb) @> jsonb_build_object('%s', jsonb_build_object('state','%s')))
RETURNING n.id`,
		seed, observationReviewKey, ObservationReviewNeedsReview, reasonPos, atPos, triggerPos,
		triggerPos, observationReviewKey, ObservationReviewNeedsReview)

	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	marked := make([]int64, 0, 4)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		marked = append(marked, id)
	}
	return marked, rows.Err()
}
