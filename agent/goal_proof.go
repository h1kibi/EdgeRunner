package agent

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// RevalidateProofEvidence checks the state and payload of an evidence node.
// The goal tool additionally resolves its provenance inside the transaction.
func RevalidateProofEvidence(kind, state string, payload []byte) error {
	return validateProofNode(&db.Node{Kind: kind, State: state, Payload: payload})
}

func validateProofNode(n *db.Node) error {
	if state, reason, _ := db.ReviewState(n); state == db.ObservationReviewNeedsReview {
		if strings.TrimSpace(reason) == "" {
			reason = "存在未处理的复核标记"
		}
		return fmt.Errorf("节点处于待复核状态（%s），不能作为已确认证据", reason)
	}
	if n.State == db.StateOrigin {
		return fmt.Errorf("任务根事实不能作为已确认证据")
	}
	if n.State != "confirmed" {
		return fmt.Errorf("节点状态为 %q，只有 confirmed 节点能作为已确认证据", n.State)
	}
	switch n.Kind {
	case db.KindFinding:
		if ts := FindingTriageState(n); ts == TriageVerifying || ts == TriageRejected {
			return fmt.Errorf("分诊状态为 %q，不能作为已确认证据", ts)
		}
		if stale := staleTriageVersion(n); stale != "" {
			return fmt.Errorf("%s", stale)
		}
	case db.KindFact:
		p := db.ParseFactPayload(n.Payload)
		switch p.FactType {
		case "", db.FactTypeLegacyUnknown, db.FactTypeObservation, db.FactTypeClaim:
		default:
			return fmt.Errorf("fact_type 为 %s，不能证明目标", p.FactType)
		}
		now := time.Now()
		if db.IsFactExpired(p, now) {
			return fmt.Errorf("已超过 valid_until 有效期")
		}
		if ReportsEnvironmentTermination(strings.ToLower(p.Summary + "\n" + p.Detail)) {
			return fmt.Errorf("证据是环境终止或平台关停状态，不能作为已确认证据")
		}
		if n.Inherited {
			if ok, why := db.CanInheritFact(n, now); !ok {
				return fmt.Errorf("来源任务的证据受继承策略限制（%s），不能作为已确认证据", why)
			}
		}
	default:
		return fmt.Errorf("节点类型 %q 不能作为已确认证据", n.Kind)
	}
	return nil
}

// A fact can derive proof from successful tool output or a confirmed finding.
// File and traffic references alone do not establish that the result succeeded.
func validateGoalProof(root *db.Node, sources db.ProofSources) error {
	if err := validateProofNode(root); err != nil {
		return err
	}
	pending := []*db.Node{root}
	seen := map[int64]bool{root.ID: true}
	for len(pending) > 0 {
		n := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if n.Kind == db.KindFinding {
			return nil
		}
		p := db.ParseFactPayload(n.Payload)
		activityIDs := p.SourceActivityIDs
		nodeIDs, findingIDs := append(p.ObservationIDs, p.ClaimIDs...), []int64(nil)
		for _, raw := range p.EvidenceRefs {
			ref, err := db.ParseEvidenceRef(raw)
			if err != nil {
				continue
			}
			if ref.Kind != "activity" && ref.Kind != "node" && ref.Kind != "finding" {
				continue
			}
			id, _ := strconv.ParseInt(ref.ID, 10, 64) // Checked by ParseEvidenceRef.
			switch ref.Kind {
			case "activity":
				activityIDs = append(activityIDs, id)
			case "node":
				nodeIDs = append(nodeIDs, id)
			case "finding":
				findingIDs = append(findingIDs, id)
			}
		}
		activities, err := sources.Activities(activityIDs)
		if err != nil {
			return fmt.Errorf("核查来源活动失败：%w", err)
		}
		for _, a := range activities {
			if activitySupportsProof(a) {
				return nil
			}
		}
		for _, id := range findingIDs {
			finding, err := sources.Finding(id)
			if err != nil {
				return fmt.Errorf("核查关联漏洞失败：%w", err)
			}
			if finding != nil && validateProofNode(finding) == nil {
				return nil
			}
		}
		for _, id := range nodeIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			source, err := sources.Node(id)
			if err != nil {
				return fmt.Errorf("核查关联证据失败：%w", err)
			}
			if source != nil && validateProofNode(source) == nil {
				pending = append(pending, source)
			}
		}
	}
	return fmt.Errorf("来源活动或关联证据未提供可核验的目标结果")
}

// ReportsEnvironmentTermination reports whether lowered tool/fact text describes
// an environment that has already shut down rather than a target-observed result.
// A platform 409 or "already finished" state is lifecycle bookkeeping, not a
// verified goal result.
func ReportsEnvironmentTermination(lowered string) bool {
	switch PlatformSignal(lowered) {
	case PlatformSignalAlreadyFinished, PlatformSignalPlatformStopped:
		return true
	default:
		return false
	}
}

// localLedgerProofTools are task-bookkeeping writes and reads that never touch a
// target. Their successful tool_result is not evidence that a goal was reached,
// even when record_fact attached it as automatic provenance.
var localLedgerProofTools = map[string]bool{
	"record_capability": true, "record_coverage": true, "record_fact": true,
	"channel_register": true, "channel_state": true, "channel_list": true,
	"application_model_set": true, "application_model_list": true, "business_hypotheses": true,
	"ingest_scan": true, "list_coverage": true, "list_capabilities": true,
	"capability_path": true, "duplicate_audit": true,
}

func activitySupportsProof(a db.ProofActivity) bool {
	tool := strings.TrimSpace(a.Tool)
	if guard.IsLocalOnlyTool(tool) {
		return false
	}
	// Local ledgers and scan-ingest tools write bookkeeping, not a target-observed
	// result. record_fact's automatic provenance can point at one of these, so the
	// tool name alone must disqualify it. business_health stays allowed: it issues
	// a real, low-impact GET/HEAD reachability check against the asset.
	if localLedgerProofTools[tool] {
		return false
	}
	switch strings.ToLower(tool) {
	case "", "list_facts", "read":
		return false
	}
	text := strings.ToLower(a.Result)
	if ReportsEnvironmentTermination(text) || strings.Contains(text, "context deadline exceeded") || strings.Contains(text, "【artex 平台管控") {
		return false
	}
	// The paired call's input is only an exclusion signal: a local network
	// diagnostic hidden in ordinary arguments cannot support the goal, while
	// its absence never turns a result into proof.
	input := strings.ToLower(a.Input)
	for _, marker := range [...]string{
		"ip route", "route print", "ifconfig", "ipconfig", "netstat -rn", "get-netroute", "get-netipaddress",
	} {
		if strings.Contains(text, marker) || strings.Contains(input, marker) {
			return false
		}
	}
	return true
}
