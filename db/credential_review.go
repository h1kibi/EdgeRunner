package db

import (
	"errors"
	"fmt"
	"log"
	"strings"
)

// CredentialDependents counts the rows a credential-failure review marked.
type CredentialDependents struct {
	ChannelsDegraded   int64
	FootholdsDegraded  int64
	CapabilityRequired bool
}

func markCredentialDependentsForReview(x sqlExecutor, taskID, credID int64, host, zone, reason string) (CredentialDependents, error) {
	var out CredentialDependents
	if taskID <= 0 || credID <= 0 {
		return out, errors.New("credential review requires task and credential id")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "凭据验证失败，需重新核对依赖通道与立足点"
	}
	res, err := x.Exec(`UPDATE task_channels SET
 state='degraded',
 cleanup_note=CASE WHEN cleanup_note='' THEN $3 ELSE cleanup_note || '；' || $3 END,
 updated_at=now()
WHERE task_id=$1 AND credential_id=$2 AND state NOT IN ('cleaned','closed')`,
		taskID, credID, reason)
	if err != nil {
		return out, err
	}
	out.ChannelsDegraded, _ = res.RowsAffected()

	// A foothold carries no credential reference of its own. It is tied to a
	// credential only through the channel that named the pivot session, so the
	// source asset address is never treated as proof of shared identity.
	res, err = x.Exec(`UPDATE task_footholds f SET
 state='degraded',
 health_note=CASE WHEN f.health_note='' THEN $3 ELSE f.health_note || '；' || $3 END,
 updated_at=now()
WHERE f.task_id=$1 AND f.state IN ('active','degraded')
  AND f.pivot_name <> ''
  AND EXISTS (
    SELECT 1 FROM task_channels c
    WHERE c.task_id=f.task_id AND c.credential_id=$2
      AND lower(c.name) = lower(f.pivot_name)
  )`, taskID, credID, reason)
	if err != nil {
		return out, err
	}
	out.FootholdsDegraded, _ = res.RowsAffected()

	if subject := strings.TrimSpace(host); subject != "" {
		if _, err := upsertCapabilityEntry(x, CapabilityEntryInput{
			TaskID: taskID, Capability: "credential_reuse", Subject: subject,
			Privilege: "unknown", TrustZone: strings.TrimSpace(zone),
			Status: CapabilityRequired, Reason: reason,
		}); err != nil {
			log.Printf("[credential] required capability write failed task_id=%d credential_id=%d: %v", taskID, credID, err)
		} else {
			out.CapabilityRequired = true
		}
	}
	if err := recordCredentialDependentsActivity(x, taskID, credID, out, reason); err != nil {
		return out, err
	}
	return out, nil
}

// recordCredentialDependentsActivity keeps the review counts in the task's own
// activity trail, so an operator can see what a credential failure degraded
// without reconstructing it from the current row states.
func recordCredentialDependentsActivity(x sqlExecutor, taskID, credID int64, out CredentialDependents, reason string) error {
	detail := fmt.Sprintf(`{"credential_id":%d,"channels_degraded":%d,"footholds_degraded":%d,"capability_required":%t}`,
		credID, out.ChannelsDegraded, out.FootholdsDegraded, out.CapabilityRequired)
	_, err := x.Exec(`INSERT INTO activity(exploration_id, worker, kind, summary, detail)
SELECT exploration_id, 'credential', 'credential_review', $2, $3
  FROM tasks WHERE id=$1`, taskID, reason, detail)
	return err
}
