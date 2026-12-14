package agent

import (
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// accessCapability is one successful access result that should become a held
// capability. It is deliberately built from persisted rows and the actual
// execution channel, never inferred from the target address or an active
// foothold of another session.
type accessCapability struct {
	Capability    string
	Subject       string
	Privilege     string
	TrustZone     string
	Pivot         string
	Instance      string
	CredentialID  int64
	EvidenceRefs  []string
	Preconditions []string
}

// capabilityFinder is the exact-scope lookup implemented by *db.DB. A ledger
// store without it still works: the fallback scans the bounded recent window.
type capabilityFinder interface {
	GetCapabilityEntry(taskID int64, capability, subject, trustZone, channel, instance string) (*db.CapabilityEntry, error)
}

// capabilityNameForControlPoint maps a proven control point to the capability
// the action actually established. Unknown kinds are not guessed.
func capabilityNameForControlPoint(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "ssh", "ssh_exec":
		return "ssh_shell"
	case "db_exec", "db_inspect":
		return "db_access"
	default:
		return ""
	}
}

// accessCapabilityChannel renders the transport that actually carried the
// action. Callers only use it after an execution, so an empty pivot is direct;
// an unrecorded transport is stored as "unknown" by the manual record path.
func accessCapabilityChannel(pivot string) string {
	pivot = strings.TrimSpace(pivot)
	if pivot == "" {
		return db.CapabilityChannelDirect
	}
	return db.CapabilityChannelPrefix + pivot
}

// accessCapabilityPreconditions records the prerequisites the successful action
// depended on. A pivot is both the transport (channel) and a live precondition;
// a credential that was actually used is recorded by id, never by value.
func accessCapabilityPreconditions(c accessCapability) []string {
	out := make([]string, 0, 2)
	if pivot := strings.TrimSpace(c.Pivot); pivot != "" {
		out = append(out, "channel:"+pivot)
	}
	if c.CredentialID > 0 {
		out = append(out, fmt.Sprintf("credential:%d", c.CredentialID))
	}
	for _, ref := range c.Preconditions {
		if ref = strings.TrimSpace(ref); ref != "" {
			out = append(out, ref)
		}
	}
	return out
}

// recordAccessCapability turns a successful access result into a held
// capability. It never updates an already held row for the same execution
// scope: repeated use of one shell must not refresh last_verified_at and read as
// new progress. A required or closed row is reopened with the new evidence.
func (t *ToolSet) recordAccessCapability(c accessCapability) (db.CapabilityEntry, bool, error) {
	if t == nil || t.ledgers == nil || t.taskID <= 0 {
		return db.CapabilityEntry{}, false, nil
	}
	capability := strings.TrimSpace(c.Capability)
	subject := strings.TrimSpace(c.Subject)
	if capability == "" || subject == "" {
		return db.CapabilityEntry{}, false, fmt.Errorf("能力登记缺少 capability 或 subject")
	}
	channel := accessCapabilityChannel(c.Pivot)
	trustZone := strings.TrimSpace(c.TrustZone)
	instance := strings.TrimSpace(c.Instance)
	preconditions := accessCapabilityPreconditions(c)
	evidence := make([]string, 0, len(c.EvidenceRefs))
	for _, ref := range c.EvidenceRefs {
		if ref = strings.TrimSpace(ref); ref != "" {
			evidence = append(evidence, ref)
		}
	}
	if len(evidence) == 0 {
		return db.CapabilityEntry{}, false, fmt.Errorf("能力登记需要至少一条可回查证据引用")
	}
	privilege := strings.TrimSpace(c.Privilege)
	if privilege == "" {
		privilege = "user"
	}

	existing, err := t.findAccessCapability(capability, subject, trustZone, channel, instance)
	if err != nil {
		// A lookup failure must not hide the successful access. The caller logs
		// the write failure and keeps the foothold/channel result.
		return db.CapabilityEntry{}, false, err
	}
	if existing != nil && existing.Status == db.CapabilityHeld {
		return *existing, false, nil
	}
	entry, err := t.ledgers.UpsertCapabilityEntry(db.CapabilityEntryInput{
		TaskID: t.taskID, Capability: capability, Subject: subject,
		Privilege: privilege, TrustZone: trustZone, Status: db.CapabilityHeld,
		Channel: channel, Instance: instance, Preconditions: preconditions,
		EvidenceRefs: evidence,
	})
	if err != nil {
		return db.CapabilityEntry{}, false, err
	}
	return entry, true, nil
}

func (t *ToolSet) findAccessCapability(capability, subject, trustZone, channel, instance string) (*db.CapabilityEntry, error) {
	if finder, ok := t.ledgers.(capabilityFinder); ok {
		return finder.GetCapabilityEntry(t.taskID, capability, subject, trustZone, channel, instance)
	}
	entries, err := t.ledgers.ListCapabilityEntries(t.taskID, 200)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entry := &entries[i]
		if strings.EqualFold(entry.Capability, capability) &&
			strings.EqualFold(entry.Subject, subject) &&
			strings.EqualFold(entry.TrustZone, trustZone) &&
			strings.EqualFold(entry.Channel, channel) &&
			strings.EqualFold(entry.Instance, instance) {
			return entry, nil
		}
	}
	return nil, nil
}

// controlPointCapability is the capability a successful control-point
// registration proves. It keeps the identity in the subject and the foothold
// instance in the provenance so a rebuilt entry does not silently reuse it.
func (t *ToolSet) controlPointCapability(cp controlPoint, reg controlPointRegistration) (db.CapabilityEntry, bool, error) {
	capability := capabilityNameForControlPoint(cp.Kind)
	if capability == "" {
		return db.CapabilityEntry{}, false, nil
	}
	subject := strings.TrimSpace(cp.Host)
	if username := strings.TrimSpace(cp.Username); username != "" {
		subject = username + "@" + subject
	}
	evidence := []string{fmt.Sprintf("task_footholds:%d", reg.FootholdID)}
	if reg.AssetID > 0 {
		evidence = append(evidence, fmt.Sprintf("assets:%d", reg.AssetID))
	}
	return t.recordAccessCapability(accessCapability{
		Capability: capability, Subject: subject, Privilege: cp.Privilege,
		TrustZone: reg.NetworkZone, Pivot: cp.Pivot,
		Instance:     fmt.Sprintf("foothold:%d", reg.FootholdID),
		CredentialID: cp.CredentialID, EvidenceRefs: evidence,
	})
}

// httpSessionCapability records an independently verified HTTP login session.
// Cookies/tokens are never copied into the capability row; the account channel
// and credential id are the references.
func (t *ToolSet) httpSessionCapability(host, username, pivot, zone string, credentialID, channelID int64) (db.CapabilityEntry, bool, error) {
	subject := strings.TrimSpace(host)
	if name := strings.TrimSpace(username); name != "" {
		subject = name + "@" + subject
	}
	evidence := make([]string, 0, 2)
	if channelID > 0 {
		evidence = append(evidence, fmt.Sprintf("task_channels:%d", channelID))
	}
	if credentialID > 0 {
		evidence = append(evidence, fmt.Sprintf("credential:%d", credentialID))
	}
	if len(evidence) == 0 {
		return db.CapabilityEntry{}, false, nil
	}
	instance := ""
	if channelID > 0 {
		instance = fmt.Sprintf("channel:%d", channelID)
	} else if credentialID > 0 {
		instance = fmt.Sprintf("credential:%d", credentialID)
	}
	return t.recordAccessCapability(accessCapability{
		Capability: "web_session", Subject: subject, Privilege: "user",
		TrustZone: zone, Pivot: pivot, Instance: instance, CredentialID: credentialID,
		EvidenceRefs: evidence,
	})
}

func logAccessCapabilityFailure(taskID int64, what string, err error) {
	if err == nil {
		return
	}
	log.Printf("[capability] %s 写入失败 task_id=%d: %v", what, taskID, err)
}

// applyControlPointCapability adds the deterministic capability receipt to a
// tool result. A failed ledger write is reported as false plus its reason; the
// access itself is not downgraded.
func applyControlPointCapability(out map[string]any, reg controlPointRegistration) {
	if out == nil {
		return
	}
	if reg.CapabilityID > 0 {
		out["capability_id"] = reg.CapabilityID
	}
	if reg.CapabilityError != "" {
		out["capability_registered"] = false
		out["capability_error"] = reg.CapabilityError
		return
	}
	if reg.CapabilityID > 0 {
		out["capability_registered"] = true
	}
}
