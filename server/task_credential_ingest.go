package server

import (
	"fmt"
	"regexp"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
)

// taskDescriptionCredential is one secret lifted out of the task description or
// goal at creation time. Secret is never persisted anywhere except the vault
// ciphertext.
type taskDescriptionCredential struct {
	Secret      string
	Placeholder string
	Role        string
	HeaderName  string
	Kind        string
	Endpoint    string
	Protocol    string
}

var (
	taskDescriptionURLRe  = regexp.MustCompile(`https?://[^\s"'<>]+`)
	taskCustomHeaderRe    = regexp.MustCompile(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|X-[A-Za-z0-9_-]+)$`)
	taskGenericSecretKeys = map[string]bool{
		"authorization": true, "bearer": true, "cookie": true,
		"api_key": true, "api-key": true, "apikey": true,
		"access_token": true, "access-token": true,
		"secret": true, "password": true, "passwd": true, "token": true,
	}
)

// prepareTaskCredentials discovers explicitly labelled secrets in the task's
// model-visible seed text and replaces them with inert placeholders. The caller
// registers the credentials, then rewrites both fields with credential:<id>
// references.
func prepareTaskCredentials(description, goal string) (string, string, []taskDescriptionCredential) {
	items := discoverTaskCredentials(description)
	for _, item := range discoverTaskCredentials(goal) {
		if !containsTaskCredential(items, item.Secret) {
			items = append(items, item)
		}
	}
	if len(items) == 0 {
		return description, goal, nil
	}
	usedRoles := map[string]bool{}
	for i := range items {
		items[i].Role = uniqueCredentialRole(items[i].Role, usedRoles)
		items[i].Placeholder = fmt.Sprintf("[credential-ref-%d]", i+1)
	}
	return replaceTaskCredentialSecrets(description, items), replaceTaskCredentialSecrets(goal, items), items
}

// parseTaskDescriptionCredentials is the description-only entry point used by
// callers/tests that do not carry a separate goal.
func parseTaskDescriptionCredentials(description string) (string, []taskDescriptionCredential) {
	sanitized, _, items := prepareTaskCredentials(description, "")
	return sanitized, items
}

func discoverTaskCredentials(text string) []taskDescriptionCredential {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := map[string]bool{}
	items := make([]taskDescriptionCredential, 0, 2)
	add := func(secret, label string) {
		secret = strings.TrimSpace(secret)
		if secret == "" || seen[secret] {
			return
		}
		seen[secret] = true
		role, header, kind := describeCredentialLabel(label, text)
		endpoint, protocol := firstDescriptionEndpoint(text)
		items = append(items, taskDescriptionCredential{
			Secret: secret, Role: role, HeaderName: header, Kind: kind,
			Endpoint: endpoint, Protocol: protocol,
		})
	}
	for _, match := range descriptionSecretPatterns[0].FindAllStringSubmatchIndex(text, -1) {
		if len(match) < 6 || match[4] < 0 || match[5] < 0 {
			continue
		}
		add(text[match[4]:match[5]], text[match[2]:match[3]])
	}
	for _, match := range descriptionSecretPatterns[1].FindAllStringSubmatchIndex(text, -1) {
		if len(match) < 4 || match[2] < 0 || match[3] < 0 {
			continue
		}
		add(text[match[2]:match[3]], "凭据")
	}
	return items
}

func containsTaskCredential(items []taskDescriptionCredential, secret string) bool {
	for _, item := range items {
		if item.Secret == secret {
			return true
		}
	}
	return false
}

func replaceTaskCredentialSecrets(text string, items []taskDescriptionCredential) string {
	for _, item := range items {
		text = strings.ReplaceAll(text, item.Secret, item.Placeholder)
	}
	return text
}

func uniqueCredentialRole(role string, used map[string]bool) string {
	role = strings.TrimSpace(role)
	if role == "" {
		role = "credential"
	}
	if !used[role] {
		used[role] = true
		return role
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s_%d", role, n)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

func describeCredentialLabel(label, _ string) (role, header, kind string) {
	trimmed := strings.TrimSpace(label)
	lower := strings.ToLower(trimmed)
	switch {
	case lower == "authorization" || lower == "bearer":
		return "authorization", "Authorization", "token"
	case lower == "cookie":
		return "cookie", "Cookie", "cookie"
	case lower == "api_key" || lower == "api-key" || lower == "apikey" || lower == "x-api-key":
		return "api_key", "X-API-Key", "token"
	case taskCustomHeaderRe.MatchString(trimmed) && !taskGenericSecretKeys[lower]:
		// Any explicitly named HTTP-style header is a candidate, not just
		// vendor-specific names. The header is kept as written; the role is a
		// stable lowercase label for the credential ledger.
		return strings.ToLower(trimmed), trimmed, "token"
	case strings.Contains(lower, "pass"):
		return "password", "", "password"
	case strings.Contains(lower, "secret"):
		return "secret", "", "token"
	case strings.Contains(lower, "token"):
		return "token", "", "token"
	case lower == "凭据":
		return "credential", "", "token"
	default:
		return "credential", "", "token"
	}
}

func firstDescriptionEndpoint(description string) (string, string) {
	raw := strings.TrimSpace(taskDescriptionURLRe.FindString(description))
	if raw == "" {
		return "", ""
	}
	raw = strings.TrimRight(raw, ".,;:!?)]}")
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		return raw, "https"
	}
	return raw, "http"
}

// registerTaskDescriptionCredentials encrypts each discovered secret and stores
// only its metadata plus ciphertext. It returns the final description/goal with
// concrete credential IDs.
func (m *Manager) registerTaskDescriptionCredentials(taskID int64, sanitizedDescription, sanitizedGoal string, items []taskDescriptionCredential) (string, string, error) {
	if len(items) == 0 {
		return sanitizedDescription, sanitizedGoal, nil
	}
	svc := m.credService()
	if svc == nil {
		return "", "", fmt.Errorf("任务描述含凭据，但凭据存储未配置")
	}
	finalDescription, finalGoal := sanitizedDescription, sanitizedGoal
	for _, item := range items {
		saved, err := svc.StoreCandidate(taskID, pgdb.TaskCredential{
			Role:       item.Role,
			HeaderName: item.HeaderName,
			Kind:       item.Kind,
			Endpoint:   item.Endpoint,
			Protocol:   item.Protocol,
			Health:     "unknown",
		}, item.Secret)
		if err != nil {
			return "", "", err
		}
		ref := fmt.Sprintf("credential:%d", saved.ID)
		finalDescription = strings.ReplaceAll(finalDescription, item.Placeholder, ref)
		finalGoal = strings.ReplaceAll(finalGoal, item.Placeholder, ref)
	}
	return finalDescription, finalGoal, nil
}
