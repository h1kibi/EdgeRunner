package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ApplicationRole is one actor in the application model.
type ApplicationRole struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	CredentialID *int64 `json:"credential_id,omitempty"`
}

// ApplicationTenant is one tenant or isolation boundary.
type ApplicationTenant struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ObjectScope string `json:"object_scope,omitempty"`
}

// ApplicationObject is one business object and its ownership fields.
type ApplicationObject struct {
	Name        string `json:"name"`
	IDField     string `json:"id_field,omitempty"`
	OwnerField  string `json:"owner_field,omitempty"`
	TenantField string `json:"tenant_field,omitempty"`
}

// ApplicationStateTransition is one legal state-machine edge.
type ApplicationStateTransition struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Action string `json:"action,omitempty"`
}

// ApplicationState is one state and its transitions.
// ApplicationTransition is a compatibility name for one state-machine edge.
type ApplicationTransition = ApplicationStateTransition

type ApplicationState struct {
	Name        string                       `json:"name"`
	Transitions []ApplicationStateTransition `json:"transitions,omitempty"`
}

// ApplicationInvariant is one business rule that must always hold.
type ApplicationInvariant struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Check       string `json:"check,omitempty"`
}

// ApplicationEndpoint is one entry point into the modeled application.
type ApplicationEndpoint struct {
	Method string   `json:"method,omitempty"`
	Path   string   `json:"path"`
	Auth   string   `json:"auth,omitempty"`
	Object string   `json:"object,omitempty"`
	Role   string   `json:"role,omitempty"`
	Tenant string   `json:"tenant,omitempty"`
	Params []string `json:"params,omitempty"`
}

// ApplicationModel is one task-owned business application model.
type ApplicationModel struct {
	ID         int64                  `json:"id"`
	TaskID     int64                  `json:"task_id"`
	Name       string                 `json:"name"`
	Platform   string                 `json:"platform,omitempty"`
	Roles      []ApplicationRole      `json:"roles"`
	Tenants    []ApplicationTenant    `json:"tenants"`
	Objects    []ApplicationObject    `json:"objects"`
	States     []ApplicationState     `json:"states"`
	Invariants []ApplicationInvariant `json:"invariants"`
	Endpoints  []ApplicationEndpoint  `json:"endpoints"`
	// Provenance labels each section as traffic-derived or manually confirmed,
	// for example {"roles":"manual","endpoints":"traffic"}.
	Provenance map[string]string `json:"provenance"`
	Source     string            `json:"source"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

// ApplicationModelInput replaces one model row by (task_id, name).
type ApplicationModelInput struct {
	TaskID     int64
	Name       string
	Platform   string
	Roles      []ApplicationRole
	Tenants    []ApplicationTenant
	Objects    []ApplicationObject
	States     []ApplicationState
	Invariants []ApplicationInvariant
	Endpoints  []ApplicationEndpoint
	Provenance map[string]string
	Source     string
}

const applicationModelCols = `id, task_id, name, platform, roles, tenants, objects,
 states, invariants, endpoints, provenance, source, created_at, updated_at`

func normalizeApplicationModel(in ApplicationModelInput) (ApplicationModelInput, error) {
	if in.TaskID <= 0 {
		return in, errors.New("application model requires a task id")
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return in, errors.New("application model requires a name")
	}
	in.Platform = strings.TrimSpace(in.Platform)
	in.Source = strings.TrimSpace(in.Source)
	if in.Source == "" {
		in.Source = "agent"
	}
	if in.Roles == nil {
		in.Roles = []ApplicationRole{}
	}
	if in.Tenants == nil {
		in.Tenants = []ApplicationTenant{}
	}
	if in.Objects == nil {
		in.Objects = []ApplicationObject{}
	}
	if in.States == nil {
		in.States = []ApplicationState{}
	}
	if in.Invariants == nil {
		in.Invariants = []ApplicationInvariant{}
	}
	if in.Endpoints == nil {
		in.Endpoints = []ApplicationEndpoint{}
	}
	if in.Provenance == nil {
		in.Provenance = map[string]string{}
	}
	clean := make(map[string]string, len(in.Provenance))
	for key, value := range in.Provenance {
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.ToLower(strings.TrimSpace(value))
		if key == "" || value == "" {
			continue
		}
		clean[key] = value
	}
	in.Provenance = clean
	return in, nil
}

// UpsertApplicationModel creates or refreshes one task model by name.
func (d *DB) UpsertApplicationModel(in ApplicationModelInput) (ApplicationModel, error) {
	if d == nil {
		return ApplicationModel{}, errors.New("database unavailable")
	}
	in, err := normalizeApplicationModel(in)
	if err != nil {
		return ApplicationModel{}, err
	}
	roles, err := json.Marshal(in.Roles)
	if err != nil {
		return ApplicationModel{}, err
	}
	tenants, err := json.Marshal(in.Tenants)
	if err != nil {
		return ApplicationModel{}, err
	}
	objects, err := json.Marshal(in.Objects)
	if err != nil {
		return ApplicationModel{}, err
	}
	states, err := json.Marshal(in.States)
	if err != nil {
		return ApplicationModel{}, err
	}
	invariants, err := json.Marshal(in.Invariants)
	if err != nil {
		return ApplicationModel{}, err
	}
	endpoints, err := json.Marshal(in.Endpoints)
	if err != nil {
		return ApplicationModel{}, err
	}
	provenance, err := json.Marshal(in.Provenance)
	if err != nil {
		return ApplicationModel{}, err
	}
	row := d.QueryRow(`INSERT INTO application_models(
 task_id, name, platform, roles, tenants, objects, states, invariants, endpoints, provenance, source)
VALUES($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11)
ON CONFLICT (task_id, name) DO UPDATE SET
 platform=EXCLUDED.platform,
 roles=EXCLUDED.roles,
 tenants=EXCLUDED.tenants,
 objects=EXCLUDED.objects,
 states=EXCLUDED.states,
 invariants=EXCLUDED.invariants,
 endpoints=EXCLUDED.endpoints,
 provenance=EXCLUDED.provenance,
 source=EXCLUDED.source,
 updated_at=now()
RETURNING `+applicationModelCols,
		in.TaskID, in.Name, in.Platform, string(roles), string(tenants),
		string(objects), string(states), string(invariants), string(endpoints),
		string(provenance), in.Source)
	return scanApplicationModel(row)
}

// GetApplicationModel returns one task-owned model by name.
func (d *DB) GetApplicationModel(taskID int64, name string) (*ApplicationModel, error) {
	if d == nil || taskID <= 0 || strings.TrimSpace(name) == "" {
		return nil, nil
	}
	row := d.QueryRow(`SELECT `+applicationModelCols+` FROM application_models
WHERE task_id=$1 AND name=$2`, taskID, strings.TrimSpace(name))
	model, err := scanApplicationModel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &model, nil
}

// ListApplicationModels returns the task's models, newest update first.
func (d *DB) ListApplicationModels(taskID int64, limit int) ([]ApplicationModel, error) {
	if d == nil || taskID <= 0 {
		return nil, errors.New("application model list requires a task id")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := d.Query(`SELECT `+applicationModelCols+` FROM application_models
WHERE task_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ApplicationModel, 0, limit)
	for rows.Next() {
		model, err := scanApplicationModel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, model)
	}
	return out, rows.Err()
}

func scanApplicationModel(sc interface{ Scan(...any) error }) (ApplicationModel, error) {
	var model ApplicationModel
	var roles, tenants, objects, states, invariants, endpoints, provenance []byte
	if err := sc.Scan(&model.ID, &model.TaskID, &model.Name, &model.Platform,
		&roles, &tenants, &objects, &states, &invariants, &endpoints,
		&provenance, &model.Source, &model.CreatedAt, &model.UpdatedAt); err != nil {
		return ApplicationModel{}, err
	}
	decode := func(name string, raw []byte, target any) error {
		if len(raw) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return fmt.Errorf("decode application model %d %s: %w", model.ID, name, err)
		}
		return nil
	}
	model.Roles = []ApplicationRole{}
	model.Tenants = []ApplicationTenant{}
	model.Objects = []ApplicationObject{}
	model.States = []ApplicationState{}
	model.Invariants = []ApplicationInvariant{}
	model.Endpoints = []ApplicationEndpoint{}
	for _, item := range []struct {
		name   string
		raw    []byte
		target any
	}{
		{"roles", roles, &model.Roles},
		{"tenants", tenants, &model.Tenants},
		{"objects", objects, &model.Objects},
		{"states", states, &model.States},
		{"invariants", invariants, &model.Invariants},
		{"endpoints", endpoints, &model.Endpoints},
		{"provenance", provenance, &model.Provenance},
	} {
		if err := decode(item.name, item.raw, item.target); err != nil {
			return ApplicationModel{}, err
		}
	}
	if model.Provenance == nil {
		model.Provenance = map[string]string{}
	}
	return model, nil
}
