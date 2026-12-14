package db

import (
	"testing"
)

func TestApplicationModelsUpsertReadbackAndLimit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "application models")

	credentialID := int64(7)
	first, err := d.UpsertApplicationModel(ApplicationModelInput{
		TaskID: task.ID, Name: "shop", Platform: "web",
		Roles:      []ApplicationRole{{Name: "user", Description: "buyer", CredentialID: &credentialID}},
		Tenants:    []ApplicationTenant{{Name: "tenant-a", ObjectScope: "orders"}},
		Objects:    []ApplicationObject{{Name: "order", IDField: "id", OwnerField: "user_id", TenantField: "tenant_id"}},
		States:     []ApplicationState{{Name: "order", Transitions: []ApplicationTransition{{From: "created", To: "paid", Action: "pay"}}}},
		Invariants: []ApplicationInvariant{{Name: "points", Description: "积分不可重复累计"}},
		Endpoints: []ApplicationEndpoint{
			{Method: "GET", Path: "/orders/{id}", Object: "order", Role: "user"},
			{Method: "GET", Path: "/export/orders/{id}", Object: "order"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID <= 0 || first.Source != "agent" || len(first.Roles) != 1 || first.Roles[0].CredentialID == nil ||
		*first.Roles[0].CredentialID != credentialID {
		t.Fatalf("first model = %+v", first)
	}

	second, err := d.UpsertApplicationModel(ApplicationModelInput{
		TaskID: task.ID, Name: "shop", Platform: "web", Source: "operator",
		Objects: []ApplicationObject{{Name: "order", IDField: "id", OwnerField: "owner_id"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || len(second.Objects) != 1 || second.Objects[0].OwnerField != "owner_id" ||
		len(second.Roles) != 0 || second.Source != "operator" {
		t.Fatalf("second model = %+v, first = %+v", second, first)
	}
	loaded, err := d.GetApplicationModel(task.ID, "shop")
	if err != nil || loaded == nil || loaded.ID != first.ID || loaded.Objects[0].IDField != "id" {
		t.Fatalf("loaded model = %+v err=%v", loaded, err)
	}
	missing, err := d.GetApplicationModel(task.ID, "missing")
	if err != nil || missing != nil {
		t.Fatalf("missing model = %+v err=%v", missing, err)
	}

	for _, name := range []string{"other-1", "other-2"} {
		if _, err := d.UpsertApplicationModel(ApplicationModelInput{TaskID: task.ID, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	models, err := d.ListApplicationModels(task.ID, 2)
	if err != nil || len(models) != 2 {
		t.Fatalf("models = %+v err=%v", models, err)
	}
}

func TestApplicationModelsRejectInvalid(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	task := newLedgerTestTask(t, d, "application models invalid")
	for _, in := range []ApplicationModelInput{
		{TaskID: 0, Name: "x"},
		{TaskID: task.ID, Name: "  "},
	} {
		if _, err := d.UpsertApplicationModel(in); err == nil {
			t.Fatalf("invalid model accepted: %+v", in)
		}
	}
	if _, err := d.ListApplicationModels(0, 10); err == nil {
		t.Fatal("empty task list accepted")
	}
}
