package agent

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

var errProjectionStore = errors.New("projection store unavailable")

type projectionFailingFootholdStore struct{}

func (projectionFailingFootholdStore) UpsertTaskFoothold(db.TaskFoothold) (db.TaskFoothold, error) {
	return db.TaskFoothold{}, errProjectionStore
}

func (projectionFailingFootholdStore) RegisterTaskFoothold(db.TaskFoothold) (db.TaskFoothold, error) {
	return db.TaskFoothold{}, errProjectionStore
}

func (projectionFailingFootholdStore) ListTaskFootholds(int64) ([]db.TaskFoothold, error) {
	return nil, errProjectionStore
}

func (projectionFailingFootholdStore) UpdateTaskFootholdState(int64, string, int64, string, string) (bool, error) {
	return false, errProjectionStore
}

func (projectionFailingFootholdStore) AppendFootholdProbedCIDR(int64, string, int64, string) error {
	return errProjectionStore
}

type projectionFailingCredentialService struct{ *fakeCredentialService }

func (f *projectionFailingCredentialService) List(int64) ([]db.TaskCredential, error) {
	return nil, errProjectionStore
}

func TestPlannerOverviewListBlocksReportTotalsAndTruncation(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("projection block meta", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFootholdStore(d)

	const blockTotal = 12
	for i := range blockTotal {
		assetID, err := d.Assets().UpsertIP(db.UpsertIPReq{
			IP: fmt.Sprintf("10.20.30.%d", i+1), TaskID: task.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.UpsertTaskFoothold(db.TaskFoothold{
			TaskID: task.ID, AssetID: assetID, Kind: "ssh", Privilege: "user",
			PivotName: fmt.Sprintf("pivot-%d", i), State: "active", InstanceEpoch: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	creds := newFakeCredentialService()
	for i := range blockTotal {
		id := int64(i + 1)
		creds.items[id] = db.TaskCredential{
			ID: id, TaskID: task.ID, Role: "admin", Kind: "password",
			Username: fmt.Sprintf("user-%d", i), Endpoint: "https://app.example/",
			Protocol: "https", Health: "ok",
		}
	}
	ts.SetCredentialService(creds)

	const variantTotal = 11
	for i := range variantTotal {
		tech := fmt.Sprintf("cms-%d", i)
		anchor, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("https://anchor-%d.projection.test/", i), TaskID: task.ID, Technologies: []string{tech},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("https://sibling-%d.projection.test/", i), TaskID: task.ID, Technologies: []string{tech},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exploration(task.ExplorationID).AddNodeLinked(
			db.KindFinding, map[string]any{"summary": fmt.Sprintf("variant finding %d", i)},
			5, "confirmed", "worker", []int64{anchor}, 0, "",
		); err != nil {
			t.Fatal(err)
		}
	}

	out := ts.plannerOverviewData()
	footholds, ok := out["footholds"].([]map[string]any)
	if !ok || len(footholds) != 10 {
		t.Fatalf("footholds = %#v", out["footholds"])
	}
	assertOverviewListMeta(t, out, "footholds", blockTotal, 10, "pivot_list")

	credentials, ok := out["task_credentials"].([]map[string]any)
	if !ok || len(credentials) != 10 {
		t.Fatalf("task_credentials = %#v", out["task_credentials"])
	}
	assertOverviewListMeta(t, out, "task_credentials", blockTotal, 10, "credential_list")

	variants, ok := out["variant_targets"].([]map[string]any)
	if !ok || len(variants) != 8 {
		t.Fatalf("variant_targets = %#v", out["variant_targets"])
	}
	assertOverviewListMeta(t, out, "variant_targets", variantTotal, 8, "list_assets")
}

func assertOverviewListMeta(t *testing.T, out map[string]any, key string, total, returned int, query string) {
	t.Helper()
	if got := out[key+"_total"]; got != total {
		t.Fatalf("%s_total = %#v, want %d", key, got, total)
	}
	if got := out[key+"_returned"]; got != returned {
		t.Fatalf("%s_returned = %#v, want %d", key, got, returned)
	}
	if got := out[key+"_truncated"]; got != true {
		t.Fatalf("%s_truncated = %#v, want true", key, got)
	}
	if got := out[key+"_query"]; got != query {
		t.Fatalf("%s_query = %#v, want %s", key, got, query)
	}
}

func TestPlannerOverviewListBlocksMarkQueryFailure(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("projection block failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFootholdStore(projectionFailingFootholdStore{})
	ts.SetCredentialService(&projectionFailingCredentialService{newFakeCredentialService()})

	out := ts.plannerOverviewData()
	for _, key := range []string{"footholds", "task_credentials"} {
		block, ok := out[key].(map[string]any)
		if !ok {
			t.Fatalf("%s = %#v, want query_failed marker", key, out[key])
		}
		if block["status"] != "query_failed" || block["error"] == nil {
			t.Fatalf("%s failure marker = %#v", key, block)
		}
		if out[key+"_truncated"] != true || out[key+"_query"] == nil {
			t.Fatalf("%s meta = %#v", key, out)
		}
		if _, exists := out[key+"_total"]; exists {
			t.Fatalf("%s_total published for a failed read", key)
		}
	}
}

func TestPlannerOverviewMarksVariantQueryFailure(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("variant query failure", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	d.Close()

	out := ts.plannerOverviewData()
	block, ok := out["variant_targets"].(map[string]any)
	if !ok {
		t.Fatalf("variant_targets = %#v, want query_failed marker", out["variant_targets"])
	}
	if block["status"] != "query_failed" || out["variant_targets_truncated"] != true ||
		out["variant_targets_query"] != "list_assets" {
		t.Fatalf("variant failure marker = %#v, meta = %#v", block, out)
	}
}
