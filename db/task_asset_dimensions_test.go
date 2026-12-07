package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestTaskAssetDimensionsReplaceAndClear(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("asset dimensions", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	suffix := time.Now().UnixNano()
	mutation, err := d.Assets().RegisterTaskAssetScopes(task.ID, []ScopeInput{
		{Kind: "domain", Value: fmt.Sprintf("dimensions-%d.example.test", suffix)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mutation.AssetsLinked != 1 {
		t.Fatalf("assets linked = %d, want 1", mutation.AssetsLinked)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "", 10, 0)
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets = %d, err = %v", len(assets), err)
	}
	assetID := assets[0].ID
	if err := d.Assets().ReplaceTaskAssetDimensions(context.Background(), task.ID, assetID,
		[]string{"authz", "recon", "authz"}, "manual", "operator"); err != nil {
		t.Fatal(err)
	}
	got, err := d.Assets().ListTaskAssetDimensions(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[assetID]) != 2 || !got[assetID]["authz"] || !got[assetID]["recon"] {
		t.Fatalf("dimensions = %+v", got[assetID])
	}
	if err := d.Assets().ReplaceTaskAssetDimensions(context.Background(), task.ID, assetID, nil, "", ""); err != nil {
		t.Fatal(err)
	}
	got, err = d.Assets().ListTaskAssetDimensions(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[assetID]) != 0 {
		t.Fatalf("cleared dimensions = %+v", got[assetID])
	}
}
