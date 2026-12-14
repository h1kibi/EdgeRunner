package server

import (
	"database/sql"
	"strconv"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pivot"
)

func c2PivotClosedFixture(t *testing.T, m *Manager, taskID int64, name, ip string, epoch int64) {
	t.Helper()
	assetID, err := m.pg.Assets().UpsertIP(pgdb.UpsertIPReq{IP: ip, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskFoothold(pgdb.TaskFoothold{
		TaskID: taskID, AssetID: assetID, Kind: "rce_shell", PivotName: name,
		State: "active", InstanceEpoch: epoch, EntryFingerprint: "c2|" + name,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.UpsertTaskChannel(pgdb.TaskChannel{
		TaskID: taskID, Kind: "pivot", Name: name, State: "verified", Location: ip,
	}); err != nil {
		t.Fatal(err)
	}
}

func c2PivotFootholdState(t *testing.T, m *Manager, taskID int64, name string) string {
	t.Helper()
	rows, err := m.pg.ListTaskFootholds(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.PivotName == name {
			return row.State
		}
	}
	t.Fatalf("foothold %q missing", name)
	return ""
}

// A closed pivot session must move both ledgers: an idle reclaim expires the
// transport, other close reasons mark it closed. Leaving the channel verified
// made cleanup and planner projections report a live session.
func TestPivotOnClosedMigratesChannelState(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("pivot onclosed", "channel state fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	cfg := m.buildPivotConfig(task, taskID)

	cases := []struct {
		name     string
		reason   string
		foothold string
		channel  string
	}{
		{name: "c2-idle", reason: pivot.CloseReasonIdleTimeout, foothold: "expired", channel: "expired"},
		{name: "c2-manual", reason: "manual", foothold: "lost", channel: "closed"},
	}
	for index, tc := range cases {
		epoch := int64(1000 + index)
		ip := "192.0.2." + strconv.Itoa(30+index)
		c2PivotClosedFixture(t, m, taskID, tc.name, ip, epoch)
		if err := cfg.OnClosed(tc.name, epoch, tc.reason); err != nil {
			t.Fatalf("%s: OnClosed = %v", tc.name, err)
		}
		channel, err := m.pg.GetTaskChannel(taskID, "pivot", tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if channel == nil || channel.State != tc.channel {
			t.Fatalf("%s: channel = %+v, want state %q", tc.name, channel, tc.channel)
		}
		if state := c2PivotFootholdState(t, m, taskID, tc.name); state != tc.foothold {
			t.Fatalf("%s: foothold state = %q, want %q", tc.name, state, tc.foothold)
		}
	}
}

// Both ledger writes are attempted and a failure is returned, never dropped.
func TestPivotOnClosedReportsLedgerFailures(t *testing.T) {
	closed, err := sql.Open("pgx", "postgres://127.0.0.1:1/closed")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	m := &Manager{pg: &pgdb.DB{DB: closed}}
	cfg := m.buildPivotConfig(nil, 1)
	err = cfg.OnClosed("p", 1, "manual")
	if err == nil {
		t.Fatal("closed ledger writes were not reported")
	}
	for _, want := range []string{"立足点状态写入失败", "通道状态写入失败"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("OnClosed error %q missing %q", err.Error(), want)
		}
	}
}
