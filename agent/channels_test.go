package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

func newChannelTestToolSet(t *testing.T, d *db.DB, task *db.Task) (*ToolSet, *pivot.Manager) {
	t.Helper()
	guard := egress.NewGuard()
	mgr := pivot.NewManager(pivot.Config{
		TaskID: task.ID, Guard: guard, HostKeys: pivot.NewHostKeyStore(""), IdleTimeout: time.Hour,
	})
	t.Cleanup(mgr.Shutdown)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFootholdStore(d)
	ts.SetChannelStore(d)
	ts.SetEgressGuard(guard)
	ts.SetPivotManager(mgr)
	ts.SetArtifactRoots(t.TempDir())
	return ts, mgr
}

func channelByName(t *testing.T, d *db.DB, taskID int64, kind, name string) *db.TaskChannel {
	t.Helper()
	channels, err := d.ListTaskChannels(taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := range channels {
		if channels[i].Kind == kind && channels[i].Name == name {
			return &channels[i]
		}
	}
	return nil
}

func TestPivotBridgeRegistersBridgeFile(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("bridge channel", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)

	raw, _ := json.Marshal(map[string]any{"lang": "php", "path": "/uploads/bridge.php"})
	res, err := ts.pivotBridge().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("pivot_bridge failed: %v %s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["channel_registered"] != true || out["cleanup_required"] != true || out["channel_id"] == nil {
		t.Fatalf("pivot_bridge output = %s", res.Flatten())
	}
	file, _ := out["bridge_file"].(string)
	if file == "" {
		t.Fatalf("bridge file missing: %s", res.Flatten())
	}
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Flatten(), string(content)) {
		t.Fatal("bridge content/token leaked into tool output")
	}

	channel := channelByName(t, d, task.ID, "bridge_file", out["file_name"].(string))
	if channel == nil {
		t.Fatal("bridge_file channel missing")
	}
	if channel.State != "active" || !channel.CleanupRequired || channel.ExpiresAt == nil ||
		!strings.HasPrefix(channel.Location, "shared/scripts/") {
		t.Fatalf("bridge channel = %+v", channel)
	}
	if channel.CleanupNote == "" || strings.Contains(channel.Location, "token") {
		t.Fatalf("bridge cleanup/location = %+v", channel)
	}

	// Each generated template gets its own randomized file name; the unique key
	// (task, kind, name) still prevents duplicate rows for the same file.
	res, err = ts.pivotBridge().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("second pivot_bridge failed: %v %s", err, res.Flatten())
	}
	rows, err := d.ListTaskChannels(task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	bridgeRows := 0
	names := map[string]bool{}
	for _, row := range rows {
		if row.Kind == "bridge_file" {
			bridgeRows++
			names[row.Name] = true
		}
	}
	if bridgeRows != 2 || len(names) != 2 {
		t.Fatalf("bridge_file rows = %d names=%v, want 2 unique", bridgeRows, names)
	}
}

func TestPivotOpenCloseRegistersChannelLifecycle(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("pivot channel", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, mgr := newChannelTestToolSet(t, d, task)

	redisHost, redisPort := newFakeRedisServer(t)
	if _, err := mgr.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "parent", Mode: pivot.ModePortForward, Host: redisHost, Port: redisPort,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"name": "child", "mode": pivot.ModePortForward, "via_pivot": "parent",
		"host": redisHost, "port": redisPort, "verify_target": channelLocationHostPort(redisHost, redisPort),
	})
	res, err := ts.pivotOpen().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("pivot_open failed: %v %s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["verified"] != true || out["channel_registered"] != true || out["channel_id"] == nil {
		t.Fatalf("pivot_open output = %s", res.Flatten())
	}
	channel := channelByName(t, d, task.ID, "pivot", "child")
	if channel == nil {
		t.Fatal("pivot channel missing")
	}
	if channel.State != "verified" || channel.LastVerifiedAt == nil || !channel.CleanupRequired {
		t.Fatalf("pivot channel = %+v", channel)
	}
	if strings.Contains(channel.Location, "artex:") || strings.Contains(channel.Location, "socks5h") {
		t.Fatalf("pivot location leaked token material: %q", channel.Location)
	}

	unverifiedRaw, _ := json.Marshal(map[string]any{
		"name": "child-unverified", "mode": pivot.ModePortForward, "via_pivot": "parent",
		"host": redisHost, "port": redisPort,
	})
	unverifiedRes, err := ts.pivotOpen().Call(context.Background(), unverifiedRaw, nil)
	if err != nil || unverifiedRes.IsError {
		t.Fatalf("unverified pivot_open failed: %v %s", err, unverifiedRes.Flatten())
	}
	if !strings.Contains(unverifiedRes.Flatten(), `"verified":false`) {
		t.Fatalf("unverified pivot output = %s", unverifiedRes.Flatten())
	}
	unverified := channelByName(t, d, task.ID, "pivot", "child-unverified")
	if unverified == nil || unverified.State != "capability_unverified" || unverified.LastVerifiedAt != nil {
		t.Fatalf("unverified channel = %+v", unverified)
	}

	listRes, err := ts.pivotList().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || listRes.IsError {
		t.Fatalf("pivot_list failed: %v %s", err, listRes.Flatten())
	}
	if !strings.Contains(listRes.Flatten(), `"cleanup_required":true`) ||
		!strings.Contains(listRes.Flatten(), `"last_verified_at"`) {
		t.Fatalf("pivot_list missing channel fields: %s", listRes.Flatten())
	}

	closeRaw, _ := json.Marshal(map[string]any{"name": "child"})
	closeRes, err := ts.pivotClose().Call(context.Background(), closeRaw, nil)
	if err != nil || closeRes.IsError {
		t.Fatalf("pivot_close failed: %v %s", err, closeRes.Flatten())
	}
	channel = channelByName(t, d, task.ID, "pivot", "child")
	if channel == nil || channel.State != "closed" {
		t.Fatalf("closed pivot channel = %+v", channel)
	}
	// A repeated close still reconciles the channel to closed.
	closeRes, err = ts.pivotClose().Call(context.Background(), closeRaw, nil)
	if err != nil || closeRes.IsError {
		t.Fatalf("second pivot_close failed: %v %s", err, closeRes.Flatten())
	}
}

func TestListenerChannelLifecycleAndCleanupView(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("listener channel", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)

	startRaw, _ := json.Marshal(map[string]any{"name": "callback", "port": 0})
	startRes, err := ts.listenerStart().Call(context.Background(), startRaw, nil)
	if err != nil || startRes.IsError {
		t.Fatalf("listener_start failed: %v %s", err, startRes.Flatten())
	}
	var started map[string]any
	if err := json.Unmarshal([]byte(startRes.Flatten()), &started); err != nil {
		t.Fatal(err)
	}
	if started["channel_registered"] != true || started["channel_id"] == nil || started["cleanup_required"] != true {
		t.Fatalf("listener_start output = %s", startRes.Flatten())
	}
	channel := channelByName(t, d, task.ID, "listener", "callback")
	if channel == nil || channel.State != "active" || !channel.CleanupRequired {
		t.Fatalf("listener channel = %+v", channel)
	}
	if channel.Location == "" || strings.Contains(channel.Location, "0.0.0.0") {
		t.Fatalf("listener location = %q", channel.Location)
	}

	stopRaw, _ := json.Marshal(map[string]any{"name": "callback"})
	stopRes, err := ts.listenerStop().Call(context.Background(), stopRaw, nil)
	if err != nil || stopRes.IsError {
		t.Fatalf("listener_stop failed: %v %s", err, stopRes.Flatten())
	}
	if !strings.Contains(stopRes.Flatten(), `"channel_closed":true`) {
		t.Fatalf("listener_stop output = %s", stopRes.Flatten())
	}
	channel = channelByName(t, d, task.ID, "listener", "callback")
	if channel == nil || channel.State != "closed" || !channel.CleanupRequired {
		t.Fatalf("closed listener channel = %+v", channel)
	}

	// A missing listener must not fabricate a cleanup.
	missingRes, err := ts.listenerStop().Call(context.Background(), stopRaw, nil)
	if err != nil {
		t.Fatalf("listener_stop transport error: %v", err)
	}
	if !missingRes.IsError {
		t.Fatalf("missing listener stop was not a tool error: %s", missingRes.Flatten())
	}
	channel = channelByName(t, d, task.ID, "listener", "callback")
	if channel == nil || channel.State != "closed" {
		t.Fatalf("missing listener changed channel = %+v", channel)
	}

	listRes, err := ts.channelList().Call(context.Background(), json.RawMessage(`{"limit":10}`), nil)
	if err != nil || listRes.IsError {
		t.Fatalf("channel_list failed: %v %s", err, listRes.Flatten())
	}
	if !strings.Contains(listRes.Flatten(), `"cleanup_required"`) ||
		!strings.Contains(listRes.Flatten(), `"counts"`) {
		t.Fatalf("channel_list output = %s", listRes.Flatten())
	}
}

func TestChannelListExpiredAndPlannerOverview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("channel overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)

	past := time.Now().UTC().Add(-time.Hour)
	if _, err := d.UpsertTaskChannel(db.TaskChannel{
		TaskID: task.ID, Kind: "bridge_file", Name: "expired.php", State: "active",
		Location: "shared/scripts/expired.php", ExpiresAt: &past,
		CleanupRequired: true, CleanupNote: "删除旧桥文件",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskChannel(db.TaskChannel{
		TaskID: task.ID, Kind: "listener", Name: "live", State: "active",
		Location: "127.0.0.1:4444", CleanupRequired: true, CleanupNote: "停止监听器",
	}); err != nil {
		t.Fatal(err)
	}
	res, err := ts.channelList().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("channel_list failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"cleanup_required":2`) ||
		!strings.Contains(res.Flatten(), `"expired":1`) ||
		!strings.Contains(res.Flatten(), `"expired.php"`) {
		t.Fatalf("channel_list output = %s", res.Flatten())
	}
	res, err = ts.channelList().Call(context.Background(), json.RawMessage(`{"limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("paged channel_list failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"total":2`) || !strings.Contains(res.Flatten(), `"next_offset":1`) {
		t.Fatalf("paged channel_list output = %s", res.Flatten())
	}
	var firstPage struct {
		NextCursor string `json:"next_cursor"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &firstPage); err != nil || firstPage.NextCursor == "" {
		t.Fatalf("first page cursor = %q err=%v", firstPage.NextCursor, err)
	}
	res, err = ts.channelList().Call(context.Background(), json.RawMessage(
		`{"limit":1,"cursor":"`+firstPage.NextCursor+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("cursor channel_list failed: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"expired.php"`) && !strings.Contains(res.Flatten(), `"live"`) {
		t.Fatalf("cursor page entries = %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), `"next_cursor"`) {
		t.Fatalf("last cursor page reported more: %s", res.Flatten())
	}
	res, err = ts.channelList().Call(context.Background(), json.RawMessage(`{"limit":1,"offset":1}`), nil)
	if err != nil || res.IsError || strings.Contains(res.Flatten(), `"next_offset"`) {
		t.Fatalf("last channel page = %v %s", err, res.Flatten())
	}

	out := ts.plannerOverviewData()
	channels, ok := out["channels"].(map[string]any)
	if !ok || channels["total"] != 2 {
		t.Fatalf("planner overview channels = %#v", out["channels"])
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > plannerOverviewMaxBytes {
		t.Fatalf("planner overview = %d bytes, budget = %d", len(raw), plannerOverviewMaxBytes)
	}
}

// fallbackChannelStore implements only ChannelStore, exercising the bounded
// window path used by fakes and older stores.
type fallbackChannelStore struct {
	channels []db.TaskChannel
	listErr  error
}

func (s *fallbackChannelStore) UpsertTaskChannel(in db.TaskChannel) (db.TaskChannel, error) {
	return in, nil
}

func (s *fallbackChannelStore) ListTaskChannels(_ int64, limit int) ([]db.TaskChannel, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	if limit > 0 && len(s.channels) > limit {
		return s.channels[:limit], nil
	}
	return s.channels, nil
}

func (s *fallbackChannelStore) SetTaskChannelState(int64, string, string, string, string) (bool, error) {
	return true, nil
}

func fallbackChannelToolSet(store ChannelStore) *ToolSet {
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(1)
	ts.SetChannelStore(store)
	return ts
}

func channelListPayload(t *testing.T, raw string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("channel_list json = %s (%v)", raw, err)
	}
	return payload
}

func channelEntries(t *testing.T, payload map[string]any) []any {
	t.Helper()
	entries, ok := payload["entries"].([]any)
	if !ok {
		t.Fatalf("channel_list entries = %#v", payload["entries"])
	}
	return entries
}

// A store without the pager extension still pages by offset. The bug was that
// next_offset was computed from the whole loaded tail instead of the returned
// page, so the first response claimed there was nothing left.
func TestFallbackChannelListPaginatesWithinTheLoadedWindow(t *testing.T) {
	base := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	channels := make([]db.TaskChannel, 0, 5)
	for i := range 5 {
		channels = append(channels, db.TaskChannel{
			ID: int64(100 - i), Kind: "account", Name: fmt.Sprintf("acct-%d", i),
			State: "active", UpdatedAt: base.Add(-time.Duration(i) * time.Minute),
		})
	}
	ts := fallbackChannelToolSet(&fallbackChannelStore{channels: channels})

	call := func(raw string) map[string]any {
		t.Helper()
		res, err := ts.channelList().Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil || res.IsError {
			t.Fatalf("channel_list %s failed: %v %s", raw, err, res.Flatten())
		}
		return channelListPayload(t, res.Flatten())
	}

	first := call(`{"limit":2}`)
	if entries := channelEntries(t, first); len(entries) != 2 {
		t.Fatalf("first page entries = %d", len(entries))
	}
	if first["total"] != float64(5) || first["next_offset"] != float64(2) {
		t.Fatalf("first page total/next = %#v", first)
	}
	cursor, _ := first["next_cursor"].(string)
	if cursor == "" {
		t.Fatalf("first page cursor = %#v", first)
	}

	second := call(`{"limit":2,"offset":2}`)
	if entries := channelEntries(t, second); len(entries) != 2 || second["next_offset"] != float64(4) {
		t.Fatalf("second offset page = %#v", second)
	}
	last := call(`{"limit":2,"offset":4}`)
	if entries := channelEntries(t, last); len(entries) != 1 {
		t.Fatalf("last page = %#v", last)
	}
	if _, more := last["next_offset"]; more {
		t.Fatalf("last page reported more offsets: %#v", last)
	}
	if _, more := last["next_cursor"]; more {
		t.Fatalf("last page reported more cursors: %#v", last)
	}

	cursorPage := call(`{"limit":2,"cursor":` + strconv.Quote(cursor) + `}`)
	if entries := channelEntries(t, cursorPage); len(entries) != 2 {
		t.Fatalf("cursor page entries = %#v", cursorPage)
	}
	next, _ := cursorPage["next_cursor"].(string)
	if next == "" {
		t.Fatalf("cursor page did not advance: %#v", cursorPage)
	}
	if _, mixed := cursorPage["next_offset"]; mixed {
		t.Fatalf("cursor page returned a start-relative offset: %#v", cursorPage)
	}
	cursorLast := call(`{"limit":2,"cursor":` + strconv.Quote(next) + `}`)
	if entries := channelEntries(t, cursorLast); len(entries) != 1 {
		t.Fatalf("last cursor page entries = %#v", cursorLast)
	}
	if _, more := cursorLast["next_cursor"]; more {
		t.Fatalf("last cursor page reported more: %#v", cursorLast)
	}

	res, err := ts.channelList().Call(context.Background(),
		json.RawMessage(`{"limit":2,"offset":2,"cursor":`+strconv.Quote(cursor)+`}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "offset 与 cursor 不能同时使用") {
		t.Fatalf("offset+cursor = err=%v %s", err, res.Flatten())
	}
}

// A failed read must not look like a clean ledger, and a full 500-row fallback
// window must say that its total may be incomplete.
func TestFallbackChannelProjectionReportsFailureAndTruncation(t *testing.T) {
	failing := fallbackChannelToolSet(&fallbackChannelStore{listErr: errors.New("channel ledger unavailable")})
	res, err := failing.channelList().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "channel ledger unavailable") {
		t.Fatalf("failed channel_list = err=%v %s", err, res.Flatten())
	}
	overview := failing.channelOverviewSummary()
	if overview["status"] != "query_failed" || overview["query"] != "channel_list" {
		t.Fatalf("failed projection = %#v", overview)
	}
	if reason, _ := overview["error"].(string); !strings.Contains(reason, "channel ledger unavailable") {
		t.Fatalf("failed projection lost its reason: %#v", overview)
	}

	base := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	channels := make([]db.TaskChannel, channelFallbackWindow)
	for i := range channels {
		channels[i] = db.TaskChannel{
			ID: int64(i + 1), Kind: "account", Name: fmt.Sprintf("acct-%d", i),
			State: "active", UpdatedAt: base.Add(-time.Duration(i) * time.Minute),
		}
	}
	for i := range 8 {
		channels[i].CleanupRequired = true
		channels[i].CleanupNote = "删除测试账号"
	}
	truncated := fallbackChannelToolSet(&fallbackChannelStore{channels: channels}).channelOverviewSummary()
	if truncated["truncated"] != true || truncated["total_is_partial"] != true ||
		truncated["window_limit"] != channelFallbackWindow {
		t.Fatalf("full window marker = %#v", truncated)
	}
	if truncated["cleanup_total"] != 8 {
		t.Fatalf("cleanup total = %#v", truncated["cleanup_total"])
	}
	omitted, _ := truncated["omitted"].(map[string]int)
	if omitted["cleanup"] != 2 {
		t.Fatalf("omitted cleanup = %#v", truncated["omitted"])
	}
	if returned, _ := truncated["returned"].(map[string]int); returned["cleanup"] != 6 {
		t.Fatalf("returned cleanup = %#v", truncated["returned"])
	}
}

// channelOverviewSummary must state the complete cleanup total, the preview size,
// the truncation flag and the query tool; a six-row preview is not the whole ledger.
func TestChannelOverviewReportsTruncationAndQuery(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("channel overview", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	for i := 0; i < 8; i++ {
		if _, err := d.UpsertTaskChannel(db.TaskChannel{
			TaskID: task.ID, Kind: "account", Name: fmt.Sprintf("audit-%d", i),
			State: "active", CleanupRequired: true, CleanupNote: "删除测试账号",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ts, _ := newChannelTestToolSet(t, d, task)
	block := ts.channelOverviewSummary()
	if block["query"] != "channel_list" || block["truncated"] != true {
		t.Fatalf("channel overview marker = %#v", block)
	}
	counts, _ := block["counts"].(map[string]int)
	if counts["cleanup_required"] != 8 || block["total"] != 8 {
		t.Fatalf("channel counts = %#v total=%#v", counts, block["total"])
	}
	returned, _ := block["returned"].(map[string]int)
	cleanup, _ := block["cleanup"].([]map[string]any)
	if returned["cleanup"] != 6 || len(cleanup) != 6 {
		t.Fatalf("channel preview returned=%#v len=%d", returned, len(cleanup))
	}
}

func TestChannelRegisterAndStateWriteAudit(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("channel tool audit", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts, _ := newChannelTestToolSet(t, d, task)

	register := func(payload map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(payload)
		res, err := ts.channelRegister().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("channel_register call: %v", err)
		}
		if res.IsError {
			t.Fatalf("channel_register error: %s", res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("decode register result: %v raw=%s", err, res.Flatten())
		}
		return out
	}

	out := register(map[string]any{
		"kind": "account", "name": "svc-backup", "state": "active",
		"location": "host-07", "cleanup_required": true,
		"cleanup_note": "删除 svc-backup 账号并确认无残留会话",
		"reason":       "测试创建的临时账号",
	})
	channel, _ := out["channel"].(map[string]any)
	if channel == nil || channel["name"] != "svc-backup" {
		t.Fatalf("register output = %v", out)
	}
	if channel["owner"] != "worker" {
		t.Fatalf("owner = %v, want worker", channel["owner"])
	}

	// Same identity must not overwrite an existing cleanup row.
	raw, _ := json.Marshal(map[string]any{
		"kind": "account", "name": "svc-backup", "reason": "重复登记",
	})
	res, err := ts.channelRegister().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "已存在") {
		t.Fatalf("duplicate register = %s", res.Flatten())
	}

	// Missing reason is rejected before any write.
	raw, _ = json.Marshal(map[string]any{"kind": "account", "name": "no-reason"})
	res, err = ts.channelRegister().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "reason") {
		t.Fatalf("register without reason = %s", res.Flatten())
	}

	stateRaw, _ := json.Marshal(map[string]any{
		"kind": "account", "name": "svc-backup", "state": "cleaned",
		"note": "账号已删除", "owner": "operator-a",
		"reason": "目标侧资源已确认不存在",
	})
	res, err = ts.channelState().Call(context.Background(), stateRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("channel_state error: %s", res.Flatten())
	}
	stored := channelByName(t, d, task.ID, "account", "svc-backup")
	if stored == nil || stored.State != "cleaned" || stored.CleanupRequired {
		t.Fatalf("stored channel = %+v", stored)
	}
	if stored.Owner != "operator-a" {
		t.Fatalf("owner after cleanup = %q", stored.Owner)
	}

	// A missing row is an error, not a silent no-op.
	missingRaw, _ := json.Marshal(map[string]any{
		"kind": "account", "name": "missing", "state": "closed", "reason": "不存在",
	})
	res, err = ts.channelState().Call(context.Background(), missingRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "不存在") {
		t.Fatalf("missing channel state = %s", res.Flatten())
	}

	rows, err := d.Query(`SELECT kind, operator, reason FROM task_policy_changes
WHERE task_id=$1 ORDER BY id`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var kinds []string
	for rows.Next() {
		var kind, operator, reason string
		if err := rows.Scan(&kind, &operator, &reason); err != nil {
			t.Fatal(err)
		}
		if operator != "worker" {
			t.Fatalf("audit operator = %q", operator)
		}
		if strings.TrimSpace(reason) == "" {
			t.Fatal("audit reason is empty")
		}
		kinds = append(kinds, kind)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 2 || kinds[0] != "channel_inventory" || kinds[1] != "channel_cleanup" {
		t.Fatalf("audit kinds = %v", kinds)
	}
}
