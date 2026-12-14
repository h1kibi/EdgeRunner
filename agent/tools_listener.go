package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	listenerMaxSessions    = 2000
	listenerPreviewBytes   = 64 << 10
	listenerIdleReadWindow = 2 * time.Second
)

// ListenerSession is one inbound callback captured by a task listener.
type ListenerSession struct {
	Seq       int    `json:"seq"`
	Ref       string `json:"ref"`
	Remote    string `json:"remote"`
	StartedAt string `json:"started_at"`
	Bytes     int    `json:"bytes"`
	Preview   string `json:"preview"`
	Truncated bool   `json:"truncated"`
}

// ListenerInfo describes a running task listener.
type ListenerInfo struct {
	Name              string            `json:"name"`
	Bind              string            `json:"bind"`
	Port              int               `json:"port"`
	AdvertiseHost     string            `json:"advertise_host"`
	TargetHint        string            `json:"target_hint"`
	StartedAt         string            `json:"started_at"`
	SessionCount      int               `json:"session_count"`
	Sessions          []ListenerSession `json:"sessions,omitempty"`
	ChannelID         int64             `json:"channel_id,omitempty"`
	ChannelRegistered bool              `json:"channel_registered,omitempty"`
	ChannelClosed     bool              `json:"channel_closed,omitempty"`
	CleanupRequired   bool              `json:"cleanup_required,omitempty"`
	ChannelError      string            `json:"channel_error,omitempty"`
}

type taskListener struct {
	info     ListenerInfo
	ln       net.Listener
	mu       sync.Mutex
	sessions []ListenerSession
	nextSeq  int
	done     chan struct{}
	once     sync.Once
}

// ListenerManager owns task-scoped TCP callback receivers. It is safe for
// concurrent use and never exposes an interactive shell.
type ListenerManager struct {
	mu        sync.Mutex
	listeners map[int64]map[string]*taskListener
}

// NewListenerManager creates an empty manager.
func NewListenerManager() *ListenerManager {
	return &ListenerManager{listeners: make(map[int64]map[string]*taskListener)}
}

// Start binds a listener. Empty bind defaults to 127.0.0.1; 0.0.0.0 is refused
// because a task callback receiver must not silently expose every interface.
func (m *ListenerManager) Start(taskID int64, name, bind string, port int, targetHint, advertiseHost string) (ListenerInfo, error) {
	if taskID <= 0 {
		return ListenerInfo{}, errors.New("监听器需要任务上下文")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return ListenerInfo{}, errors.New("监听器名称不能为空")
	}
	bind = strings.TrimSpace(bind)
	if bind == "" {
		bind = "127.0.0.1"
	}
	if bind == "0.0.0.0" || bind == "::" {
		return ListenerInfo{}, errors.New("禁止无条件监听 0.0.0.0/::；需要目标回连时显式指定网卡地址")
	}
	if port < 0 || port > 65535 || (port > 0 && port < 1024) {
		return ListenerInfo{}, errors.New("监听端口必须在 1024-65535 之间")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, fmt.Sprint(port)))
	if err != nil {
		return ListenerInfo{}, fmt.Errorf("绑定 %s:%d 失败：%w", bind, port, err)
	}
	actual := ln.Addr().(*net.TCPAddr).Port
	l := &taskListener{
		ln: ln,
		info: ListenerInfo{
			Name: name, Bind: bind, Port: actual, AdvertiseHost: strings.TrimSpace(advertiseHost),
			TargetHint: targetHint, StartedAt: time.Now().UTC().Format(time.RFC3339),
		},
		done: make(chan struct{}),
	}
	m.mu.Lock()
	if m.listeners == nil {
		m.listeners = make(map[int64]map[string]*taskListener)
	}
	taskListeners := m.listeners[taskID]
	if taskListeners == nil {
		taskListeners = make(map[string]*taskListener)
		m.listeners[taskID] = taskListeners
	}
	if _, exists := taskListeners[name]; exists {
		m.mu.Unlock()
		ln.Close()
		return ListenerInfo{}, fmt.Errorf("监听器 %q 已存在", name)
	}
	taskListeners[name] = l
	m.mu.Unlock()
	go l.serve()
	return l.snapshot(false), nil
}

func (l *taskListener) serve() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
				return
			}
		}
		go l.capture(conn)
	}
}

func (l *taskListener) capture(conn net.Conn) {
	defer conn.Close()
	started := time.Now()
	_ = conn.SetReadDeadline(started.Add(listenerIdleReadWindow))
	data, err := io.ReadAll(io.LimitReader(conn, listenerPreviewBytes+1))
	if err != nil && len(data) == 0 {
		return
	}
	truncated := len(data) > listenerPreviewBytes
	if truncated {
		data = data[:listenerPreviewBytes]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.sessions) >= listenerMaxSessions {
		return
	}
	l.nextSeq++
	sess := ListenerSession{
		Seq: l.nextSeq, Ref: fmt.Sprintf("listener:%s:%d", l.info.Name, l.nextSeq),
		Remote: conn.RemoteAddr().String(), StartedAt: started.UTC().Format(time.RFC3339),
		Bytes: len(data), Preview: truncateRunesBytes(sanitizeListenerPreview(data), listenerPreviewBytes),
		Truncated: truncated,
	}
	l.sessions = append(l.sessions, sess)
}

func sanitizeListenerPreview(data []byte) string {
	return strings.ToValidUTF8(string(data), "\uFFFD")
}

func (l *taskListener) snapshot(includeSessions bool) ListenerInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	info := l.info
	info.SessionCount = len(l.sessions)
	if includeSessions {
		info.Sessions = append([]ListenerSession(nil), l.sessions...)
	}
	return info
}

// Sessions returns up to limit captured sessions for one listener.
func (m *ListenerManager) Sessions(taskID int64, name string, limit int) (ListenerInfo, error) {
	l, err := m.get(taskID, name)
	if err != nil {
		return ListenerInfo{}, err
	}
	info := l.snapshot(true)
	if limit > 0 && len(info.Sessions) > limit {
		info.Sessions = info.Sessions[len(info.Sessions)-limit:]
	}
	return info, nil
}

// Stop closes a listener and returns its final snapshot.
func (m *ListenerManager) Stop(taskID int64, name string) (ListenerInfo, error) {
	name = strings.TrimSpace(name)
	m.mu.Lock()
	l, ok := m.listeners[taskID][name]
	if ok {
		delete(m.listeners[taskID], name)
	}
	m.mu.Unlock()
	if !ok {
		return ListenerInfo{}, fmt.Errorf("监听器 %q 不存在", name)
	}
	l.once.Do(func() { close(l.done) })
	_ = l.ln.Close()
	return l.snapshot(true), nil
}

// CloseTask closes every listener owned by a task (pause/terminal/delete).
func (m *ListenerManager) CloseTask(taskID int64) {
	m.mu.Lock()
	owned := m.listeners[taskID]
	delete(m.listeners, taskID)
	m.mu.Unlock()
	for _, l := range owned {
		l.once.Do(func() { close(l.done) })
		_ = l.ln.Close()
	}
}

func (m *ListenerManager) get(taskID int64, name string) (*taskListener, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.listeners[taskID][strings.TrimSpace(name)]
	if !ok {
		return nil, fmt.Errorf("监听器 %q 不存在（先用 listener_start 启动）", name)
	}
	return l, nil
}

// defaultListenerManager keeps listener_* usable in runs that were not wired
// with an explicit manager. Task ids still scope every listener.
var defaultListenerManager = NewListenerManager()

func (t *ToolSet) listenerManager() *ListenerManager {
	if t.listeners != nil {
		return t.listeners
	}
	return defaultListenerManager
}

func (t *ToolSet) listenerStart() actool.CoreTool {
	return writeTool("listener_start",
		"启动任务级 TCP 回连接收器，默认只绑定 127.0.0.1；端口 1024-65535，每个监听器最多 2000 会话、每会话最多 64KB 预览。返回回连地址、跳板说明与审批提示。它只接住并留证，不提供交互式 Shell。",
		obj(map[string]any{
			"name":           str("监听器名称"),
			"port":           intp("监听端口 1024-65535"),
			"bind":           str("绑定地址，默认 127.0.0.1；禁止 0.0.0.0"),
			"target_hint":    str("目标地址提示，用于选择路由源地址"),
			"advertise_host": str("给目标使用的回连地址（NAT/跳板场景）"),
		}, "name", "port"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("listener_start 需要任务上下文"), nil
			}
			var a struct {
				Name          string `json:"name"`
				Port          int    `json:"port"`
				Bind          string `json:"bind"`
				TargetHint    string `json:"target_hint"`
				AdvertiseHost string `json:"advertise_host"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("listener_start 参数不是合法 JSON：" + err.Error()), nil
			}
			info, err := t.listenerManager().Start(t.taskID, a.Name, a.Bind, a.Port, a.TargetHint, a.AdvertiseHost)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			host := info.AdvertiseHost
			if host == "" {
				host = info.Bind
			}
			channel, chErr := t.recordChannel(db.TaskChannel{
				Kind: "listener", Name: info.Name, State: "active",
				Location:     channelLocationHostPort(info.Bind, info.Port),
				Capabilities: []string{"tcp_callback"}, CleanupRequired: true,
				CleanupNote: "调用 listener_stop 停止监听器并确认无残留连接",
			})
			if chErr != nil {
				info.ChannelRegistered = false
				info.ChannelError = chErr.Error()
			} else {
				info.ChannelRegistered = true
				info.ChannelID = channel.ID
				info.CleanupRequired = channel.CleanupRequired
			}
			return jsonResult(map[string]any{
				"name": info.Name, "bind": info.Bind, "port": info.Port,
				"callback":           net.JoinHostPort(host, fmt.Sprint(info.Port)),
				"started_at":         info.StartedAt,
				"channel_id":         info.ChannelID,
				"channel_registered": info.ChannelRegistered,
				"cleanup_required":   info.CleanupRequired,
				"channel_error":      info.ChannelError,
				"note":               "回连前确认目标到该地址的路由与防火墙；经跳板回连时在 hint 中说明出口。",
			})
		})
}

func (t *ToolSet) listenerSessions() actool.CoreTool {
	return readTool("listener_sessions",
		"列出某监听器最近接住的会话：来源地址、时间、字节数、64KB 预览与结构化引用 listener:<name>:<seq>。",
		obj(map[string]any{
			"name":  str("监听器名称"),
			"limit": intp("返回最近多少条，默认 20"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("listener_sessions 需要任务上下文"), nil
			}
			var a struct {
				Name  string `json:"name"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("listener_sessions 参数不是合法 JSON：" + err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			info, err := t.listenerManager().Sessions(t.taskID, a.Name, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(info)
		})
}

func (t *ToolSet) listenerStop() actool.CoreTool {
	return writeTool("listener_stop",
		"停止监听器并返回最终会话快照。",
		obj(map[string]any{"name": str("监听器名称")}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("listener_stop 需要任务上下文"), nil
			}
			var a struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("listener_stop 参数不是合法 JSON：" + err.Error()), nil
			}
			info, err := t.listenerManager().Stop(t.taskID, a.Name)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			channel := t.findChannel("listener", info.Name)
			if channel != nil {
				info.ChannelID = channel.ID
				info.CleanupRequired = channel.CleanupRequired
			}
			if closed, chErr := t.closeChannel("listener", info.Name, "监听器已停止"); chErr != nil {
				info.ChannelClosed = false
				info.ChannelError = chErr.Error()
			} else {
				info.ChannelClosed = closed
			}
			return jsonResult(info)
		})
}
