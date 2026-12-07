package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

type countingDefenseHook struct {
	before  atomic.Int64
	after   atomic.Int64
	fail    atomic.Int64
	release atomic.Int64
}

func (h *countingDefenseHook) BeforeRequest(context.Context, int64, int64, *http.Request) func() {
	h.before.Add(1)
	return func() { h.release.Add(1) }
}

func (h *countingDefenseHook) AfterResponse(context.Context, int64, int64, *http.Request, int, http.Header, []byte) {
	h.after.Add(1)
}

func (h *countingDefenseHook) RequestFailed(context.Context, int64, int64, *http.Request, error) {
	h.fail.Add(1)
}

func TestTrafficDefenseHookObservesBashStyleRequests(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(DefenseManagedHeader) != "" || r.Header.Get(DefenseProbeHeader) != "" {
			leaked.Store(true)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	hook := &countingDefenseHook{}
	tr.SetDefenseHook(hook)
	go func() { _ = tr.Start() }()
	waitListening(t, addr)

	proxyURL, err := url.Parse(ProxyURLWithTag("http://"+addr, 42, 7))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target.URL + "/bash-curl")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if hook.before.Load() != 1 || hook.after.Load() != 1 || hook.release.Load() != 1 {
		t.Fatalf("hook counts before=%d after=%d release=%d", hook.before.Load(), hook.after.Load(), hook.release.Load())
	}

	// http_request owns its defense pass; the proxy must strip its marker and not
	// observe the same request twice.
	req, _ := http.NewRequest(http.MethodGet, target.URL+"/managed", nil)
	req.Header.Set(DefenseManagedHeader, "1")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if hook.before.Load() != 1 || hook.after.Load() != 1 {
		t.Fatalf("managed request was double-observed: before=%d after=%d", hook.before.Load(), hook.after.Load())
	}
	if leaked.Load() {
		t.Fatal("internal defense marker leaked to target")
	}
}
