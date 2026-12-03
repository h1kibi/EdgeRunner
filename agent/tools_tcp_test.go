package agent

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestTCPSendBannerOnlyReadsInitialBytes(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = server.Write([]byte("SSH-2.0-TestServer\r\n"))
		_ = server.Close()
	}()
	out, err := readInitialTCP(client, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "SSH-2.0-TestServer") {
		t.Fatalf("banner = %q", out)
	}
}

func TestTCPSendEmptyPayloadRequiresReadBytes(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.tcpSend().Call(context.Background(), json.RawMessage(`{"host":"10.0.0.5","port":22}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "read_bytes") {
		t.Fatalf("empty payload without read_bytes: %v %s", err, res.Flatten())
	}
}
