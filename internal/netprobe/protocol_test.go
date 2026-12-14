package netprobe

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/egress"
)

func TestIdentifyRDPHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		request := make([]byte, 19)
		if _, err := io.ReadFull(server, request); err != nil {
			return
		}
		_, _ = server.Write([]byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
		})
	}()
	protocol, banner, ok := identifyRDPService(client, time.Second)
	if !ok || protocol != "rdp" || banner == "" {
		t.Fatalf("protocol=%q banner=%q ok=%v", protocol, banner, ok)
	}
}

func TestIdentifyMSRPCEndpointMapperHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		cotp := make([]byte, 11)
		if _, err := io.ReadFull(server, cotp); err != nil {
			return
		}
		_, _ = server.Write([]byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x00, 0x01, 0x00})
		bind := make([]byte, 76)
		if _, err := io.ReadFull(server, bind); err != nil {
			return
		}
		ack := make([]byte, 32)
		ack[0], ack[1], ack[2], ack[3] = 0x03, 0x00, 0x00, 0x20
		ack[4], ack[6] = 5, 0x0c
		_, _ = server.Write(ack)
	}()
	protocol, banner, ok := identifyMSRPCService(client, time.Second)
	if !ok || protocol != "wmi" || banner == "" {
		t.Fatalf("protocol=%q banner=%q ok=%v", protocol, banner, ok)
	}
}

func TestIdentifyRDPRejectsNonTPKTResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		request := make([]byte, 19)
		_, _ = io.ReadFull(server, request)
		_, _ = server.Write([]byte("SSH-2.0-NotRDP\r\n"))
	}()
	if protocol, _, ok := identifyRDPService(client, time.Second); ok {
		t.Fatalf("non-TPKT response was identified as %q", protocol)
	}
}

func TestProbeLeavesProtocolEmptyForUnrecognizedPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-ProbeFixture\r\n"))
			}()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	results, err := Probe(context.Background(), Request{
		Targets: []string{"127.0.0.1"}, Ports: strconv.Itoa(port),
		Timeout: 2 * time.Second, Driver: &testDriver{max: 4},
		Guard: egress.NewGuard(), AllowRules: testLoopbackRules,
	})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if len(results) != 1 || !results[0].Open {
		t.Fatalf("results = %+v", results)
	}
	if results[0].Protocol != "" {
		t.Fatalf("unrecognized port got protocol %q", results[0].Protocol)
	}
	if results[0].Banner != "SSH-2.0-ProbeFixture" {
		t.Fatalf("banner = %q", results[0].Banner)
	}
}
