package agent

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	tcpMaxWrite = 64 << 10
	tcpMaxRead  = 256 << 10
)

// readInitialTCP reads up to readBytes; it is also the banner-only path where the
// server speaks first.
func readInitialTCP(conn net.Conn, readBytes int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(conn, int64(readBytes)))
}

func (t *ToolSet) tcpSend() actool.CoreTool {
	return writeTool("tcp_send",
		"纯 Go 建连并发送原始字节（文本或 hex），读取有界回显，支持 TLS（可跳过校验）与 pivot 跳板。单次发送上限 64KB，读取上限 256KB；不做交互式会话，长连接用 pivot 或 python_exec。",
		obj(map[string]any{
			"host":         str("目标主机"),
			"port":         intp("目标端口"),
			"payload":      str("发送内容（文本）"),
			"payload_hex":  str("发送内容（十六进制，优先于 payload）"),
			"tls":          map[string]any{"type": "boolean", "description": "使用 TLS"},
			"insecure_tls": map[string]any{"type": "boolean", "description": "TLS 跳过证书校验"},
			"read_bytes":   intp("读取字节上限，默认 8192，最大 262144"),
			"timeout_ms":   intp("超时毫秒数，默认 10000"),
			"pivot":        str("跳板名称（可选）"),
		}, "host", "port"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host        string `json:"host"`
				Port        int    `json:"port"`
				Payload     string `json:"payload"`
				PayloadHex  string `json:"payload_hex"`
				TLS         bool   `json:"tls"`
				InsecureTLS bool   `json:"insecure_tls"`
				ReadBytes   int    `json:"read_bytes"`
				TimeoutMS   int    `json:"timeout_ms"`
				Pivot       string `json:"pivot"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("tcp_send 参数不是合法 JSON：" + err.Error()), nil
			}
			host, port, err := hostPort(a.Host, a.Port, 0)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			payload := []byte(a.Payload)
			if strings.TrimSpace(a.PayloadHex) != "" {
				clean := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", ":", "").Replace(a.PayloadHex)
				payload, err = hex.DecodeString(clean)
				if err != nil {
					return actool.Errorf("payload_hex 不是合法十六进制：" + err.Error()), nil
				}
			}
			if len(payload) == 0 && a.ReadBytes <= 0 {
				return actool.Errorf("payload 与 payload_hex 为空时需提供 read_bytes>0，用于读取服务端初始横幅"), nil
			}
			if len(payload) > tcpMaxWrite {
				return actool.Errorf(fmt.Sprintf("单次发送上限 %d 字节，实际 %d", tcpMaxWrite, len(payload))), nil
			}
			readBytes := a.ReadBytes
			if readBytes <= 0 {
				readBytes = 8192
			}
			if readBytes > tcpMaxRead {
				readBytes = tcpMaxRead
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 10 * time.Second
			}
			pivotName := strings.TrimSpace(a.Pivot)
			if err := t.checkEgress(ctx, pivotName, host, port, "", false); err != nil {
				return actool.Errorf("tcp_send 被出站检查拒绝：" + err.Error()), nil
			}
			runCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			addr := net.JoinHostPort(host, fmt.Sprint(port))
			conn, err := t.dialTarget(runCtx, pivotName, "tcp", addr)
			if err != nil {
				return actool.Errorf("连接 " + addr + " 失败：" + err.Error()), nil
			}
			defer conn.Close()
			if a.TLS {
				tlsConn := tls.Client(conn, &tls.Config{
					InsecureSkipVerify: a.InsecureTLS,
					ServerName:         host,
				})
				if err := tlsConn.HandshakeContext(runCtx); err != nil {
					return actool.Errorf("TLS 握手失败：" + err.Error()), nil
				}
				conn = tlsConn
			}
			_ = conn.SetDeadline(time.Now().Add(timeout))
			// Empty payload means banner-only mode: keep the connection writable so
			// the server can speak first (SSH/FTP/Telnet/custom line protocols).
			if len(payload) > 0 {
				if _, err := conn.Write(payload); err != nil {
					return actool.Errorf("发送失败：" + err.Error()), nil
				}
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}
			response, readErr := readInitialTCP(conn, readBytes)
			out := map[string]any{
				"host": host, "port": port, "sent_bytes": len(payload),
				"received_bytes": len(response),
				"response_hex":   hex.EncodeToString(response),
				"response_text":  truncateRunesBytes(repairDBText(string(response)), 32<<10),
			}
			if readErr != nil && readErr != io.EOF {
				out["read_error"] = readErr.Error()
			}
			return jsonResult(out)
		})
}
