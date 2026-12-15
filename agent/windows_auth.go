package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// SMB2 / WinRM 认证握手探测。本文件只完成协议协商与一次 NTLMv2 认证握手：
//   - SMB2：NEGOTIATE + SESSION_SETUP（NTLMSSP Type1/Type2/Type3）；
//   - WinRM：WS-Management HTTP 端点的 Negotiate/NTLMSSP 三轮握手。
// 不实现 SMB2 签名、会话密钥、文件/管道操作，也不执行 WinRM 命令或 WS-Management
// 操作；能力边界在 credential_verify 的工具描述中明确写出。

const (
	smb2CommandNegotiate    = 0
	smb2CommandSessionSetup = 1

	smb2StatusSuccess                = 0x00000000
	smb2StatusMoreProcessingRequired = 0xC0000016
	smb2StatusAccessDenied           = 0xC0000022
	smb2StatusLogonFailure           = 0xC000006D
	smb2StatusWrongPassword          = 0xC000006A
	smb2StatusAccountRestriction     = 0xC000006E
	smb2StatusInvalidLogonHours      = 0xC000006F
	smb2StatusInvalidWorkstation     = 0xC0000070
	smb2StatusPasswordExpired        = 0xC0000071
	smb2StatusAccountDisabled        = 0xC0000072
	smb2StatusLogonTypeNotGranted    = 0xC000015B
	smb2StatusAccountLockedOut       = 0xC0000234
	smb2StatusInvalidParameter       = 0xC000000D
	smb2StatusNotSupported           = 0xC00000BB

	smb2HeaderSize            = 64
	smb2NegotiateBodySize     = 36
	smb2SessionSetupBodySize  = 25
	smb2MaxMessageSize        = 1 << 20
	winrmMaxResponseBodyBytes = 64 << 10
)

// windowsAuthError is a definite SMB/WinRM handshake outcome. Kind uses the
// unified tool-error vocabulary so credential_verify records it in the
// authentication matrix through the same classifier as the database drivers.
type windowsAuthError struct {
	Kind   string
	Detail string
	// Cause carries the transport error for dial/read/write failures so the
	// caller can recognize that no credential was sent and refund the attempt.
	Cause error
}

func (e *windowsAuthError) Error() string { return e.Detail }
func (e *windowsAuthError) Unwrap() error { return e.Cause }

// windowsAuthStatusError maps an SMB2 status code onto the unified vocabulary.
func windowsAuthStatusError(protocol string, status uint32, stage string) error {
	detail := fmt.Sprintf("%s 认证握手在 %s 阶段失败：STATUS=0x%08X", protocol, stage, status)
	switch status {
	case smb2StatusLogonFailure, smb2StatusWrongPassword, smb2StatusAccountRestriction,
		smb2StatusInvalidLogonHours, smb2StatusInvalidWorkstation, smb2StatusPasswordExpired,
		smb2StatusAccountDisabled, smb2StatusLogonTypeNotGranted, smb2StatusAccountLockedOut:
		return &windowsAuthError{Kind: db.ToolErrorAuthRejected, Detail: detail + "（认证被拒绝）"}
	case smb2StatusAccessDenied:
		return &windowsAuthError{Kind: db.ToolErrorPermissionDenied, Detail: detail + "（权限不足）"}
	case smb2StatusInvalidParameter, smb2StatusNotSupported:
		return &windowsAuthError{Kind: db.ToolErrorTargetDenied, Detail: detail + "（协议协商被目标拒绝）"}
	default:
		return &windowsAuthError{Kind: db.ToolErrorTargetDenied, Detail: detail}
	}
}

// windowsDialTimeout bounds one handshake read/write when the caller has no
// deadline of its own.
const windowsDialTimeout = 15 * time.Second

func windowsHandshakeDeadline(ctx context.Context) time.Time {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline
	}
	return time.Now().Add(windowsDialTimeout)
}

// windowsAuthenticate performs one authentication handshake for smb or winrm.
// dial is the caller's already-gated dialer (same pivot/egress path as
// ssh_exec/credential_verify); this function never dials on its own.
func windowsAuthenticate(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, protocol, identity, password string, insecureTLS bool) (map[string]any, error) {
	identity = strings.TrimSpace(identity)
	if identity == "" {
		return nil, fmt.Errorf("%s 认证需要用户名", protocol)
	}
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("%s 认证需要口令；当前凭据可能是哈希或密钥，本能力只支持口令认证", protocol)
	}
	switch protocol {
	case "smb":
		return smb2Authenticate(ctx, dial, host, port, identity, password)
	case "winrm":
		return winrmAuthenticate(ctx, dial, host, port, identity, password, insecureTLS)
	default:
		return nil, fmt.Errorf("不支持的 Windows 认证协议：%s", protocol)
	}
}

func smb2Authenticate(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, identity, password string) (map[string]any, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "SMB拨号失败：" + err.Error(), Cause: err}
	}
	defer conn.Close()
	deadline := windowsHandshakeDeadline(ctx)
	_ = conn.SetDeadline(deadline)

	messageID := uint64(1)
	negotiate := smb2NegotiateRequest(messageID)
	negotiateResp, err := smb2Exchange(conn, negotiate, deadline)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "SMB协商失败：" + err.Error(), Cause: err}
	}
	if status := smb2Status(negotiateResp); status != smb2StatusSuccess {
		return nil, windowsAuthStatusError("smb", status, "NEGOTIATE")
	}
	dialect := uint16(0)
	if len(negotiateResp) >= smb2HeaderSize+6 {
		dialect = binary.LittleEndian.Uint16(negotiateResp[smb2HeaderSize+4:])
	}

	messageID++
	setup := smb2SessionSetupRequest(messageID, 0, ntlmType1Message())
	setupResp, err := smb2Exchange(conn, setup, deadline)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "SMB 会话建立失败：" + err.Error(), Cause: err}
	}
	status := smb2Status(setupResp)
	if status != smb2StatusMoreProcessingRequired {
		return nil, windowsAuthStatusError("smb", status, "SESSION_SETUP(Type1)")
	}
	challengeBlob, err := smb2SessionSetupSecurityBuffer(setupResp)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTargetDenied, Detail: "SMB 挑战解析失败：" + err.Error()}
	}
	challenge, err := ntlmParseType2(challengeBlob)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorMethodUnsupported, Detail: "SMB 目标未返回 NTLM 挑战：" + err.Error()}
	}
	type3, err := ntlmType3Message(identity, password, challenge, time.Now())
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorParameter, Detail: err.Error()}
	}

	messageID++
	sessionID := smb2SessionID(setupResp)
	setup = smb2SessionSetupRequest(messageID, sessionID, type3)
	authResp, err := smb2Exchange(conn, setup, deadline)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "SMB 认证消息发送失败：" + err.Error(), Cause: err}
	}
	status = smb2Status(authResp)
	if status == smb2StatusMoreProcessingRequired {
		// A further challenge after Type3 means the peer wants another
		// authentication round (for example SPNEGO MIC). This client cannot
		// complete it, so the credential is not proven accepted.
		return nil, &windowsAuthError{
			Kind:   db.ToolErrorTargetDenied,
			Detail: "SMB 认证在 Type3 后仍要求更多处理（可能要求 SPNEGO mechListMIC），本次握手无法确认凭据被接受",
		}
	}
	if status != smb2StatusSuccess {
		return nil, windowsAuthStatusError("smb", status, "SESSION_SETUP(Type3)")
	}
	user, domain := ntlmSplitIdentity(identity)
	out := map[string]any{
		"protocol": "smb", "target": addr, "username": user,
		"authenticated": true, "dialect": fmt.Sprintf("0x%04x", dialect),
		"session_established": true,
	}
	if domain != "" {
		out["domain"] = domain
	}
	if challenge.targetName != "" {
		out["target_name"] = challenge.targetName
	}
	if serverGUID := smb2ServerGUID(negotiateResp); serverGUID != "" {
		out["server_guid"] = serverGUID
	}
	return out, nil
}

func smb2Status(msg []byte) uint32 {
	if len(msg) < 12 {
		return 0xFFFFFFFF
	}
	return binary.LittleEndian.Uint32(msg[8:])
}

func smb2SessionID(msg []byte) uint64 {
	if len(msg) < 48 {
		return 0
	}
	return binary.LittleEndian.Uint64(msg[40:])
}

func smb2ServerGUID(msg []byte) string {
	if len(msg) < smb2HeaderSize+22 {
		return ""
	}
	return hex.EncodeToString(msg[smb2HeaderSize+6 : smb2HeaderSize+22])
}

// smb2SessionSetupSecurityBuffer extracts the SecurityBuffer from a
// SESSION_SETUP response. Offsets are relative to the SMB2 header.
func smb2SessionSetupSecurityBuffer(msg []byte) ([]byte, error) {
	if len(msg) < smb2HeaderSize+8 {
		return nil, fmt.Errorf("响应长度不足")
	}
	body := msg[smb2HeaderSize:]
	offset := int(binary.LittleEndian.Uint16(body[4:]))
	length := int(binary.LittleEndian.Uint16(body[6:]))
	if length == 0 {
		return nil, fmt.Errorf("响应不含安全缓冲区")
	}
	if offset < smb2HeaderSize || offset+length > len(msg) {
		return nil, fmt.Errorf("安全缓冲区越界")
	}
	return append([]byte(nil), msg[offset:offset+length]...), nil
}

func smb2Header(command uint16, messageID uint64, sessionID uint64, bodyLen int) []byte {
	header := make([]byte, smb2HeaderSize)
	copy(header, []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(header[4:], smb2HeaderSize)
	binary.LittleEndian.PutUint16(header[6:], 1) // CreditCharge
	binary.LittleEndian.PutUint16(header[12:], command)
	binary.LittleEndian.PutUint16(header[14:], 1) // CreditRequest
	binary.LittleEndian.PutUint64(header[24:], messageID)
	binary.LittleEndian.PutUint32(header[32:], 0xFEFF) // ProcessId
	binary.LittleEndian.PutUint64(header[40:], sessionID)
	return header
}

func smb2NegotiateRequest(messageID uint64) []byte {
	body := make([]byte, smb2NegotiateBodySize)
	binary.LittleEndian.PutUint16(body[0:], smb2NegotiateBodySize)
	binary.LittleEndian.PutUint16(body[2:], 2)    // DialectCount
	binary.LittleEndian.PutUint16(body[4:], 0x01) // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(body[6:], 0)    // Reserved
	binary.LittleEndian.PutUint32(body[8:], 0)    // Capabilities
	// ClientGuid 16 bytes at 12; ClientStartTime 8 bytes at 28.
	dialects := make([]byte, 4)
	binary.LittleEndian.PutUint16(dialects[0:], 0x0202) // SMB 2.0.2
	binary.LittleEndian.PutUint16(dialects[2:], 0x0210) // SMB 2.1
	return append(smb2Header(smb2CommandNegotiate, messageID, 0, len(body)+len(dialects)), append(body, dialects...)...)
}

func smb2SessionSetupRequest(messageID, sessionID uint64, securityBlob []byte) []byte {
	// Fixed body is 24 bytes; StructureSize is the protocol's declared 25.
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], smb2SessionSetupBodySize)
	body[2] = 0 // Flags
	body[3] = 1 // SecurityMode: signing enabled
	// Capabilities (4..8) and Channel (8..12) stay zero.
	offset := smb2HeaderSize + len(body)
	binary.LittleEndian.PutUint16(body[12:], uint16(offset))
	binary.LittleEndian.PutUint16(body[14:], uint16(len(securityBlob)))
	// PreviousSessionId (16..24) stays zero.
	msg := append(smb2Header(smb2CommandSessionSetup, messageID, sessionID, len(body)+len(securityBlob)), body...)
	return append(msg, securityBlob...)
}

func smb2Exchange(conn net.Conn, request []byte, deadline time.Time) ([]byte, error) {
	if len(request) > 0xFFFFFF {
		return nil, fmt.Errorf("SMB消息超过 NetBIOS 长度上限")
	}
	frame := make([]byte, 4+len(request))
	frame[0] = 0
	frame[1] = byte(len(request) >> 16)
	frame[2] = byte(len(request) >> 8)
	frame[3] = byte(len(request))
	copy(frame[4:], request)
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return nil, err
	}
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 0 {
		return nil, fmt.Errorf("非 SMB 会话消息（首字节 0x%02x）", header[0])
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if length < smb2HeaderSize || length > smb2MaxMessageSize {
		return nil, fmt.Errorf("SMB 响应长度无效：%d", length)
	}
	response := make([]byte, length)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(response, []byte{0xFE, 'S', 'M', 'B'}) {
		return nil, fmt.Errorf("响应不是 SMB2 消息")
	}
	return response, nil
}

// winrmAuthenticate performs the Negotiate/NTLMSSP exchange against /wsman.
// Only authentication is attempted; no shell, command or WS-Management
// operation is created on the target.
func winrmAuthenticate(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, identity, password string, insecureTLS bool) (map[string]any, error) {
	scheme := "http"
	if port == 5986 {
		scheme = "https"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dial(ctx, network, address)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecureTLS}, //内网端口：仅完成认证握手，不建立信任
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   windowsDialTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	url := scheme + "://" + addr + "/wsman"
	body := []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body><Identify xmlns="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/></s:Body></s:Envelope>`)

	send := func(auth string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		req.Header.Set("User-Agent", "Microsoft WinRM Client")
		if auth != "" {
			req.Header.Set("Authorization", "Negotiate "+auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, winrmMaxResponseBodyBytes))
		return resp, raw, nil
	}

	first, _, err := send("")
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "WinRM 请求失败：" + err.Error(), Cause: err}
	}
	if first.StatusCode != http.StatusUnauthorized {
		return nil, &windowsAuthError{
			Kind:   db.ToolErrorTargetDenied,
			Detail: fmt.Sprintf("WinRM 目标在未认证请求上返回 HTTP %d，未发起 Negotiate 挑战，无法核验凭据", first.StatusCode),
		}
	}
	challengeToken := winrmNegotiateToken(first)
	if len(challengeToken) == 0 {
		// Bare "Negotiate": send Type1 to solicit the challenge token.
		second, _, err := send(base64.StdEncoding.EncodeToString(ntlmType1Message()))
		if err != nil {
			return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "WinRM 认证请求失败：" + err.Error(), Cause: err}
		}
		challengeToken = winrmNegotiateToken(second)
	}
	if len(challengeToken) == 0 {
		return nil, &windowsAuthError{
			Kind:   db.ToolErrorMethodUnsupported,
			Detail: "WinRM 目标未返回 NTLM 挑战令牌；本能力仅支持 Negotiate/NTLMv2，Kerberos、Basic 与证书认证不支持",
		}
	}
	challenge, err := ntlmParseType2(challengeToken)
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorMethodUnsupported, Detail: "WinRM 挑战解析失败：" + err.Error()}
	}
	type3, err := ntlmType3Message(identity, password, challenge, time.Now())
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorParameter, Detail: err.Error()}
	}
	final, raw, err := send(base64.StdEncoding.EncodeToString(type3))
	if err != nil {
		return nil, &windowsAuthError{Kind: db.ToolErrorTransport, Detail: "WinRM 认证消息发送失败：" + err.Error(), Cause: err}
	}
	switch {
	case final.StatusCode == http.StatusUnauthorized:
		return nil, &windowsAuthError{Kind: db.ToolErrorAuthRejected, Detail: fmt.Sprintf("WinRM 认证被拒绝：HTTP %d", final.StatusCode)}
	case final.StatusCode == http.StatusForbidden:
		return nil, &windowsAuthError{Kind: db.ToolErrorPermissionDenied, Detail: "WinRM 凭据已通过认证，但目标返回 HTTP 403 权限不足"}
	case final.StatusCode >= 500:
		// A SOAP fault after the handshake means the server accepted the
		// credential and rejected the operation we sent. Authentication stands.
		return winrmResult(addr, identity, challenge, final.StatusCode, raw), nil
	case final.StatusCode >= 400:
		return nil, &windowsAuthError{
			Kind:   db.ToolErrorTargetDenied,
			Detail: fmt.Sprintf("WinRM 在认证握手后返回 HTTP %d，无法确认凭据是否被接受", final.StatusCode),
		}
	default:
		return winrmResult(addr, identity, challenge, final.StatusCode, raw), nil
	}
}

func winrmResult(addr, identity string, challenge ntlmChallenge, status int, body []byte) map[string]any {
	user, domain := ntlmSplitIdentity(identity)
	out := map[string]any{
		"protocol": "winrm", "target": addr, "username": user,
		"authenticated": true, "http_status": status,
	}
	if domain != "" {
		out["domain"] = domain
	}
	if challenge.targetName != "" {
		out["target_name"] = challenge.targetName
	}
	if len(body) > 0 {
		// 只保留可证明响应来自 WinRM 的短标记，不回传目标正文。
		var fault struct {
			XMLName xml.Name
		}
		if xml.Unmarshal(body, &fault) == nil && fault.XMLName.Local != "" {
			out["fault_element"] = fault.XMLName.Local
		}
	}
	return out
}

// winrmNegotiateToken returns the base64 token of the first Negotiate
// WWW-Authenticate header. An empty result means the header was bare.
func winrmNegotiateToken(resp *http.Response) []byte {
	if resp == nil {
		return nil
	}
	for _, value := range resp.Header.Values("WWW-Authenticate") {
		fields := strings.Fields(value)
		if len(fields) == 0 || !strings.EqualFold(strings.TrimSuffix(fields[0], ","), "Negotiate") {
			continue
		}
		if len(fields) < 2 {
			return nil
		}
		token, err := base64.StdEncoding.DecodeString(strings.TrimSpace(fields[1]))
		if err != nil {
			return nil
		}
		return token
	}
	return nil
}
