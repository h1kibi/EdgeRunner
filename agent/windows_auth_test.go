package agent

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/pivot"
)

func TestNTLMv2HashMatchesPublishedVector(t *testing.T) {
	// MS-NLMP 4.2.4: User=User, Domain=Domain, Password=Password.
	got := hex.EncodeToString(ntowfV2("User", "Domain", "Password"))
	if got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTLMv2 hash = %s", got)
	}
}

func TestNTLMType3UsesServerChallenge(t *testing.T) {
	targetInfo := []byte{0x02, 0x00, 0x0c, 0x00, 'D', 0x00}
	challenge := ntlmChallenge{
		flags: ntlmClientFlags, serverChallenge: []byte{1, 2, 3, 4, 5, 6, 7, 8}, targetInfo: targetInfo,
	}
	fixed := time.Unix(1700000000, 0)
	first, err := ntlmType3Message(`CORP\alice`, "s3cr3t", challenge, fixed)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ntlmFindMessage(first, ntlmMessageAuthenticate)
	if err != nil {
		t.Fatal(err)
	}
	user, _, err := ntlmReadSecurityBuffer(msg, 36)
	if err != nil || ntlmUTF16ToString(user) != "alice" {
		t.Fatalf("type3 username = %q err=%v", ntlmUTF16ToString(user), err)
	}
	ntResponse, _, err := ntlmReadSecurityBuffer(msg, 20)
	if err != nil || len(ntResponse) < 32 {
		t.Fatalf("type3 NT response length = %d err=%v", len(ntResponse), err)
	}
	if !strings.HasPrefix(string(msg[8:12]), "\x03\x00\x00\x00") {
		t.Fatalf("type3 message type = %x", msg[8:12])
	}
	otherChallenge := ntlmChallenge{flags: challenge.flags, serverChallenge: []byte{8, 7, 6, 5, 4, 3, 2, 1}, targetInfo: targetInfo}
	second, err := ntlmType3Message(`CORP\alice`, "s3cr3t", otherChallenge, fixed)
	if err != nil {
		t.Fatal(err)
	}
	otherMsg, _ := ntlmFindMessage(second, ntlmMessageAuthenticate)
	otherResponse, _, _ := ntlmReadSecurityBuffer(otherMsg, 20)
	if string(ntResponse[:16]) == string(otherResponse[:16]) {
		t.Fatal("NTProofStr did not change with the server challenge")
	}
}

// fakeSMBTarget implements the server side of SMB2 NEGOTIATE + SESSION_SETUP
// with an NTLMSSP Type2 challenge. It validates the client framing and records
// the Type3 identity; it does not simulate file or pipe operations.
type fakeSMBTarget struct {
	reject bool
	user   string
	mu     sync.Mutex
}

func (s *fakeSMBTarget) serve(conn net.Conn) {
	defer conn.Close()
	for {
		message, err := readSMBTestFrame(conn)
		if err != nil {
			return
		}
		if len(message) < smb2HeaderSize {
			return
		}
		command := binary.LittleEndian.Uint16(message[12:])
		messageID := binary.LittleEndian.Uint64(message[24:])
		switch command {
		case smb2CommandNegotiate:
			body := make([]byte, 64)
			binary.LittleEndian.PutUint16(body[0:], 65)
			binary.LittleEndian.PutUint16(body[2:], 1)
			binary.LittleEndian.PutUint16(body[4:], 0x0210)
			copy(body[6:22], []byte("ARTEX-SERVER-GUID!"))
			_ = writeSMBTestFrame(conn, smbTestResponse(smb2StatusSuccess, command, messageID, 0, body))
		case smb2CommandSessionSetup:
			if len(message) < smb2HeaderSize+16 {
				return
			}
			body := message[smb2HeaderSize:]
			blobLen := int(binary.LittleEndian.Uint16(body[14:]))
			if blobLen <= 0 || blobLen > len(message)-smb2HeaderSize {
				return
			}
			blob := message[len(message)-blobLen:]
			msg, err := ntlmFindMessage(blob, binary.LittleEndian.Uint32(blob[8:]))
			if err != nil || len(msg) < 12 {
				return
			}
			switch binary.LittleEndian.Uint32(msg[8:]) {
			case ntlmMessageNegotiate:
				challenge := fakeNTLMChallenge()
				sessionID := uint64(0x1122334455667788)
				respBody := make([]byte, 8)
				binary.LittleEndian.PutUint16(respBody[0:], 9)
				binary.LittleEndian.PutUint16(respBody[4:], smb2HeaderSize+8)
				binary.LittleEndian.PutUint16(respBody[6:], uint16(len(challenge)))
				resp := smbTestResponse(smb2StatusMoreProcessingRequired, command, messageID, sessionID, append(respBody, challenge...))
				_ = writeSMBTestFrame(conn, resp)
			case ntlmMessageAuthenticate:
				if user, _, err := ntlmReadSecurityBuffer(msg, 36); err == nil {
					s.mu.Lock()
					s.user = ntlmUTF16ToString(user)
					s.mu.Unlock()
				}
				status := uint32(smb2StatusSuccess)
				if s.reject {
					status = smb2StatusLogonFailure
				}
				body := make([]byte, 8)
				binary.LittleEndian.PutUint16(body[0:], 9)
				_ = writeSMBTestFrame(conn, smbTestResponse(status, command, messageID, uint64(0x1122334455667788), body))
				return
			}
		}
	}
}

func readSMBTestFrame(conn net.Conn) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	message := make([]byte, length)
	if _, err := io.ReadFull(conn, message); err != nil {
		return nil, err
	}
	return message, nil
}

func writeSMBTestFrame(conn net.Conn, message []byte) error {
	frame := make([]byte, 4+len(message))
	frame[1] = byte(len(message) >> 16)
	frame[2] = byte(len(message) >> 8)
	frame[3] = byte(len(message))
	copy(frame[4:], message)
	_, err := conn.Write(frame)
	return err
}

func smbTestResponse(status uint32, command uint16, messageID, sessionID uint64, body []byte) []byte {
	header := make([]byte, smb2HeaderSize)
	copy(header, []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(header[4:], smb2HeaderSize)
	binary.LittleEndian.PutUint16(header[6:], 1)
	binary.LittleEndian.PutUint32(header[8:], status)
	binary.LittleEndian.PutUint16(header[12:], command)
	binary.LittleEndian.PutUint16(header[14:], 1)
	binary.LittleEndian.PutUint64(header[24:], messageID)
	binary.LittleEndian.PutUint64(header[40:], sessionID)
	return append(header, body...)
}

func fakeNTLMChallenge() []byte {
	targetInfo := []byte{0x02, 0x00, 0x0c, 0x00, 'D', 0x00, 'O', 0x00, 'M', 0x00, 'A', 0x00, 'I', 0x00, 'N', 0x00, 0x00, 0x00, 0x00, 0x00}
	msg := make([]byte, 48+len(targetInfo))
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], ntlmMessageChallenge)
	binary.LittleEndian.PutUint16(msg[14:], 0)
	binary.LittleEndian.PutUint32(msg[16:], 48)
	flags := uint32(ntlmNegotiateUnicode | ntlmNegotiateNTLM | ntlmNegotiateExtendedSessionSecurity | ntlmNegotiateTargetInfo)
	binary.LittleEndian.PutUint32(msg[20:], flags)
	copy(msg[24:32], []byte("CHALLNG!"))
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(msg[44:], 48)
	copy(msg[48:], targetInfo)
	return msg
}

func newFakeSMBListener(t *testing.T, target *fakeSMBTarget) (string, int) {
	t.Helper()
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
			go target.serve(conn)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

func TestSMBAuthenticationHandshake(t *testing.T) {
	target := &fakeSMBTarget{}
	host, port := newFakeSMBListener(t, target)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	out, err := smb2Authenticate(context.Background(), dial, host, port, `CORP\alice`, "s3cr3t")
	if err != nil {
		t.Fatalf("smb auth: %v", err)
	}
	if out["authenticated"] != true || out["protocol"] != "smb" || out["dialect"] != "0x0210" {
		t.Fatalf("smb result = %+v", out)
	}
	if target.user != "alice" {
		t.Fatalf("type3 username = %q", target.user)
	}
}

func TestSMBAuthenticationRejectionUsesUnifiedVocabulary(t *testing.T) {
	target := &fakeSMBTarget{reject: true}
	host, port := newFakeSMBListener(t, target)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	_, err := smb2Authenticate(context.Background(), dial, host, port, "alice", "wrong")
	if err == nil {
		t.Fatal("rejected SMB login succeeded")
	}
	var windows *windowsAuthError
	if !asWindowsAuthError(err, &windows) || windows.Kind != db.ToolErrorAuthRejected {
		t.Fatalf("error = %v", err)
	}
	if got := db.NormalizeToolErrorKind(classifyDBErrorKind(err)); got != db.AttemptErrorAuthRejected {
		t.Fatalf("matrix error kind = %q", got)
	}
	if status, kind := classifyDBAttempt(err); status != db.AttemptFail || kind != db.AttemptErrorAuthRejected {
		t.Fatalf("classifyDBAttempt = %q/%q", status, kind)
	}
}

func asWindowsAuthError(err error, out **windowsAuthError) bool {
	if e, ok := err.(*windowsAuthError); ok {
		*out = e
		return true
	}
	return false
}

// newFakeWinRMEndpoint answers the Negotiate/NTLMSSP handshake. A successful
// run returns HTTP200 after Type3; reject returns 401.
func newFakeWinRMEndpoint(t *testing.T, reject bool) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var type3 atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if auth == "" {
			w.Header().Set("WWW-Authenticate", "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Negotiate"))
		blob, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		msg, err := ntlmFindMessage(blob, binary.LittleEndian.Uint32(blob[8:]))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch binary.LittleEndian.Uint32(msg[8:]) {
		case ntlmMessageNegotiate:
			w.Header().Set("WWW-Authenticate", "Negotiate "+base64.StdEncoding.EncodeToString(fakeNTLMChallenge()))
			w.WriteHeader(http.StatusUnauthorized)
		case ntlmMessageAuthenticate:
			type3.Add(1)
			if reject {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	return server, &type3
}

func TestWinRMAuthenticationHandshake(t *testing.T) {
	server, type3 := newFakeWinRMEndpoint(t, false)
	host, text, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := net.LookupPort("tcp", text)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	out, err := winrmAuthenticate(context.Background(), dial, host, port, `CORP\alice`, "s3cr3t", false)
	if err != nil {
		t.Fatalf("winrm auth: %v", err)
	}
	if out["authenticated"] != true || out["protocol"] != "winrm" || out["http_status"] != http.StatusOK {
		t.Fatalf("winrm result = %+v", out)
	}
	if type3.Load() != 1 {
		t.Fatalf("type3 messages = %d", type3.Load())
	}
}

func TestWinRMAuthenticationRejectionUsesUnifiedVocabulary(t *testing.T) {
	server, _ := newFakeWinRMEndpoint(t, true)
	host, text, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := net.LookupPort("tcp", text)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	_, err := winrmAuthenticate(context.Background(), dial, host, port, "alice", "wrong", false)
	if err == nil {
		t.Fatal("rejected WinRM login succeeded")
	}
	if got := db.NormalizeToolErrorKind(classifyDBErrorKind(err)); got != db.AttemptErrorAuthRejected {
		t.Fatalf("matrix error kind = %q (%v)", got, err)
	}
}

// credentialVerifyToolSet wires the pivot, credential ledger and channel store
// a task run provides, without a database: the control-point registration is
// allowed to fail, the authentication matrix write is what this test checks.
func credentialVerifyToolSet(t *testing.T, host string, port int) (*ToolSet, *verifyCredentialService) {
	t.Helper()
	guard := egress.NewGuard()
	manager := pivot.NewManager(pivot.Config{
		TaskID: 7, Guard: guard, HostKeys: pivot.NewHostKeyStore(""), IdleTimeout: time.Hour,
	})
	t.Cleanup(manager.Shutdown)
	if _, err := manager.OpenWithAuth(context.Background(), pivot.Spec{
		Name: "pf", Mode: pivot.ModePortForward, Host: host, Port: port,
	}, pivot.Auth{}); err != nil {
		t.Fatal(err)
	}
	service := &verifyCredentialService{fakeCredentialService: newFakeCredentialService()}
	ts := NewToolSet(nil, "")
	ts.SetTaskID(7)
	ts.SetEgressGuard(guard)
	ts.SetPivotManager(manager)
	ts.SetCredentialService(service)
	ts.SetCredentialAttemptLimit(2)
	ts.SetChannelStore(&captureChannelStore{})
	return ts, service
}

func TestCredentialVerifySMBAuthenticationEntersMatrix(t *testing.T) {
	target := &fakeSMBTarget{}
	host, port := newFakeSMBListener(t, target)
	ts, service := credentialVerifyToolSet(t, host, port)
	cred, err := service.StoreCandidate(7, db.TaskCredential{
		Role: "windows", Kind: "password", Username: "alice",
		Endpoint: net.JoinHostPort(host, fmt.Sprint(port)), Protocol: "smb", Health: "unknown",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"credential_id": cred.ID, "pivot": "pf"})
	res, callErr := ts.credentialVerify().Call(context.Background(), raw, nil)
	if callErr != nil || res.IsError {
		t.Fatalf("credential_verify smb failed: err=%v result=%s", callErr, res.Flatten())
	}
	if !containsExactString(service.recorded, "smb:"+db.AttemptOK) {
		t.Fatalf("matrix records = %v", service.recorded)
	}
}

func TestCredentialVerifyWinRMAuthenticationEntersMatrix(t *testing.T) {
	server, _ := newFakeWinRMEndpoint(t, false)
	host, text, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := net.LookupPort("tcp", text)
	ts, service := credentialVerifyToolSet(t, host, port)
	cred, err := service.StoreCandidate(7, db.TaskCredential{
		Role: "windows", Kind: "password", Username: "alice",
		Endpoint: net.JoinHostPort(host, fmt.Sprint(port)), Protocol: "winrm", Health: "unknown",
	}, "s3cr3t")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"credential_id": cred.ID, "pivot": "pf"})
	res, callErr := ts.credentialVerify().Call(context.Background(), raw, nil)
	if callErr != nil || res.IsError {
		t.Fatalf("credential_verify winrm failed: err=%v result=%s", callErr, res.Flatten())
	}
	if !containsExactString(service.recorded, "winrm:"+db.AttemptOK) {
		t.Fatalf("matrix records = %v", service.recorded)
	}
}

func TestCredentialVerifyWinRMRejectionEntersFailCell(t *testing.T) {
	server, _ := newFakeWinRMEndpoint(t, true)
	host, text, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := net.LookupPort("tcp", text)
	ts, service := credentialVerifyToolSet(t, host, port)
	cred, err := service.StoreCandidate(7, db.TaskCredential{
		Role: "windows", Kind: "password", Username: "alice",
		Endpoint: net.JoinHostPort(host, fmt.Sprint(port)), Protocol: "winrm", Health: "unknown",
	}, "wrong")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"credential_id": cred.ID, "pivot": "pf"})
	res, callErr := ts.credentialVerify().Call(context.Background(), raw, nil)
	if callErr != nil || !res.IsError {
		t.Fatalf("rejected winrm login was not an error: err=%v result=%s", callErr, res.Flatten())
	}
	if !containsExactString(service.recorded, "winrm:"+db.AttemptFail) {
		t.Fatalf("matrix records = %v", service.recorded)
	}
}

func TestWindowsAuthDialFailureStaysTransportAndRefundable(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	_ = listener.Close()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	_, authErr := smb2Authenticate(context.Background(), dial, "127.0.0.1", addr.Port, "alice", "wrong")
	if authErr == nil {
		t.Fatal("closed port produced a successful handshake")
	}
	if got := db.NormalizeToolErrorKind(classifyDBErrorKind(authErr)); got != db.AttemptErrorTransport {
		t.Fatalf("error kind = %q (%v)", got, authErr)
	}
	if !failedBeforeAuth(authErr) {
		t.Fatalf("pre-auth dial failure was not refundable: %v", authErr)
	}
}

func containsExactString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
