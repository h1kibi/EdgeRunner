package agent

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/md4"
)

// 本文件只实现 NTLMSSP 的认证握手消息（Type1/Type2/Type3）与 NTLMv2 响应计算。
// 它不提供会话密钥、签名、密封或任何后续 SMB/WinRM 操作；调用方只根据握手结果
// 判断认证是否成立。消息格式遵循 MS-NLMP，服务端挑战与 TargetInfo 从 Type2 中解析。

const (
	ntlmSignature = "NTLMSSP\x00"

	ntlmMessageNegotiate    = 1
	ntlmMessageChallenge    = 2
	ntlmMessageAuthenticate = 3

	ntlmNegotiateUnicode                 = 0x00000001
	ntlmNegotiateRequestTarget           = 0x00000004
	ntlmNegotiateNTLM                    = 0x00000200
	ntlmNegotiateAlwaysSign              = 0x00008000
	ntlmNegotiateExtendedSessionSecurity = 0x00080000
	ntlmNegotiateTargetInfo              = 0x00800000
	ntlmNegotiateVersion                 = 0x02000000
	ntlmNegotiate128                     = 0x20000000
	ntlmNegotiateKeyExchange             = 0x40000000
	ntlmNegotiate56                      = 0x80000000

	// ntlmClientFlags 是客户端在 Type1 中声明的能力：只保留本实现实际使用的项。
	ntlmClientFlags = ntlmNegotiateUnicode | ntlmNegotiateRequestTarget | ntlmNegotiateNTLM |
		ntlmNegotiateAlwaysSign | ntlmNegotiateExtendedSessionSecurity | ntlmNegotiateTargetInfo |
		ntlmNegotiateVersion | ntlmNegotiate128 | ntlmNegotiateKeyExchange | ntlmNegotiate56
)

// ntlmVersion 是 NTLMSSP VERSION 字段（Windows 10 19041 的典型值）。
var ntlmVersion = []byte{10, 0, 0x4e, 0x9a, 0x00, 0x00, 0x00, 0x0f}

// ntlmType1Message 构造不带域名的 Type1 NEGOTIATE 消息。
func ntlmType1Message() []byte {
	msg := make([]byte, 40)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], ntlmMessageNegotiate)
	binary.LittleEndian.PutUint32(msg[12:], ntlmClientFlags)
	// DomainNameFields / WorkstationFields 均为空，偏移指向消息末尾。
	binary.LittleEndian.PutUint16(msg[16:], 0)
	binary.LittleEndian.PutUint16(msg[18:], 0)
	binary.LittleEndian.PutUint32(msg[20:], 40)
	binary.LittleEndian.PutUint16(msg[24:], 0)
	binary.LittleEndian.PutUint16(msg[26:], 0)
	binary.LittleEndian.PutUint32(msg[28:], 40)
	copy(msg[32:], ntlmVersion)
	return msg
}

// ntlmChallenge 是 Type2 消息中被后续计算使用的字段。
type ntlmChallenge struct {
	flags           uint32
	serverChallenge []byte
	targetName      string
	targetInfo      []byte
}

// ntlmFindMessage 在 SPNEGO 包装中定位 NTLMSSP 消息并校验类型。
func ntlmFindMessage(blob []byte, wantType uint32) ([]byte, error) {
	idx := strings.Index(string(blob), ntlmSignature)
	if idx < 0 {
		return nil, fmt.Errorf("未找到 NTLMSSP 消息（可能是 Kerberos 或裸 Negotiate 挑战）")
	}
	msg := blob[idx:]
	if len(msg) < 12 {
		return nil, fmt.Errorf("NTLMSSP 消息长度不足")
	}
	if got := binary.LittleEndian.Uint32(msg[8:]); got != wantType {
		return nil, fmt.Errorf("NTLMSSP 消息类型 %d，期望 %d", got, wantType)
	}
	return msg, nil
}

// ntlmParseType2 解析服务端挑战消息。
func ntlmParseType2(blob []byte) (ntlmChallenge, error) {
	msg, err := ntlmFindMessage(blob, ntlmMessageChallenge)
	if err != nil {
		return ntlmChallenge{}, err
	}
	if len(msg) < 32 {
		return ntlmChallenge{}, fmt.Errorf("NTLMSSP Type2 消息长度不足")
	}
	out := ntlmChallenge{
		flags:           binary.LittleEndian.Uint32(msg[20:]),
		serverChallenge: append([]byte(nil), msg[24:32]...),
	}
	if len(msg) >= 48 {
		targetName, _, err := ntlmReadSecurityBuffer(msg, 12)
		if err != nil {
			return ntlmChallenge{}, err
		}
		out.targetName = ntlmUTF16ToString(targetName)
		targetInfo, _, err := ntlmReadSecurityBuffer(msg, 40)
		if err != nil {
			return ntlmChallenge{}, err
		}
		out.targetInfo = targetInfo
	}
	if len(out.serverChallenge) != 8 {
		return ntlmChallenge{}, fmt.Errorf("NTLMSSP Type2 缺少 8 字节服务器挑战")
	}
	return out, nil
}

// ntlmReadSecurityBuffer reads one (len, maxlen, offset) descriptor.
func ntlmReadSecurityBuffer(msg []byte, at int) ([]byte, int, error) {
	if at+8 > len(msg) {
		return nil, 0, fmt.Errorf("NTLMSSP 安全缓冲区越界")
	}
	length := int(binary.LittleEndian.Uint16(msg[at:]))
	offset := int(binary.LittleEndian.Uint32(msg[at+4:]))
	if length == 0 {
		return nil, offset, nil
	}
	if offset < 0 || offset+length > len(msg) {
		return nil, 0, fmt.Errorf("NTLMSSP 安全缓冲区长度或偏移越界")
	}
	return append([]byte(nil), msg[offset:offset+length]...), offset, nil
}

// ntlmSplitIdentity splits DOMAIN\user or user@domain. The domain is returned
// verbatim; the user keeps its original case for the UserName field.
func ntlmSplitIdentity(identity string) (user, domain string) {
	identity = strings.TrimSpace(identity)
	if i := strings.LastIndex(identity, `\`); i > 0 {
		return identity[i+1:], identity[:i]
	}
	if i := strings.LastIndex(identity, "@"); i > 0 && i < len(identity)-1 {
		return identity[:i], identity[i+1:]
	}
	return identity, ""
}

func ntlmUTF16LE(s string) []byte {
	runes := []rune(s)
	out := make([]byte, 0, len(runes)*2)
	var buf [2]byte
	for _, r := range runes {
		binary.LittleEndian.PutUint16(buf[:], uint16(r))
		out = append(out, buf[:]...)
	}
	return out
}

func ntlmUTF16ToString(raw []byte) string {
	runes := make([]rune, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		runes = append(runes, rune(binary.LittleEndian.Uint16(raw[i:])))
	}
	return string(runes)
}

// ntowfV2 derives the NTLMv2 response key: HMAC_MD5(MD4(UNICODE(password)),
// UNICODE(Uppercase(user) + domain)).
func ntowfV2(user, domain, password string) []byte {
	h := md4.New()
	h.Write(ntlmUTF16LE(password))
	ntHash := h.Sum(nil)
	mac := hmac.New(md5.New, ntHash)
	mac.Write(ntlmUTF16LE(strings.ToUpper(user) + domain))
	return mac.Sum(nil)
}

// ntlmV2Response computes NTProofStr and the NTLMv2 blob. The blob format is
// RespType/HiRespType, reserved, timestamp, client challenge, reserved,
// TargetInfo, reserved; NTProofStr = HMAC_MD5(ResponseKeyNT, challenge+blob).
func ntlmV2Response(user, domain, password string, challenge, targetInfo, clientChallenge []byte, now time.Time) ([]byte, []byte) {
	if len(clientChallenge) != 8 {
		clientChallenge = make([]byte, 8)
		if _, err := rand.Read(clientChallenge); err != nil {
			// 时间戳与进程内随机足以区分并发握手；失败时退回确定性值。
			binary.LittleEndian.PutUint64(clientChallenge, uint64(now.UnixNano()))
		}
	}
	filetime := uint64(now.UnixNano()/100) + 116444736000000000
	blob := make([]byte, 0, 32+len(targetInfo)+16)
	blob = append(blob, 0x01, 0x01, 0x00, 0x00)
	blob = append(blob, 0, 0, 0, 0)
	var ts [8]byte
	binary.LittleEndian.PutUint64(ts[:], filetime)
	blob = append(blob, ts[:]...)
	blob = append(blob, clientChallenge...)
	blob = append(blob, 0, 0, 0, 0)
	blob = append(blob, targetInfo...)
	blob = append(blob, 0, 0, 0, 0)
	mac := hmac.New(md5.New, ntowfV2(user, domain, password))
	mac.Write(challenge)
	mac.Write(blob)
	return mac.Sum(nil), blob
}

// ntlmType3Message builds the AUTHENTICATE message for one NTLMv2 handshake.
func ntlmType3Message(identity, password string, challenge ntlmChallenge, now time.Time) ([]byte, error) {
	user, domain := ntlmSplitIdentity(identity)
	if user == "" {
		return nil, errors.New("NTLM 认证缺少用户名")
	}
	if password == "" {
		return nil, errors.New("NTLM 认证缺少口令")
	}
	clientChallenge := make([]byte, 8)
	if _, err := rand.Read(clientChallenge); err != nil {
		return nil, fmt.Errorf("生成 NTLM 客户端挑战失败：%w", err)
	}
	proof, blob := ntlmV2Response(user, domain, password, challenge.serverChallenge, challenge.targetInfo, clientChallenge, now)
	ntResponse := append(append([]byte(nil), proof...), blob...)
	lmResponse := make([]byte, 24)
	copy(lmResponse, clientChallenge)
	domainRaw := ntlmUTF16LE(domain)
	userRaw := ntlmUTF16LE(user)
	workstationRaw := ntlmUTF16LE("")

	flags := challenge.flags
	flags |= ntlmNegotiateUnicode
	flags |= ntlmNegotiateNTLM
	headerLen := 64
	if flags&ntlmNegotiateVersion != 0 {
		headerLen = 72
	}
	payload := make([]byte, 0, headerLen+len(lmResponse)+len(ntResponse)+len(domainRaw)+len(userRaw))
	payload = append(payload, make([]byte, headerLen)...)
	copy(payload, ntlmSignature)
	binary.LittleEndian.PutUint32(payload[8:], ntlmMessageAuthenticate)

	writeBuffer := func(at int, data []byte) {
		binary.LittleEndian.PutUint16(payload[at:], uint16(len(data)))
		binary.LittleEndian.PutUint16(payload[at+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(payload[at+4:], uint32(len(payload)))
		payload = append(payload, data...)
	}
	writeBuffer(12, lmResponse)
	writeBuffer(20, ntResponse)
	writeBuffer(28, domainRaw)
	writeBuffer(36, userRaw)
	writeBuffer(44, workstationRaw)
	binary.LittleEndian.PutUint16(payload[52:], 0)
	binary.LittleEndian.PutUint16(payload[54:], 0)
	binary.LittleEndian.PutUint32(payload[56:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(payload[60:], flags)
	if headerLen == 72 {
		copy(payload[64:], ntlmVersion)
	}
	return payload, nil
}
