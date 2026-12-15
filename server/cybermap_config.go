package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/config"
)

const (
	settingCyberMapBaseURL     = "cybermap_base_url"
	settingCyberMapTokenCipher = "cybermap_token_cipher"
	settingCyberMapTimeoutSec  = "cybermap_timeout_seconds"

	cyberMapMaxBaseURLRunes = 2048
	cyberMapMaxTokenRunes   = 4096
	cyberMapMinTimeoutSec   = 1
	cyberMapMaxTimeoutSec   = 300
)

func (s *Server) cyberMapSettingsSnapshot() config.CyberMapSettings {
	if s == nil {
		return config.CyberMapSettings{}
	}
	s.cybermapMu.RLock()
	defer s.cybermapMu.RUnlock()
	return s.cybermap
}

func (s *Server) cyberMapToken() string {
	return strings.TrimSpace(s.cyberMapSettingsSnapshot().Token)
}

func (s *Server) setCyberMapSettings(cfg config.CyberMapSettings) {
	if s == nil {
		return
	}
	s.cybermapMu.Lock()
	s.cybermap = cfg
	s.cybermapMu.Unlock()
}

// reloadCyberMapSettings resolves the effective service configuration:
// config.json/environment first, then Agent-page database overrides (token
// encrypted by the vault). Called at startup and after saving the Agent config.
func (s *Server) reloadCyberMapSettings() {
	cfg := config.Load().CyberMapSettings()
	if s != nil && s.m != nil && s.m.pg != nil {
		pg := s.m.pg
		if value, ok, err := pg.GetSetting(settingCyberMapBaseURL); err == nil && ok && strings.TrimSpace(value) != "" {
			cfg.BaseURL = strings.TrimRight(strings.TrimSpace(value), "/")
		}
		if value, ok, err := pg.GetSetting(settingCyberMapTimeoutSec); err == nil && ok {
			if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 {
				cfg.Timeout = time.Duration(seconds) * time.Second
			}
		}
		if value, ok, err := pg.GetSetting(settingCyberMapTokenCipher); err == nil && ok && strings.TrimSpace(value) != "" {
			if s.m.vault == nil {
				log.Printf("[cybermap] Agent 配置中的 Token 无法读取：vault 未初始化")
			} else if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value)); err != nil {
				log.Printf("[cybermap] Agent 配置中的 Token 密文格式无效，回退到 config.json/环境变量")
			} else if plain, err := s.m.vault.Decrypt(0, raw); err != nil {
				log.Printf("[cybermap] Agent 配置中的 Token 解密失败，回退到 config.json/环境变量: %v", err)
			} else if strings.TrimSpace(string(plain)) != "" {
				cfg.Token = strings.TrimSpace(string(plain))
			}
		}
	}
	s.setCyberMapSettings(cfg)
}

func normalizeCyberMapBaseURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("CyberMap 服务地址不能为空")
	}
	if len([]rune(value)) > cyberMapMaxBaseURLRunes {
		return "", fmt.Errorf("CyberMap 服务地址过长")
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("CyberMap 服务地址不能包含空白或控制字符")
		}
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("CyberMap 服务地址必须是 http:// 或 https:// 开头的完整地址")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("CyberMap 服务地址不能包含用户名或密码")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("CyberMap 服务地址不能包含查询参数或片段")
	}
	return strings.TrimRight(value, "/"), nil
}

func validateCyberMapServiceToken(raw string) (string, error) {
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", nil
	}
	if len([]rune(token)) > cyberMapMaxTokenRunes {
		return "", fmt.Errorf("CyberMap 服务 Token 过长")
	}
	for _, r := range token {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("CyberMap 服务 Token 不能包含换行或控制字符")
		}
	}
	return token, nil
}

func (s *Server) cyberMapConfigSource() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "config"
	}
	for _, key := range []string{settingCyberMapBaseURL, settingCyberMapTokenCipher, settingCyberMapTimeoutSec} {
		if value, ok, err := s.m.pg.GetSetting(key); err == nil && ok && strings.TrimSpace(value) != "" {
			return "agent"
		}
	}
	return "config"
}

// PUT /api/cybermap/config — persists Agent-page CyberMap settings. A blank
// token keeps the existing token; a new non-blank token is encrypted by vault
// before storage. Effective settings reload immediately without a restart.
func (s *Server) putCyberMapConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		BaseURL        *string `json:"base_url"`
		Token          *string `json:"token"`
		TimeoutSeconds *int    `json:"timeout_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.BaseURL == nil && req.Token == nil && req.TimeoutSeconds == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供 base_url、token 或 timeout_seconds")
		return
	}
	var baseURL string
	if req.BaseURL != nil {
		value, err := normalizeCyberMapBaseURL(*req.BaseURL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		baseURL = value
	}
	if req.TimeoutSeconds != nil {
		if *req.TimeoutSeconds < cyberMapMinTimeoutSec || *req.TimeoutSeconds > cyberMapMaxTimeoutSec {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("timeout_seconds 必须在 %d 到 %d 之间",
				cyberMapMinTimeoutSec, cyberMapMaxTimeoutSec))
			return
		}
	}
	token := ""
	if req.Token != nil {
		value, err := validateCyberMapServiceToken(*req.Token)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		token = value
	}
	var tokenCipher string
	if token != "" {
		if s.m == nil || s.m.vault == nil {
			writeErr(w, http.StatusInternalServerError, "凭据保险库不可用，无法保存 CyberMap Token")
			return
		}
		cipher, _, _, err := s.m.vault.Encrypt(0, []byte(token))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "加密 CyberMap Token 失败："+err.Error())
			return
		}
		tokenCipher = base64.StdEncoding.EncodeToString(cipher)
	}
	if req.BaseURL != nil {
		if err := pg.SetSetting(settingCyberMapBaseURL, baseURL); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if req.TimeoutSeconds != nil {
		if err := pg.SetSetting(settingCyberMapTimeoutSec, strconv.Itoa(*req.TimeoutSeconds)); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if tokenCipher != "" {
		if err := pg.SetSetting(settingCyberMapTokenCipher, tokenCipher); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.reloadCyberMapSettings()
	writeJSON(w, http.StatusOK, s.cyberMapStatusPayload())
}
