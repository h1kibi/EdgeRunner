//go:build windows

package server

import (
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// refreshHostPATH 合并当前进程 PATH 与 Windows 注册表中的用户/系统 PATH。
// 服务由计划任务、旧 shell 或非交互环境启动时，进程环境可能落后于用户在
// cmd/PowerShell 中看到的 PATH；这会让已安装工具在 UI 体检里误报缺失。
// 保留当前 PATH 顺序，只追加注册表中尚未出现的目录。
func refreshHostPATH() {
	current := os.Getenv("PATH")
	entries := splitWindowsPATH(current)
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		seen[pathKey(entry)] = true
	}
	regEntries := make([]string, 0, 32)
	regEntries = append(regEntries, splitWindowsPATH(readRegistryPATH(registry.CURRENT_USER, `Environment`))...)
	regEntries = append(regEntries, splitWindowsPATH(readRegistryPATH(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`))...)
	changed := false
	for _, entry := range regEntries {
		key := pathKey(entry)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, entry)
		changed = true
	}
	if changed {
		_ = os.Setenv("PATH", strings.Join(entries, string(os.PathListSeparator)))
	}
}

func readRegistryPATH(root registry.Key, path string) string {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("Path")
	if err != nil {
		return ""
	}
	return expandWindowsPATH(value)
}

func expandWindowsPATH(value string) string {
	if !strings.Contains(value, "%") {
		return value
	}
	out := value
	// 注册表 REG_EXPAND_SZ 在部分 Windows 版本/Go 路径下可能保持原样；按
	// Windows 环境变量大小写不敏感地展开 %NAME%。
	for _, entry := range os.Environ() {
		name, val, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			continue
		}
		out = replaceEnvTokenFold(out, name, val)
	}
	return out
}

func replaceEnvTokenFold(input, name, value string) string {
	lower := strings.ToLower(input)
	token := "%" + strings.ToLower(name) + "%"
	for {
		idx := strings.Index(lower, token)
		if idx < 0 {
			return input
		}
		input = input[:idx] + value + input[idx+len(token):]
		lower = strings.ToLower(input)
	}
}

func splitWindowsPATH(raw string) []string {
	parts := strings.Split(raw, string(os.PathListSeparator))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(strings.Trim(part, `"`))
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func pathKey(entry string) string {
	entry = strings.TrimSpace(strings.Trim(entry, `"`))
	if entry == "" {
		return ""
	}
	return strings.ToLower(strings.TrimRight(entry, `\/`))
}
