//go:build linux

package toolguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
)

const cgroupRoot = "/sys/fs/cgroup"

func prepareCommand(*exec.Cmd) {}

func detectCapabilities() Capabilities {
	dir, err := os.MkdirTemp(cgroupRoot, "artex-probe-")
	if err != nil {
		return Capabilities{}
	}
	os.Remove(dir)
	return Capabilities{MemoryLimit: true, ProcessLimit: true, KillOnClose: true}
}

func bindProcess(pid int, limits Limits) (func(), error) {
	if pid <= 0 {
		return nil, fmt.Errorf("进程编号无效：%d", pid)
	}
	group, err := os.MkdirTemp(cgroupRoot, "artex-tool-")
	if err != nil {
		return func() {}, nil
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			os.WriteFile(filepath.Join(group, "cgroup.kill"), []byte("1"), 0o644)
			os.RemoveAll(group)
		})
	}

	if limits.MaxMemoryBytes > 0 {
		value := strconv.FormatInt(limits.MaxMemoryBytes, 10)
		if err := os.WriteFile(filepath.Join(group, "memory.max"), []byte(value), 0o644); err != nil {
			cleanup()
			return nil, fmt.Errorf("写入内存上限失败：%w", err)
		}
	}
	if limits.MaxProcesses > 0 {
		value := strconv.Itoa(limits.MaxProcesses)
		if err := os.WriteFile(filepath.Join(group, "pids.max"), []byte(value), 0o644); err != nil {
			cleanup()
			return nil, fmt.Errorf("写入进程数上限失败：%w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
		cleanup()
		return nil, fmt.Errorf("把进程加入资源组失败：%w", err)
	}
	return cleanup, nil
}
