//go:build darwin || freebsd || netbsd || openbsd || dragonfly || solaris

package toolguard

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
)

// prepareCommand puts the child into its own process group. The parent cannot
// change the group after exec, so the attribute must be set before Start.
func prepareCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func detectCapabilities() Capabilities {
	return Capabilities{ProcessLimit: true, KillOnClose: true}
}

func bindProcess(pid int, limits Limits) (func(), error) {
	if pid <= 0 {
		return nil, fmt.Errorf("进程编号无效：%d", pid)
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		})
	}
	return cleanup, nil
}
