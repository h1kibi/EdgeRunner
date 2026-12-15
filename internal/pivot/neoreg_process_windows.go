//go:build windows

package pivot

import (
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

// neoregProcessTree 把 neoreg.py 及其子进程放进 Windows Job 对象，关闭时连同
// .cmd 包装启动的 Python 子进程一起终止，避免残留隧道进程。
type neoregProcessTree struct {
	job windows.Handle
}

func attachNeoregProcessTree(pid int) *neoregProcessTree {
	if pid <= 0 {
		return &neoregProcessTree{}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return &neoregProcessTree{}
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return &neoregProcessTree{}
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return &neoregProcessTree{}
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return &neoregProcessTree{}
	}
	return &neoregProcessTree{job: job}
}

func (t *neoregProcessTree) kill(cmd *exec.Cmd) {
	if t != nil && t.job != 0 {
		_ = windows.TerminateJobObject(t.job, 1)
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (t *neoregProcessTree) close() {
	if t == nil || t.job == 0 {
		return
	}
	_ = windows.CloseHandle(t.job)
	t.job = 0
}
