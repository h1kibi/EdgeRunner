//go:build windows

package toolguard

import (
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func prepareCommand(*exec.Cmd) {}

func detectCapabilities() Capabilities {
	handle, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return Capabilities{}
	}
	windows.CloseHandle(handle)
	return Capabilities{MemoryLimit: true, ProcessLimit: true, KillOnClose: true}
}

func bindProcess(pid int, limits Limits) (func(), error) {
	if pid <= 0 {
		return nil, fmt.Errorf("进程编号无效：%d", pid)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("创建作业对象失败：%w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if limits.MaxMemoryBytes > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_JOB_MEMORY
		info.JobMemoryLimit = uintptr(limits.MaxMemoryBytes)
	}
	if limits.MaxProcesses > 0 {
		info.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
		info.BasicLimitInformation.ActiveProcessLimit = uint32(limits.MaxProcesses)
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("设置作业对象限制失败：%w", err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("打开目标进程失败：%w", err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		windows.CloseHandle(job)
		return nil, fmt.Errorf("把进程绑定到作业对象失败：%w", err)
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			windows.CloseHandle(job)
		})
	}
	return cleanup, nil
}
