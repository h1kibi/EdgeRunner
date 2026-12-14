//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !solaris

package toolguard

import "os/exec"

func prepareCommand(*exec.Cmd) {}

func detectCapabilities() Capabilities {
	return Capabilities{}
}

func bindProcess(pid int, limits Limits) (func(), error) {
	return func() {}, nil
}
