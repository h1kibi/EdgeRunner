//go:build !windows

package pivot

import "os/exec"

type neoregProcessTree struct{}

func attachNeoregProcessTree(int) *neoregProcessTree { return &neoregProcessTree{} }

func (t *neoregProcessTree) kill(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (t *neoregProcessTree) close() {}
