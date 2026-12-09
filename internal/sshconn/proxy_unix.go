//go:build !windows

package sshconn

import (
	"os/exec"
	"syscall"
)

// shellCommand runs command like OpenSSH runs ProxyCommand, through sh -c, in its own process
// group so killCommand also reaches what it started.
func shellCommand(command string) *exec.Cmd {
	c := exec.Command("/bin/sh", "-c", command)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return c
}

func killCommand(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	_ = c.Process.Kill()
}
