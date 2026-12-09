//go:build !windows

package sshconn

import (
	"os/exec"
	"syscall"
)

// shellCommand runs command like OpenSSH runs ProxyCommand, through sh -c, in its own process
// group so that kill also reaches what it started.
func shellCommand(command string) *exec.Cmd {
	c := exec.Command("/bin/sh", "-c", command)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return c
}

// startCommand starts c; kill ends its process group (call it only while c has not been reaped,
// so the group id cannot have been reused); release has nothing to free.
func startCommand(c *exec.Cmd) (kill, release func(), err error) {
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	kill = func() {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		_ = c.Process.Kill()
	}
	return kill, func() {}, nil
}
