package sshconn

import (
	"os/exec"
	"syscall"
)

// shellCommand runs command through cmd.exe; /s keeps the quoting inside the command as written.
func shellCommand(command string) *exec.Cmd {
	c := exec.Command("cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c "` + command + `"`, HideWindow: true}
	return c
}

// killCommand kills cmd.exe; a child it started sees its stdin close and should exit on its own.
func killCommand(c *exec.Cmd) {
	if c.Process != nil {
		_ = c.Process.Kill()
	}
}
