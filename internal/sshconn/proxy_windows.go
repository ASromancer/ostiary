package sshconn

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// shellCommand runs command through cmd.exe; /s keeps the quoting inside the command as written.
func shellCommand(command string) *exec.Cmd {
	c := exec.Command("cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c "` + command + `"`, HideWindow: true}
	return c
}

// startCommand starts c in a Job object that kills every process in it when closed, so the
// command cmd.exe runs (e.g. tailscale nc) dies with it. Without a job only cmd.exe is killed.
func startCommand(c *exec.Cmd) (kill, release func(), err error) {
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	kill = func() { _ = c.Process.Kill() }
	release = func() {}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return kill, release, nil
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err == nil {
		var ph windows.Handle
		ph, err = windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
		if err == nil {
			err = windows.AssignProcessToJobObject(job, ph)
			windows.CloseHandle(ph)
		}
	}
	if err != nil {
		windows.CloseHandle(job)
		return kill, release, nil
	}
	kill = func() { _ = windows.TerminateJobObject(job, 1); _ = c.Process.Kill() }
	release = func() { windows.CloseHandle(job) } // KILL_ON_JOB_CLOSE: whatever is left dies
	return kill, release, nil
}
