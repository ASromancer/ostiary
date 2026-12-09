//go:build !windows

package sshconn

import (
	"errors"
	"syscall"
	"testing"
	"time"
)

// gone waits for pid to disappear.
func gone(pid int) bool {
	for i := 0; i < 100; i++ {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestProxyKilledOnHandshakeTimeout(t *testing.T) {
	handshakeTimeout = time.Second // room for the helper to start and record its pid
	t.Cleanup(func() { handshakeTimeout = 20 * time.Second })
	h, out := proxyHost(t, "hang", "")
	pool := NewPool(t.TempDir() + "/kh")
	start := time.Now()
	if _, err := pool.client(proxyTarget(t, h)); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("want a quick error, got %v after %s", err, time.Since(start))
	}
	pid, _ := helperRun(t, out)
	if pid == 0 || !gone(pid) {
		t.Fatalf("proxy command (pid %d) still running after the handshake timed out", pid)
	}
}

func TestProxyKilledOnClose(t *testing.T) {
	addr, hk := shellServer(t, 0)
	h, out := proxyHost(t, "pipe", addr)
	pool := NewPool(t.TempDir() + "/kh")
	if err := Trust(pool.KnownHosts, h.Addr(), hk); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.client(proxyTarget(t, h)); err != nil {
		t.Fatal(err)
	}
	pid, _ := helperRun(t, out)
	if pid == 0 || gone1(pid) {
		t.Fatalf("proxy command (pid %d) should run while connected", pid)
	}
	pool.Drop("h")
	if !gone(pid) {
		t.Fatalf("proxy command (pid %d) still running after the connection closed", pid)
	}
}

func gone1(pid int) bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }
