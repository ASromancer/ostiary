package sshconn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ASromancer/ostiary/internal/hosts"
)

// Environment of the test binary when it runs as a proxy command (see TestMain).
const (
	envMode = "OSTIARY_TEST_PROXY"     // pipe | fail | hang
	envDst  = "OSTIARY_TEST_PROXY_DST" // where pipe mode really connects
	envOut  = "OSTIARY_TEST_PROXY_OUT" // file: "<pid>\n<args>"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(envMode); mode != "" {
		os.Exit(proxyHelper(mode))
	}
	os.Exit(m.Run())
}

// proxyHelper is a stand-in for `tailscale nc %h %p`: it records its pid and arguments, then
// connects stdin/stdout to envDst (pipe), fails with a message on stderr (fail) or never speaks (hang).
func proxyHelper(mode string) int {
	os.WriteFile(os.Getenv(envOut), []byte(fmt.Sprintf("%d\n%s", os.Getpid(), strings.Join(os.Args[1:], " "))), 0o600)
	switch mode {
	case "fail":
		fmt.Fprintln(os.Stderr, "boom: no route to the personal tailnet")
		return 1
	case "hang":
		time.Sleep(time.Minute)
		return 0
	}
	c, err := net.Dial("tcp", os.Getenv(envDst))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	go func() { io.Copy(c, os.Stdin); c.Close() }()
	io.Copy(os.Stdout, c)
	return 0
}

// proxyHost is a host whose address is not routable; only its proxy command reaches the server at dst.
func proxyHost(t *testing.T, mode, dst string) (h *hosts.Host, out string) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out = filepath.Join(t.TempDir(), "proxy.out")
	t.Setenv(envMode, mode)
	t.Setenv(envDst, dst)
	t.Setenv(envOut, out)
	h = &hosts.Host{Host: "app.invalid", Port: 2222, ProxyCommand: `"` + exe + `" %h %p`}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	return h, out
}

func proxyTarget(t *testing.T, h *hosts.Host) Target {
	p, err := h.ProxyCmd()
	if err != nil {
		t.Fatal(err)
	}
	return Target{Name: "h", Addr: h.Addr(), User: "u", Auth: ssh.Password("ok"), Proxy: p}
}

// helperRun returns the pid and arguments the proxy helper recorded.
func helperRun(t *testing.T, out string) (pid int, args string) {
	var b []byte
	for i := 0; i < 100; i++ {
		if b, _ = os.ReadFile(out); len(b) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	pidS, args, _ := strings.Cut(string(b), "\n")
	fmt.Sscan(pidS, &pid)
	return pid, args
}

func TestProxyCommandCarriesTheConnection(t *testing.T) {
	addr, hk := shellServer(t, 0)
	h, out := proxyHost(t, "pipe", addr)
	pool := NewPool(t.TempDir() + "/kh")
	if err := Trust(pool.KnownHosts, h.Addr(), hk); err != nil { // the real address, not the proxy's
		t.Fatal(err)
	}
	tg := proxyTarget(t, h)
	if code, err := pool.Exec(context.Background(), tg, "x", io.Discard); code != 0 || err != nil {
		t.Fatalf("exec: %d %v", code, err)
	}
	if _, args := helperRun(t, out); args != "app.invalid 2222" {
		t.Fatalf("proxy got args %q, want %%h %%p substituted", args)
	}
	if st := pool.Check(context.Background(), tg, ""); len(st) != 4 || !st[3].OK {
		t.Fatalf("check through the proxy: %+v", st)
	}
	key, err := FetchHostKey(h.Addr(), tg.Proxy)
	if err != nil || !keysEqual(key, hk) {
		t.Fatalf("FetchHostKey through the proxy: %v", err)
	}
	b, _ := os.ReadFile(pool.KnownHosts)
	if strings.Contains(string(b), "127.0.0.1") || !strings.Contains(string(b), "[app.invalid]:2222") {
		t.Fatalf("known_hosts must name the real host only:\n%s", b)
	}
}

func TestProxyHostKeyIsCheckedAgainstTheRealAddress(t *testing.T) {
	addr, hk := shellServer(t, 0)
	h, _ := proxyHost(t, "pipe", addr)
	pool := NewPool(t.TempDir() + "/kh")
	if err := Trust(pool.KnownHosts, addr, hk); err != nil { // trusted only for where the proxy goes
		t.Fatal(err)
	}
	_, err := pool.client(proxyTarget(t, h))
	var hke *HostKeyError
	if !errors.As(err, &hke) || hke.Changed {
		t.Fatalf("want an unknown host key for the real address, got %v", err)
	}
}

func TestProxyCommandStderrInError(t *testing.T) {
	h, _ := proxyHost(t, "fail", "")
	pool := NewPool(t.TempDir() + "/kh")
	_, err := pool.client(proxyTarget(t, h))
	if err == nil || !strings.Contains(err.Error(), "boom: no route to the personal tailnet") {
		t.Fatalf("want the proxy's stderr in the error, got %v", err)
	}
	st := pool.Check(context.Background(), proxyTarget(t, h), "")
	if last := st[len(st)-1]; last.OK || last.Stage != "hostkey" || !strings.Contains(last.Err, "boom") {
		t.Fatalf("check: %+v", st)
	}
}

func TestDirectDialUnchanged(t *testing.T) {
	addr, hk := shellServer(t, 0)
	pool := NewPool(t.TempDir() + "/kh")
	if err := Trust(pool.KnownHosts, addr, hk); err != nil {
		t.Fatal(err)
	}
	tg := Target{Name: "h", Addr: addr, User: "u", Auth: ssh.Password("ok")}
	if code, err := pool.Exec(context.Background(), tg, "x", io.Discard); code != 0 || err != nil {
		t.Fatalf("exec: %d %v", code, err)
	}
	c, _ := pool.client(tg)
	if _, ok := c.Conn.RemoteAddr().(*net.TCPAddr); !ok {
		t.Fatalf("a host without proxy_command must dial TCP, got %T", c.Conn.RemoteAddr())
	}
}

func TestExpandProxyCommand(t *testing.T) {
	h := &hosts.Host{Host: "100.111.95.8", ProxyCommand: "nc %h %p %%h"}
	if got, err := h.ProxyCmd(); err != nil || got != "nc 100.111.95.8 22 %h" {
		t.Fatalf("got %q %v", got, err)
	}
	for _, bad := range []string{"nc %r", "nc %"} {
		h.ProxyCommand = bad
		if err := h.Validate(); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func keysEqual(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && string(a.Marshal()) == string(b.Marshal())
}
