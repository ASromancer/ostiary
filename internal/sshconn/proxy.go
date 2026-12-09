package sshconn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// dial opens the transport for an SSH connection to addr: a TCP connection, or, when proxy is set,
// the stdin/stdout of that command (OpenSSH ProxyCommand, already expanded).
func dial(ctx context.Context, addr, proxy string) (net.Conn, error) {
	if proxy == "" {
		d := net.Dialer{Timeout: tcpTimeout}
		return d.DialContext(ctx, "tcp", addr)
	}
	return proxyDial(addr, proxy)
}

// connect dials addr and runs the SSH handshake; a proxy command's failure carries its stderr.
func connect(addr, proxy string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := dial(context.Background(), addr, proxy)
	if err != nil {
		return nil, err
	}
	c, err := handshake(conn, addr, cfg, handshakeTimeout)
	if err != nil {
		return nil, explain(conn, err)
	}
	return c, nil
}

// explain adds what a proxy command printed (or how it exited) to err. conn must be closed already.
func explain(conn net.Conn, err error) error {
	if pc, ok := conn.(*proxyConn); ok {
		return pc.explain(err)
	}
	return err
}

// proxyAddr is the address of a proxied connection: the real host:port, so that host key
// checking (knownhosts splits RemoteAddr().String()) sees the server, never the proxy.
type proxyAddr string

func (proxyAddr) Network() string  { return "proxy" }
func (a proxyAddr) String() string { return string(a) }

// proxyConn is a net.Conn over a proxy command's stdin and stdout. Closing it kills the command.
type proxyConn struct {
	cmd           *exec.Cmd
	kill, release func()   // from startCommand
	r, w          *os.File // the command's stdout and stdin
	addr          proxyAddr
	stderr        tail
	done          chan struct{} // closed once the command is reaped
	err           error         // its exit, valid after done

	once     sync.Once
	killed   atomic.Bool // Close found the command still running
	mu       sync.Mutex
	timer    *time.Timer
	timedOut atomic.Bool
}

func proxyDial(addr, command string) (net.Conn, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	c := &proxyConn{r: outR, w: inW, addr: proxyAddr(addr), done: make(chan struct{})}
	c.cmd = shellCommand(command)
	c.cmd.Stdin, c.cmd.Stdout, c.cmd.Stderr = inR, outW, &c.stderr
	c.cmd.WaitDelay = time.Second // a grandchild holding stderr open cannot stall Wait
	c.kill, c.release, err = startCommand(c.cmd)
	inR.Close() // the child has its own copies
	outW.Close()
	if err != nil {
		outR.Close()
		inW.Close()
		return nil, fmt.Errorf("proxy_command: %w", err)
	}
	go func() { c.err = c.cmd.Wait(); close(c.done) }()
	return c, nil
}

func (c *proxyConn) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	return n, c.ioErr(err)
}

func (c *proxyConn) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	return n, c.ioErr(err)
}

func (c *proxyConn) ioErr(err error) error {
	if err != nil && c.timedOut.Load() {
		return os.ErrDeadlineExceeded
	}
	return err
}

// Close kills the command (with its process group on unix, its job on Windows) and waits for it
// to be reaped.
func (c *proxyConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		if c.timer != nil {
			c.timer.Stop()
		}
		c.mu.Unlock()
		select {
		case <-c.done:
		default:
			c.killed.Store(true)
			c.kill()
		}
		c.release()
		c.w.Close()
		c.r.Close()
		select {
		case <-c.done:
		case <-time.After(3 * time.Second):
		}
	})
	return nil
}

func (c *proxyConn) LocalAddr() net.Addr  { return proxyAddr("proxy_command") }
func (c *proxyConn) RemoteAddr() net.Addr { return c.addr }

// SetDeadline closes the connection when t passes; pipes have no portable deadline. Reads and
// writes then fail with os.ErrDeadlineExceeded. A zero t cancels it.
func (c *proxyConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() { c.timedOut.Store(true); c.Close() })
	}
	return nil
}

func (c *proxyConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *proxyConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

// explain adds the command's stderr, or its exit if it ended on its own, to err.
func (c *proxyConn) explain(err error) error {
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
	}
	if s := strings.TrimSpace(c.stderr.String()); s != "" {
		return fmt.Errorf("%w; proxy_command stderr: %s", err, s)
	}
	select {
	case <-c.done:
	default:
		return err
	}
	// Close may have killed a command that had already exited but was not reaped yet: a unix
	// exit code (not -1, i.e. not a signal) still shows it ended on its own.
	var ee *exec.ExitError
	switch {
	case c.err != nil && (!c.killed.Load() || runtime.GOOS != "windows" && errors.As(c.err, &ee) && ee.ExitCode() >= 0):
		return fmt.Errorf("%w; proxy_command: %v", err, c.err)
	case !c.killed.Load():
		return fmt.Errorf("%w; proxy_command exited", err)
	}
	return err
}

// tail keeps the last tailMax bytes written to it.
type tail struct {
	mu sync.Mutex
	b  []byte
}

const tailMax = 2048

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > tailMax {
		t.b = append(t.b[:0], t.b[len(t.b)-tailMax:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.b)
}
