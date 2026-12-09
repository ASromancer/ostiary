// Package daemon is the long-running ostiary process: it holds decrypted
// keys in memory, enforces policy, runs approvals and talks SSH.
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/rpc"
	"net/rpc/jsonrpc"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ASromancer/ostiary/internal/approval"
	"github.com/ASromancer/ostiary/internal/audit"
	"github.com/ASromancer/ostiary/internal/hosts"
	"github.com/ASromancer/ostiary/internal/humanok"
	"github.com/ASromancer/ostiary/internal/paths"
	"github.com/ASromancer/ostiary/internal/policy"
	"github.com/ASromancer/ostiary/internal/sshconn"
	"github.com/ASromancer/ostiary/internal/update"
	"github.com/ASromancer/ostiary/internal/vault"
)

const outRetention = 7 * 24 * time.Hour

type Daemon struct {
	calls    atomic.Int64 // RPC calls between request read and reply written
	mu       sync.Mutex
	ln       net.Listener // set by ServeListener; closed by Shutdown
	engine   *policy.Engine
	cfg      *hosts.Config
	data     *vault.Data // nil while locked
	master   *[32]byte
	salt     []byte
	userOnly bool // config on disk, or the one loaded in cfg, differs from the approved hash
	// loadedHash is HashConfigBytes of the files cfg was parsed from: the file on disk may have
	// been put back since, so only this says whether the config in use is the approved one.
	loadedHash string
	jobs       map[int]*sshconn.Job
	tunnels    map[int]*tunnelEntry
	checks     map[string]CheckInfo // last connection check per host, in memory (guarded by mu)

	q      *approval.Queue
	human  humanok.Confirmer
	dialog sync.Mutex            // one OS dialog at a time
	auth   atomic.Pointer[error] // why approvals use codes; nil error: OS authentication
	pool   *sshconn.Pool
	log    *audit.Log

	setup   SetupFuncs
	autoMu  sync.Mutex
	autoVal bool
	autoAt  time.Time
	uiBase  string
	uiLogin func() string

	version     string
	updBase     string // release API base; tests only, "" = update.Base()
	update      *UpdateInfo
	release     *update.Release
	respawn     func(oldPid int) error
	restartCode atomic.Int32
	managedFn   func() bool // tests only
	restarting  atomic.Bool // a successor takes over the socket: do not remove it

	tg tgState

	drainMu   sync.Mutex // guards draining and running
	draining  bool
	running   int // commands executing over SSH
	inflight  sync.WaitGroup
	forceCh   chan struct{} // closed when a drain must not wait any longer
	forceOnce sync.Once
	drained   chan struct{} // closed when Drain has finished
}

func New(notify func(approval.Notice) error, approvalTimeout time.Duration) (*Daemon, error) {
	for _, d := range []string{paths.Config(), paths.State(), paths.Out(), filepath.Dir(paths.Socket())} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	d := &Daemon{
		jobs:    map[int]*sshconn.Job{},
		tunnels: map[int]*tunnelEntry{},
		checks:  map[string]CheckInfo{},
		forceCh: make(chan struct{}), drained: make(chan struct{}),
		q:    approval.NewQueue(notify, approvalTimeout),
		pool: sshconn.NewPool(paths.KnownHosts()),
		log:  &audit.Log{Path: paths.Audit()},
	}
	d.q.OnAdd, d.q.OnResolve = d.tgNotify, d.tgResolved
	d.human = humanok.Default
	if why := osAuthOff(runtime.GOOS, os.Getenv("OSTIARY_OS_AUTH")); why != "" {
		d.human = authOff(why)
	}
	d.pickAuth()
	d.q.UseCodes = func() bool { return !d.osAuth() }
	if err := d.loadConfig(); err != nil {
		return nil, err
	}
	d.autoUnlock()
	return d, nil
}

// osAuthOff returns why OS authentication is off, or "" when it is on.
// It is on by default only on Linux, the only backend verified on a real
// machine so far; OSTIARY_OS_AUTH=1 turns it on, =0 off, everywhere.
func osAuthOff(goos, env string) string {
	switch {
	case env == "0":
		return "OS authentication is off (OSTIARY_OS_AUTH=0)"
	case env == "1", goos == "linux":
		return ""
	}
	return "OS authentication is off on " + goos + " until verified; set OSTIARY_OS_AUTH=1 to enable"
}

// authOff is the confirmer when OS authentication is turned off.
type authOff string

func (a authOff) Available() error                      { return fmt.Errorf("%w: %s", humanok.ErrUnavailable, string(a)) }
func (a authOff) Confirm(context.Context, string) error { return a.Available() }

// pickAuth decides how the human is authenticated, at start. Nothing an
// agent does to the session later (renaming the display socket, killing
// the polkit agent) can switch the daemon to codes.
func (d *Daemon) pickAuth() {
	err := d.human.Available()
	d.auth.Store(&err)
}

// reloadAuth runs on an approved reload. It may switch codes to OS
// authentication, never back: in OS mode it only returns why the dialog
// cannot be shown right now.
func (d *Daemon) reloadAuth() error {
	if d.osAuth() {
		return d.human.Available()
	}
	d.pickAuth()
	return nil
}

// authProblem returns why approvals use codes, or nil when they use OS
// authentication.
func (d *Daemon) authProblem() error { return *d.auth.Load() }

// osAuth reports whether the human is authenticated through the OS.
func (d *Daemon) osAuth() bool { return d.authProblem() == nil }

const (
	confirmTimeout = 2 * time.Minute
	maxDialogBytes = 1000
	dialogHead     = 500
	dialogTail     = 400
)

// dialogText makes any message safe and honest for every OS backend: valid
// UTF-8, no control or bidi/format characters, whitespace collapsed, never
// empty. An over-long message keeps its head and tail so that padding
// cannot hide the end of a command.
func dialogText(msg string) string {
	msg = strings.ToValidUTF8(msg, "\uFFFD")
	msg = strings.Map(func(r rune) rune {
		switch {
		case r == 0, unicode.Is(unicode.Cf, r), r == 0x3164, r == 0x2800: // invisible
			return -1
		case r < 0x20, r >= 0x7F && r <= 0x9F:
			return ' '
		}
		return r
	}, msg)
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" {
		return "confirm an ostiary action"
	}
	if len(msg) > maxDialogBytes {
		h, t := dialogHead, len(msg)-dialogTail
		for !utf8.RuneStart(msg[h]) {
			h--
		}
		for !utf8.RuneStart(msg[t]) {
			t++
		}
		msg = fmt.Sprintf("%s … %d bytes hidden … %s", msg[:h], t-h, msg[t:])
	}
	return msg
}

var errBusy = errors.New("another confirmation is already in progress; finish it first")

// confirm shows one OS dialog at a time, so that the human never answers
// a dialog started by someone else while waiting for their own. If the OS
// cannot show it, the daemon stays in OS mode: switching to codes is the
// human's decision, made by restarting the daemon.
func (d *Daemon) confirm(msg string) error {
	if !d.dialog.TryLock() {
		return errBusy
	}
	defer d.dialog.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), confirmTimeout)
	defer cancel()
	err := d.human.Confirm(ctx, dialogText(msg))
	if !errors.Is(err, humanok.ErrUnavailable) {
		return err
	}
	return fmt.Errorf("OS authentication failed: %w. Run 'ostiary doctor'; to use approval codes instead, restart the daemon with OSTIARY_OS_AUTH=0.", err)
}

func (d *Daemon) loadConfig() error {
	return d.loadConfigBytes(readOnce(paths.Hosts()), readOnce(paths.Rules()))
}

// readOnce returns the file's bytes, nil when it cannot be read.
func readOnce(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}

// loadConfigBytes installs the config parsed from bytes the caller already read (and verified).
func (d *Daemon) loadConfigBytes(hb, rb []byte) error {
	cfg, err := hosts.LoadBytes(hb, paths.Hosts())
	if err != nil {
		return err
	}
	eng, err := policy.LoadBytes(rb, paths.Rules())
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg, d.engine, d.loadedHash = cfg, eng, HashConfigBytes(hb, rb)
	d.mu.Unlock()
	d.pruneTunnels()
	return nil
}

// ConfigHash fingerprints hosts.toml and rules.toml.
func ConfigHash() string { return HashConfigFiles(paths.Hosts(), paths.Rules()) }

// HashConfigFiles is ConfigHash over two files (a missing file hashes as empty).
func HashConfigFiles(hosts, rules string) string {
	return HashConfigBytes(readOnce(hosts), readOnce(rules))
}

// HashConfigBytes hashes the contents of hosts.toml and rules.toml.
func HashConfigBytes(hosts, rules []byte) string {
	h := sha256.New()
	for i, b := range [][]byte{hosts, rules} {
		fmt.Fprintf(h, "%s\x00%d\x00", [2]string{"hosts.toml", "rules.toml"}[i], len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// saveApproved keeps a copy of hosts.toml and rules.toml as last approved
// (0600), for the reload diff. A missing source removes its copy.
func saveApproved() { saveApprovedBytes(readOnce(paths.Hosts()), readOnce(paths.Rules())) }

// saveApprovedBytes stores the given contents as the approved copies; nil removes a copy.
func saveApprovedBytes(hb, rb []byte) {
	dir := paths.Approved()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("approved config copy: %v", err)
		return
	}
	for i, p := range []string{paths.Hosts(), paths.Rules()} {
		dst := filepath.Join(dir, filepath.Base(p))
		b := [][]byte{hb, rb}[i]
		if b == nil {
			os.Remove(dst)
			continue
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			log.Printf("approved config copy: %v", err)
		}
	}
}

func (d *Daemon) autoUnlock() {
	salt, err := vault.Salt(paths.Vault())
	if err != nil {
		log.Printf("vault not available (%v); run 'ostiary init'", err)
		return
	}
	if salt != nil {
		log.Print("vault uses a passphrase; waiting for 'ostiary unlock'")
		return
	}
	key, err := vault.KeyringGet()
	if err != nil {
		log.Printf("keyring: %v; waiting for 'ostiary unlock'", err)
		return
	}
	if err := d.unlock(key, nil); err != nil {
		log.Printf("unlock: %v", err)
	}
}

func (d *Daemon) unlock(key *[32]byte, salt []byte) error {
	if err := d.unlockData(key, salt); err != nil {
		return err
	}
	d.tgResume()
	return nil
}

func (d *Daemon) unlockData(key *[32]byte, salt []byte) error {
	data, err := vault.Open(paths.Vault(), key)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data != nil {
		d.data.Wipe()
	}
	d.data, d.master, d.salt = data, key, salt
	d.userOnly = data.ConfigHash != ConfigHash() || data.ConfigHash != d.loadedHash
	if d.userOnly {
		log.Print("hosts.toml/rules.toml changed since last approval: refusing agent requests until 'ostiary reload'")
	}
	return nil
}

func (d *Daemon) lock() {
	d.lockData()
	d.closeTunnelsIf("lock", func(*tunnelEntry) bool { return true })
	d.tgStop(false)
}

func (d *Daemon) lockData() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data != nil {
		d.data.Wipe()
		clear(d.master[:])
	}
	d.data, d.master = nil, nil
}

// saveVault must be called with d.mu held.
func (d *Daemon) saveVault() error {
	return vault.Save(paths.Vault(), d.master, d.salt, d.data)
}

var idMu sync.Mutex

// newID returns a request id that stays unique across restarts.
func newID() int {
	idMu.Lock()
	defer idMu.Unlock()
	p := filepath.Join(paths.State(), "next_id")
	b, _ := os.ReadFile(p)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if n < 1 {
		n = 1
	}
	_ = os.WriteFile(p, []byte(strconv.Itoa(n+1)), 0o600)
	return n
}

func OutPath(id int) string { return filepath.Join(paths.Out(), strconv.Itoa(id)) }

func cleanOut() {
	ents, _ := os.ReadDir(paths.Out())
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > outRetention {
			os.Remove(filepath.Join(paths.Out(), e.Name()))
		}
	}
}

// Running reports whether a daemon is accepting on the socket.
func Running() bool {
	c, err := net.DialTimeout("unix", paths.Socket(), time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

// Listen binds the daemon's unix socket (0600), refusing if a daemon already
// answers on it. Bind first, then start the UI, then Serve.
func (d *Daemon) Listen() (net.Listener, error) {
	sock := paths.Socket()
	if Running() {
		return nil, errors.New("daemon already running on " + sock)
	}
	os.Remove(sock)
	old := umask(0o077)
	ln, err := net.Listen("unix", sock)
	umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil && runtime.GOOS != "windows" {
		ln.Close()
		return nil, err // on Windows the per-user AppData ACL protects the socket
	}
	return ln, nil
}

// drainOnSignal drains on the first signal and forces on a second.
func (d *Daemon) drainOnSignal(sig <-chan os.Signal) {
	<-sig
	go func() { <-sig; d.Drain(context.Background(), true) }()
	d.Drain(context.Background(), false)
}

// Serve answers RPCs on ln (from Listen) until SIGINT/SIGTERM.
func (d *Daemon) Serve(ln net.Listener) error {
	sock := paths.Socket()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	d.mu.Lock()
	d.ln = ln
	d.mu.Unlock()
	go d.drainOnSignal(sig)
	go func() {
		for {
			cleanOut()
			time.Sleep(time.Hour)
		}
	}()
	uctx, stopUpdates := context.WithCancel(context.Background())
	defer stopUpdates()
	go d.updateLoop(uctx)
	log.Printf("ostiary daemon listening on %s", sock)
	err := d.ServeListener(ln)
	d.waitCalls(5 * time.Second) // let replies to drained commands reach their callers
	if !d.restarting.Load() {
		os.Remove(sock)
	}
	d.lock()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeListener accepts connections only from processes of the same user.
func (d *Daemon) ServeListener(ln net.Listener) error {
	srv := rpc.NewServer()
	if err := srv.RegisterName("A", &Service{d}); err != nil {
		return err
	}
	d.mu.Lock()
	d.ln = ln
	d.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if err := checkPeer(c); err != nil {
			log.Printf("rejected connection: %v", err)
			c.Close()
			continue
		}
		go srv.ServeCodec(&countingCodec{ServerCodec: jsonrpc.NewServerCodec(c), n: &d.calls})
	}
}

// countingCodec counts RPC calls from request read to reply written, so a
// stopping daemon can wait until replies to finished commands are sent.
type countingCodec struct {
	rpc.ServerCodec
	n *atomic.Int64
}

func (c *countingCodec) ReadRequestHeader(r *rpc.Request) error {
	err := c.ServerCodec.ReadRequestHeader(r)
	if err == nil {
		c.n.Add(1)
	}
	return err
}

func (c *countingCodec) WriteResponse(r *rpc.Response, body any) error {
	defer c.n.Add(-1)
	return c.ServerCodec.WriteResponse(r, body)
}

// waitCalls waits up to max for in-flight RPC replies to be written.
func (d *Daemon) waitCalls(max time.Duration) {
	for end := time.Now().Add(max); d.calls.Load() > 0 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
}

// checkPeer accepts only processes running as the same user.
func checkPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) { cerr = samePeerUser(fd) }); err != nil {
		return err
	}
	return cerr
}

// SetNotifyLink makes approval notifications open f(id) when clicked.
// Call it before Serve.
func (d *Daemon) SetNotifyLink(f func(id int) string) { d.q.Link = f }

// SetUI records the UI's secret-free base URL (shown by Status) and the
// function that mints a one-time login URL (served by the UILogin RPC).
// Call it before Serve.
func (d *Daemon) SetUI(base string, login func() string) { d.uiBase, d.uiLogin = base, login }

// Service returns the daemon's RPC service, for in-process callers (the UI).
func (d *Daemon) Service() *Service { return &Service{d} }
