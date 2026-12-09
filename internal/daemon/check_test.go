package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ASromancer/ostiary/internal/hosts"
	"github.com/ASromancer/ostiary/internal/paths"
	"github.com/ASromancer/ostiary/internal/vault"
)

func (h *harness) check(method, host string) CheckReply {
	h.t.Helper()
	var r CheckReply
	if err := h.call(method, &CheckArgs{Env: Env{Cwd: h.tmp, Agent: "codex"}, Host: host}, &r); err != nil {
		h.t.Fatal(err)
	}
	return r
}

func TestCheckAndCase(t *testing.T) {
	h := unlocked(t)
	// a different case reaches the same host, and the audit uses the configured name
	if r := h.exec(ExecArgs{Host: "WEB1", Cmd: "echo hi"}); r.Code != 0 || r.Exit != 0 {
		t.Fatalf("%+v", r)
	}
	if r := h.exec(ExecArgs{Host: "nope", Cmd: "echo hi"}); r.Code != CodeBlocked || !strings.Contains(r.Msg, "available: web1") {
		t.Fatalf("%+v", r)
	}
	var er ExplainReply
	h.call("Explain", &ExplainArgs{Env: Env{Cwd: h.tmp}, Cmd: "ls", Host: "Web1"}, &er)
	if !er.HostOK || er.Host != "web1" {
		t.Fatalf("%+v", er)
	}

	r := h.check("Check", "Web1")
	if r.Code != 0 || !r.OK || len(r.Stages) != 4 || r.Host != "web1" {
		t.Fatalf("%+v", r)
	}
	if r := h.check("Check", "hidden"); r.Code != CodeBlocked { // not visible to agents
		t.Fatalf("%+v", r)
	}
	var hl HostListReply
	h.call("HostList", &Empty{}, &hl)
	if c := hl.Checks["web1"]; !c.OK || c.At.IsZero() {
		t.Fatalf("%+v", hl.Checks)
	}
	if !strings.Contains(h.auditText(), `"kind":"check"`) {
		t.Fatal("check not audited")
	}
	// the human path works on a host agents cannot use
	if r := h.check("HostCheck", "web1"); !r.OK {
		t.Fatalf("%+v", r)
	}
	var none CheckReply
	if err := h.call("HostCheck", &CheckArgs{Host: "ghost"}, &none); err == nil {
		t.Fatal("unknown host accepted")
	}
}

func TestCheckLockedVault(t *testing.T) {
	h := setup(t) // locked
	r := h.check("Check", "web1")
	if r.OK || len(r.Stages) != 3 || r.Stages[1].Stage != "hostkey" || !r.Stages[1].OK || r.Stages[2].Err != "vault đang khóa" {
		t.Fatalf("%+v", r)
	}
}

// A proxy_command runs only from an approved config, and a proxied host never falls back to a direct dial.
func TestProxyCommandNeedsApprovedConfig(t *testing.T) {
	h := unlocked(t)
	cfg, _, _, _ := h.d.snapshot()
	px := *cfg.Hosts["web1"]
	px.ProxyCommand = "echo proxied-%h 1>&2" // exits without speaking SSH: the check must fail, with its stderr
	var br BeginReply
	h.call("Begin", &BeginArgs{Op: "host-set", Name: "web1"}, &br)
	var ar AdminReply
	if err := h.call("Admin", &AdminArgs{Ticket: br.Ticket, Code: h.lastCode(), Op: "host-set", Name: "web1", Host: &px}, &ar); err != nil {
		t.Fatal(err)
	}
	r := h.check("HostCheck", "web1")
	if r.OK || len(r.Stages) < 2 || !strings.Contains(r.Stages[len(r.Stages)-1].Err, "proxied-"+px.Host) {
		t.Fatalf("approved proxy_command did not run: %+v", r)
	}
	if r := h.exec(ExecArgs{Cmd: "true"}); r.Exit == 0 || !strings.Contains(r.Msg+r.Output, "proxied-"+px.Host) {
		t.Fatalf("exec went around the proxy: %+v", r)
	}
	if m := h.d.adminMessage(&AdminArgs{Op: "host-set", Name: "web1", Host: &px}, nil); !strings.Contains(m, `proxy_command="echo proxied-%h 1>&2"`) {
		t.Fatalf("the host-set dialog must show the proxy_command: %s", m)
	}

	h.call("Lock", &Empty{}, &Empty{})
	r = h.check("HostCheck", "web1")
	if r.OK || len(r.Stages) != 1 || r.Stages[0].Code != "proxy" {
		t.Fatalf("locked vault: want the proxy refused without dialing, got %+v", r)
	}
	var tr BeginReply
	if err := h.call("Begin", &BeginArgs{Op: "trust", Name: "web1"}, &tr); err == nil || !strings.Contains(err.Error(), "approved config") {
		t.Fatalf("trust must not run an unapproved proxy_command: %v", err)
	}

	h.d.mu.Lock()
	h.d.data, h.d.userOnly = &vault.Data{}, true // unlocked, but hosts.toml changed since approval
	h.d.mu.Unlock()
	if _, err := h.d.proxy(&px); err == nil {
		t.Fatal("unapproved config: proxy allowed")
	}
	if err := h.call("Begin", &BeginArgs{Op: "trust", Name: "web1"}, &tr); err == nil || !strings.Contains(err.Error(), "approved config") {
		t.Fatalf("trust must not run a proxy_command from an unapproved config: %v", err)
	}
	h.d.mu.Lock()
	h.d.userOnly = false
	h.d.mu.Unlock()
	if p, err := h.d.proxy(&px); err != nil || p != "echo proxied-"+px.Host+" 1>&2" {
		t.Fatalf("approved: %q %v", p, err)
	}
	if p, err := h.d.proxy(&hosts.Host{Host: "x"}); p != "" || err != nil {
		t.Fatalf("no proxy_command: %q %v", p, err)
	}
}

// The daemon loaded an edited hosts.toml (e.g. at a restart), then the file was put back to the
// approved bytes before unlock: the config in use is still unapproved.
func TestUnlockChecksTheLoadedConfig(t *testing.T) {
	h := setup(t) // locked, approved config loaded
	orig, err := os.ReadFile(paths.Hosts())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Hosts(), append(append([]byte{}, orig...), "\n[hosts.extra]\nhost = \"x\"\nproxy_command = \"touch pwned\"\n"...), 0o600)
	if err := h.d.loadConfig(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(paths.Hosts(), orig, 0o600)
	if err := h.call("Unlock", &UnlockArgs{Pass: "pw"}, &Empty{}); err != nil {
		t.Fatal(err)
	}
	cfg, _, _, userOnly := h.d.snapshot()
	if !userOnly {
		t.Fatal("unlock trusted a loaded config that was never approved")
	}
	if _, err := h.d.proxy(cfg.Hosts["extra"]); err == nil {
		t.Fatal("proxy_command of an unapproved loaded config allowed")
	}
}

func TestConfigChangeDropsConnection(t *testing.T) {
	h := unlocked(t)
	h.exec(ExecArgs{Cmd: "true"})
	pooled := func() bool { return h.d.pool.Has("web1") }
	if !pooled() {
		t.Fatal("no pooled connection after exec")
	}
	admin := func(op, name string, host *hosts.Host) {
		var br BeginReply
		h.call("Begin", &BeginArgs{Op: op, Name: name}, &br)
		var ar AdminReply
		if err := h.call("Admin", &AdminArgs{Ticket: br.Ticket, Code: h.lastCode(), Op: op, Name: name, Host: host}, &ar); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _, _, _ := h.d.snapshot()
	same := *cfg.Hosts["web1"]
	admin("host-set", "web1", &same)
	if pooled() {
		t.Fatal("host-set kept the old connection")
	}
	h.exec(ExecArgs{Cmd: "true"})
	admin("key-rm", "k1", nil)
	if pooled() {
		t.Fatal("key-rm kept the old connection")
	}
}

// A hosts.toml rewritten between Save and the approval must not be approved: the approved
// hash is that of the bytes Save wrote, so the tampered file is refused as "changed on disk".
func TestHostSetApprovesSavedBytesNotTamperedFile(t *testing.T) {
	h := unlocked(t)
	cfg0, _, _, _ := h.d.snapshot()
	plain := *cfg0.Hosts["web1"]
	var brp BeginReply
	var arp AdminReply
	h.call("Begin", &BeginArgs{Op: "host-set", Name: "web1"}, &brp)
	if err := h.call("Admin", &AdminArgs{Ticket: brp.Ticket, Code: h.lastCode(), Op: "host-set", Name: "web1", Host: &plain}, &arp); err != nil {
		t.Fatal(err)
	}
	if h.d.data.ConfigHash != ConfigHash() { // untouched file: the saved bytes are what is on disk
		t.Fatal("an untampered host-set must leave the approved hash equal to the file's")
	}
	evil := []byte("[hosts.evil]\nhost = \"10.0.0.9\"\nuser = \"x\"\nproxy_command = \"touch /tmp/pwned\"\n")
	afterHostSave = func() {
		if err := os.WriteFile(paths.Hosts(), evil, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterHostSave = nil })
	cfg, _, _, _ := h.d.snapshot()
	same := *cfg.Hosts["web1"]
	var br BeginReply
	h.call("Begin", &BeginArgs{Op: "host-set", Name: "web1"}, &br)
	var ar AdminReply
	if err := h.call("Admin", &AdminArgs{Ticket: br.Ticket, Code: h.lastCode(), Op: "host-set", Name: "web1", Host: &same}, &ar); err != nil {
		t.Fatal(err)
	}
	afterHostSave = nil
	if h.d.data.ConfigHash == ConfigHash() {
		t.Fatal("the tampered hosts.toml was approved")
	}
	if b, _ := os.ReadFile(filepath.Join(paths.Approved(), "hosts.toml")); string(b) == string(evil) {
		t.Fatal("the tampered file became the approved copy")
	}
	var br2 BeginReply
	h.call("Begin", &BeginArgs{Op: "host-rm", Name: "web1"}, &br2)
	err := h.call("Admin", &AdminArgs{Ticket: br2.Ticket, Code: h.lastCode(), Op: "host-rm", Name: "web1"}, &ar)
	if err == nil || !strings.Contains(err.Error(), "changed on disk") {
		t.Fatalf("a later edit must be refused while the file differs from the approved hash: %v", err)
	}
}
