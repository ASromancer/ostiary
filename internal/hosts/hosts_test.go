package hosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVisibleAndRepo(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hosts.toml")
	os.WriteFile(cfgPath, []byte(`
[hosts.web1]
host = "10.0.0.5"
profile = "full"
agent = true
[hosts.db]
host = "10.0.0.6"
agent = true
[hosts.secret]
host = "10.0.0.7"
`), 0o600)
	c, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	v := c.Visible(nil)
	if len(v) != 2 || v["web1"] != "full" || v["db"] != "standard" {
		t.Fatalf("global: %v", v)
	}
	repo := filepath.Join(dir, "repo")
	os.MkdirAll(filepath.Join(repo, "sub"), 0o700)
	os.WriteFile(filepath.Join(repo, RepoFile), []byte(`hosts = ["web1", "secret"]
max_profile = "standard"`), 0o600)
	r, err := FindRepo(filepath.Join(repo, "sub"))
	if err != nil || r == nil || r.Dir != repo {
		t.Fatalf("repo %v %v", r, err)
	}
	v = c.Visible(r)
	// secret is listed but agent=false: the repo file can't widen access.
	if len(v) != 1 || v["web1"] != "standard" {
		t.Fatalf("repo: %v", v)
	}
}

func TestImportSSHConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config")
	os.WriteFile(p, []byte(`
Host *
  User nobody
Host web1 web1-alias
  HostName 10.0.0.5
  User deploy
  Port 2222
Host db
  HostName=db.internal
`), 0o600)
	m, err := ImportSSHConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || m["web1"].Host != "10.0.0.5" || m["web1"].Port != 2222 || m["db"].Host != "db.internal" || m["web1"].Agent {
		t.Fatalf("%+v", m)
	}
}

func TestTunnelsValidate(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:5432", "db.internal:3306", "[::1]:80"} {
		if err := (&Host{Host: "h", Tunnels: []string{ok}}).Validate(); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"db", "db:0", "db:65536", ":80", "db:x", "", "d b:80", "db :80"} {
		if err := (&Host{Host: "h", Tunnels: []string{bad}}).Validate(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTunnelsNormalize(t *testing.T) {
	h := &Host{Host: "h", Tunnels: []string{" DB.Internal:3306 "}}
	if err := h.Validate(); err != nil || h.Tunnels[0] != "db.internal:3306" {
		t.Fatalf("%v %v", err, h.Tunnels)
	}
}

func TestResolveAndPick(t *testing.T) {
	c := &Config{Hosts: map[string]*Host{
		"iCortex-app": {Host: "a", Agent: true},
		"db":          {Host: "b", Agent: true},
		"DB":          {Host: "c", Agent: true},
		"hidden":      {Host: "d"},
	}}
	if n, ok := c.Resolve("icortex-APP"); !ok || n != "iCortex-app" {
		t.Fatal(n, ok)
	}
	if n, ok := c.Resolve("db"); !ok || n != "db" { // exact wins
		t.Fatal(n, ok)
	}
	if _, ok := c.Resolve("Db"); ok { // ambiguous
		t.Fatal("ambiguous name resolved")
	}
	if n, p, msg := c.Pick(nil, "ICORTEX-APP"); n != "iCortex-app" || p != "standard" || msg != "" {
		t.Fatal(n, p, msg)
	}
	_, _, msg := c.Pick(nil, "x")
	if msg != `host "x" is not available to agents here; available: DB, db, iCortex-app` {
		t.Fatal(msg)
	}
	if _, _, msg := c.Pick(nil, "hidden"); msg == "" {
		t.Fatal("hidden host picked")
	}
}

func TestProxyCommandConfig(t *testing.T) {
	c, err := LoadBytes([]byte(`
[hosts.app]
host = "100.111.95.8"
proxy_command = "  tailscale --socket=/run/user/1000/ts.sock nc %h %p "
[hosts.plain]
host = "10.0.0.5"
`), "hosts.toml")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.Hosts["app"].ProxyCmd(); err != nil || p != "tailscale --socket=/run/user/1000/ts.sock nc 100.111.95.8 22" {
		t.Fatalf("%q %v", p, err)
	}
	if c.Hosts["app"].Addr() != "100.111.95.8:22" {
		t.Fatal("the address must stay the real host")
	}
	path := filepath.Join(t.TempDir(), "hosts.toml")
	saved, err := c.Save(path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != string(saved) {
		t.Fatal("Save must return the bytes it wrote")
	}
	if n := strings.Count(string(b), "proxy_command"); n != 1 { // omitted for the host without one
		t.Fatalf("proxy_command written %d times:\n%s", n, b)
	}
	if _, err := LoadBytes([]byte("[hosts.x]\nhost = \"h\"\nproxy_command = \"nc %r\"\n"), "hosts.toml"); err == nil {
		t.Fatal("unknown escape accepted")
	}
	for _, bad := range []string{"a;touch x", "$(id)", "a b", "`id`"} { // %h is pasted into a shell line
		h := &Host{Host: bad, ProxyCommand: "nc %h %p"}
		if err := h.Validate(); err == nil {
			t.Errorf("host %q accepted with proxy_command", bad)
		}
	}
	if err := (&Host{Host: "fe80::1", ProxyCommand: "nc %h %p"}).Validate(); err != nil {
		t.Fatal(err)
	}
}
