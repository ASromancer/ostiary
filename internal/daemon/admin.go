package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ASromancer/ostiary/internal/audit"
	"github.com/ASromancer/ostiary/internal/hosts"
	"github.com/ASromancer/ostiary/internal/paths"
	"github.com/ASromancer/ostiary/internal/sshconn"
	"github.com/ASromancer/ostiary/internal/vault"
)

func vaultSalt() ([]byte, error) { return vault.Salt(paths.Vault()) }

// Admin operations that need an out-of-band code (spec 5.2).
var adminOps = map[string]bool{
	"reload": true, "host-set": true, "host-rm": true, "trust": true,
	"key-gen": true, "key-import": true, "key-rm": true, "key-export": true,
	"init": true, "hooks": true, "autostart": true, "upgrade": true,
	"telegram-pair": true, "telegram-unpair": true, "telegram-settings": true,
	"telegram-confirm": true,
}

func (s *Service) Unlock(a *UnlockArgs, _ *Empty) error {
	salt, err := vaultSalt()
	if err != nil {
		return err
	}
	var key *[32]byte
	auth := "passphrase"
	if salt == nil {
		auth = "none"
		if s.d.osAuth() {
			auth = "os"
			if err := s.d.confirm("unlock the ostiary vault"); err != nil {
				s.d.log.Write(audit.Entry{Kind: "admin", Cmd: "unlock", Auth: auth, Decision: "denied", Note: err.Error()})
				return err
			}
		}
		if key, err = vault.KeyringGet(); err != nil {
			return fmt.Errorf("keyring: %w", err)
		}
	} else {
		key = vault.DeriveKey([]byte(a.Pass), salt)
	}
	err = s.d.unlock(key, salt)
	s.d.log.Write(audit.Entry{Kind: "admin", Cmd: "unlock", Auth: auth, Decision: map[bool]string{true: "allow", false: "denied"}[err == nil]})
	return err
}

func (s *Service) Begin(a *BeginArgs, r *BeginReply) error {
	defer clear(a.Pass)
	if !adminOps[a.Op] {
		return fmt.Errorf("unknown admin op %q", a.Op)
	}
	if a.Op == "telegram-pair" || a.Op == "telegram-confirm" {
		a.Name = "" // the agent must not put text next to the bot name the human sees
	}
	switch a.Op {
	case "reload", "host-set", "host-rm", "key-gen", "key-import", "key-rm", "key-export",
		"telegram-pair", "telegram-unpair", "telegram-settings", "telegram-confirm":
		// Fail before a ticket or dialog exists: Admin would reject these anyway, after the human authenticated.
		if a.Op == "telegram-settings" && a.Name != "destructive-on" && a.Name != "destructive-off" {
			return fmt.Errorf("telegram-settings must be destructive-on or destructive-off, not %q", a.Name)
		}
		s.d.mu.Lock()
		locked := s.d.data == nil
		s.d.mu.Unlock()
		if locked {
			return errors.New("vault is locked; run 'ostiary unlock' first")
		}
	case "init":
		if _, err := os.Stat(paths.Vault()); err == nil {
			return errors.New("already initialized")
		}
		if a.Name != "keyring" && a.Name != "passphrase" {
			return fmt.Errorf("init mode must be keyring or passphrase, not %q", a.Name)
		}
	case "upgrade":
		s.d.mu.Lock()
		u := s.d.update
		s.d.mu.Unlock()
		if u == nil || a.Name != u.Version {
			return fmt.Errorf("no update to version %q is available", a.Name)
		}
	case "autostart":
		if a.Name != "on" && a.Name != "off" {
			return fmt.Errorf("autostart must be on or off, not %q", a.Name)
		}
	case "hooks":
		known := false
		if s.d.setup.Agents != nil {
			for _, ag := range s.d.setup.Agents() {
				known = known || ag.Name == a.Name
			}
		}
		if !known {
			return fmt.Errorf("unknown agent %q", a.Name)
		}
	}
	var data any
	detail := a.Name
	if a.Op == "trust" {
		cfg, _, _, _ := s.d.snapshot()
		h := cfg.Hosts[a.Name]
		if h == nil {
			return fmt.Errorf("unknown host %q", a.Name)
		}
		proxy, err := s.d.proxy(h) // Begin runs before the human approves: only an approved proxy_command
		if err != nil {
			return err
		}
		key, err := sshconn.FetchHostKey(h.Addr(), proxy)
		if err != nil {
			return fmt.Errorf("fetch host key from %s: %w", h.Addr(), err)
		}
		fp := ssh.FingerprintSHA256(key)
		r.Info = fmt.Sprintf("%s (%s) host key: %s %s", a.Name, h.Addr(), key.Type(), fp)
		detail = a.Name + " " + fp
		data = key
	}
	if a.Op == "reload" {
		h := a.Hash
		if h == "" {
			h = ConfigHash()
		}
		data = &reloadTicket{hash: h}
	}
	if a.Op == "telegram-confirm" {
		c, err := s.d.telegramConfirmBegin()
		if err != nil {
			return err
		}
		data, detail, r.Info = c, c.String(), c.String()
	}
	if a.Op == "telegram-pair" {
		// Resolve the bot now so the human approves a named bot, and bind the token to the ticket.
		tk, err := telegramBegin(a.Pass)
		if err != nil {
			return err
		}
		data, detail, r.Info = tk, "@"+tk.bot, "@"+tk.bot
	}
	r.Ticket, r.Code = s.d.q.Ticket(a.Op+" "+a.Name, detail, data)
	r.OSAuth = s.d.osAuth()
	return nil
}

// reloadTicket binds a reload to the config the human reviewed.
type reloadTicket struct{ hash string }

func (s *Service) Admin(a *AdminArgs, r *AdminReply) error {
	d := s.d
	defer clear(a.Pass)
	if a.Op == "telegram-pair" || a.Op == "telegram-confirm" {
		a.Name = ""
	}
	op := a.Op + " " + a.Name
	e := audit.Entry{Kind: "admin", Cmd: strings.TrimSpace(op), Auth: "code"}
	var data any
	var err error
	if d.osAuth() {
		e.Auth = "os"
		if data, err = d.q.Take(a.Ticket, op); err == nil {
			err = d.confirm(d.adminMessage(a, data))
		}
	} else {
		data, err = d.q.Check(a.Ticket, op, a.Code)
	}
	ok := err == nil
	e.CodeOK = &ok
	if err != nil {
		e.Decision, e.Note = "denied", err.Error()
		d.log.Write(e)
		return err
	}
	e.Decision = "approved"
	if err := d.admin(a, data, r); err != nil {
		e.Decision, e.Note = "error", err.Error()
		d.log.Write(e)
		return err
	}
	d.log.Write(e)
	switch a.Op { // a changed host or credential must not keep using the old connection
	case "host-set", "host-rm":
		d.dropConns(a.Name)
	case "key-rm", "key-import":
		d.dropConns(d.hostsUsingKey(a.Name)...)
	}
	d.pruneTunnels() // host-set/host-rm/key-rm may have taken away what a tunnel relies on
	return nil
}

// adminMessage is the OS dialog text for an admin operation. It shows
// every field that takes effect.
func (d *Daemon) adminMessage(a *AdminArgs, data any) string {
	switch a.Op {
	case "init":
		return "create the Ostiary vault (" + a.Name + ")"
	case "upgrade":
		return d.upgradeMessage(a.Name)
	case "hooks":
		return "install the Ostiary hook for " + a.Name
	case "telegram-pair": // the bot, never the token
		if tk, ok := data.(*tgTicket); ok {
			return "connect Ostiary to Telegram bot @" + tk.bot + " so it can approve agent requests"
		}
	case "telegram-confirm":
		if c, ok := data.(*tgCand); ok {
			return fmt.Sprintf("pair Telegram account %s with bot @%s; it will be able to approve agent requests", c, c.bot)
		}
	case "telegram-unpair":
		return "disconnect Telegram from Ostiary"
	case "telegram-settings":
		return "ostiary telegram " + a.Name
	case "autostart":
		if a.Name == "on" {
			return "start Ostiary automatically at login"
		}
		return "stop starting Ostiary at login"
	case "trust":
		if k, ok := data.(ssh.PublicKey); ok {
			return fmt.Sprintf("trust host key %s for %s", ssh.FingerprintSHA256(k), a.Name)
		}
	case "host-set":
		if h := a.Host; h != nil {
			key := h.Key
			d.mu.Lock()
			if d.data != nil && d.data.Passwords[key] != nil {
				key += " (password)"
			}
			d.mu.Unlock()
			msg := fmt.Sprintf("save host %s (%s@%s, profile %s, agent access %v, key=%s, allow=%q, deny=%q",
				a.Name, h.User, h.Addr(), h.EffectiveProfile(), h.Agent, key, h.Allow, h.Deny)
			if h.ProxyCommand != "" { // runs on this machine at every connect: the human must see it
				msg += fmt.Sprintf(", proxy_command=%q", h.ProxyCommand)
			}
			return msg + ")"
		}
	}
	return strings.TrimSpace("ostiary " + a.Op + " " + a.Name)
}

func (d *Daemon) admin(a *AdminArgs, data any, r *AdminReply) error {
	var authNow error
	var hb, rb []byte // reload: the bytes that were verified, loaded and approved
	var approvedHash string
	switch a.Op {
	case "init":
		key, salt := vault.NewKey(), []byte(nil)
		if a.Name == "passphrase" {
			if len(a.Pass) < 8 {
				return errors.New("use at least 8 characters for the passphrase")
			}
			salt = vault.NewSalt()
			key = vault.DeriveKey(a.Pass, salt)
			if err := InitVault(key, salt); err != nil {
				return err
			}
		} else if err := InitVaultKeyring(key); errors.Is(err, ErrInitialized) {
			return err
		} else if err != nil {
			return fmt.Errorf("OS keyring unavailable (%v); choose a passphrase instead", err)
		}
		r.Out = "vault created: " + paths.Vault() // InitVault saved the approved copy of the bytes it hashed
		err := d.loadConfig()
		if err == nil {
			err = d.unlock(key, salt)
		}
		if err != nil { // the vault exists; the UI will show it locked
			r.Out += "; unlock it to continue (" + err.Error() + ")"
		}
		return nil
	case "hooks":
		if d.setup.InstallHook == nil {
			return errors.New("agent setup is not available in this daemon")
		}
		if err := d.setup.InstallHook(a.Name); err != nil {
			return err
		}
		r.Out = "installed the Ostiary hook for " + a.Name
		return nil
	case "upgrade":
		return d.upgrade(a.Name, a.Force, r)
	case "telegram-pair", "telegram-unpair", "telegram-settings", "telegram-confirm":
		return d.telegramAdmin(a, data, r)
	case "autostart":
		if d.setup.SetAutostart == nil {
			return errors.New("autostart is not available in this daemon")
		}
		if err := d.setup.SetAutostart(a.Name == "on"); err != nil {
			return err
		}
		d.autoMu.Lock()
		d.autoAt = time.Time{}
		d.autoMu.Unlock()
		r.Out = map[string]string{"on": "Ostiary will start at login", "off": "Ostiary will no longer start at login"}[a.Name]
		return nil
	}
	if a.Op == "reload" {
		tk, _ := data.(*reloadTicket)
		hb, rb = readOnce(paths.Hosts()), readOnce(paths.Rules())
		approvedHash = HashConfigBytes(hb, rb)
		if tk == nil || tk.hash != approvedHash {
			return errors.New("cấu hình đã thay đổi sau khi bạn xem — hãy xem lại")
		}
		old, _, _, _ := d.snapshot()
		if err := d.loadConfigBytes(hb, rb); err != nil {
			return err
		}
		cfg, _, _, _ := d.snapshot()
		var changed []string // a pooled connection must not outlive its address, user, key or proxy
		if old != nil {
			for name, h := range old.Hosts {
				if n := cfg.Hosts[name]; n == nil || hostSig(n) != hostSig(h) {
					changed = append(changed, name)
				}
			}
		}
		d.dropConns(changed...)
		authNow = d.reloadAuth()
	}
	if a.Op == "trust" {
		cfg, _, _, _ := d.snapshot()
		h := cfg.Hosts[a.Name]
		key, _ := data.(ssh.PublicKey)
		if h == nil || key == nil {
			return errors.New("host or key missing")
		}
		if err := sshconn.Trust(paths.KnownHosts(), h.Addr(), key); err != nil {
			return err
		}
		d.pool.Drop(a.Name)
		r.Out = "trusted " + ssh.FingerprintSHA256(key)
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data == nil {
		return errors.New("vault is locked; run 'ostiary unlock' first")
	}
	switch a.Op {
	case "reload":
		d.data.ConfigHash = approvedHash
		saveApprovedBytes(hb, rb)
		d.userOnly = false
		r.Out = fmt.Sprintf("reloaded %d hosts; approvals use OS authentication", len(d.cfg.Hosts))
		if err := d.authProblem(); err != nil {
			r.Out = fmt.Sprintf("reloaded %d hosts; approvals use codes (%v)", len(d.cfg.Hosts), err)
		} else if authNow != nil {
			r.Out += fmt.Sprintf(" (the dialog cannot be shown right now: %v; run 'ostiary doctor')", authNow)
		}
	case "host-set", "host-rm":
		hb0, rb0 := readOnce(paths.Hosts()), readOnce(paths.Rules())
		if d.userOnly || HashConfigBytes(hb0, rb0) != d.data.ConfigHash {
			return errors.New("hosts.toml or rules.toml changed on disk; review the change and run 'ostiary reload' first")
		}
		cfg := &hosts.Config{Hosts: map[string]*hosts.Host{}}
		for k, v := range d.cfg.Hosts {
			cfg.Hosts[k] = v
		}
		if a.Op == "host-rm" {
			if cfg.Hosts[a.Name] == nil {
				return fmt.Errorf("unknown host %q", a.Name)
			}
			delete(cfg.Hosts, a.Name)
		} else {
			if a.Host == nil || a.Name == "" {
				return errors.New("missing host")
			}
			if err := a.Host.Validate(); err != nil {
				return err
			}
			cfg.Hosts[a.Name] = a.Host
		}
		saved, err := cfg.Save(paths.Hosts())
		if err != nil {
			return err
		}
		if afterHostSave != nil {
			afterHostSave()
		}
		// Approve the bytes Save wrote (and the rules.toml verified above), not whatever is on disk
		// now: a file replaced after Save then differs from the approved hash and is refused.
		d.cfg = cfg
		d.data.ConfigHash = HashConfigBytes(saved, rb0)
		d.loadedHash = d.data.ConfigHash
		saveApprovedBytes(saved, rb0)
		r.Out = "saved " + paths.Hosts()
	case "key-gen":
		if _, exists := d.data.Keys[a.Name]; exists {
			return fmt.Errorf("key %q already exists", a.Name)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		block, err := ssh.MarshalPrivateKey(priv, "ostiary-"+a.Name)
		if err != nil {
			return err
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			return err
		}
		d.data.Keys[a.Name] = pem.EncodeToMemory(block)
		r.Out = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " ostiary-" + a.Name
	case "key-import":
		if len(a.PEM) > 0 {
			signer, err := ssh.ParsePrivateKey(a.PEM)
			if err != nil {
				return fmt.Errorf("parse key: %w", err)
			}
			d.data.Keys[a.Name] = a.PEM
			r.Out = "imported " + ssh.FingerprintSHA256(signer.PublicKey())
		} else if len(a.Password) > 0 {
			d.data.Passwords[a.Name] = a.Password
			r.Out = "stored password " + a.Name
		} else {
			return errors.New("nothing to import")
		}
	case "key-rm":
		_, k := d.data.Keys[a.Name]
		_, p := d.data.Passwords[a.Name]
		if !k && !p {
			return fmt.Errorf("unknown key %q", a.Name)
		}
		delete(d.data.Keys, a.Name)
		delete(d.data.Passwords, a.Name)
		r.Out = "removed " + a.Name
	case "key-export":
		// The code check is the whole point: the CLI decrypts the vault
		// itself. No RPC ever returns key material.
		_, k := d.data.Keys[a.Name]
		if !k {
			return fmt.Errorf("unknown key %q", a.Name)
		}
		return nil
	}
	return d.saveVault()
}

func (s *Service) Keys(_ *Empty, r *KeysReply) error {
	d := s.d
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.data == nil {
		return errors.New("vault is locked")
	}
	for name, p := range d.data.Keys {
		line := name + "\t(unparseable)"
		if signer, err := ssh.ParsePrivateKey(p); err == nil {
			line = fmt.Sprintf("%s\t%s %s", name, signer.PublicKey().Type(), ssh.FingerprintSHA256(signer.PublicKey()))
		}
		r.Keys = append(r.Keys, line)
	}
	for name := range d.data.Passwords {
		r.Keys = append(r.Keys, name+"\tpassword")
	}
	sort.Strings(r.Keys)
	return nil
}
