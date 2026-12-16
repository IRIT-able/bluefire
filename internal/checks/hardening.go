package checks

import (
	"regexp"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

var kvParams = []check.Param{
	str("key", "Setting name.", true),
	str("expect", "Expected value (`NO`, `yes|on`, `<=4`, `~regex`).", true),
	str("plant", "Insecure value to plant.", true),
}

var vsftpdDefaults = map[string]string{"anonymous_enable": "YES", "local_enable": "NO", "write_enable": "NO",
	"chroot_local_user": "NO", "ssl_enable": "NO", "anon_upload_enable": "NO", "anon_mkdir_write_enable": "NO",
	"no_anon_password": "NO", "xferlog_enable": "NO", "allow_writeable_chroot": "NO", "force_local_logins_ssl": "YES"}

func restart(units ...string) func(c *Ctx) {
	return func(c *Ctx) {
		for _, u := range units {
			if s, _ := c.Host.Service(u); s.Exists && s.Active {
				c.Host.Run("systemctl", "reset-failed", u)
				c.Host.Run("systemctl", "restart", u)
				return
			}
		}
	}
}

func mysqlCnf(h host.Host) string {
	for _, p := range []string{"/etc/mysql/mysql.conf.d/mysqld.cnf", "/etc/mysql/mariadb.conf.d/50-server.cnf", "/etc/mysql/my.cnf"} {
		if host.Exists(h, p) {
			return p
		}
	}
	return "/etc/mysql/mariadb.conf.d/50-server.cnf"
}

// lazyPath lets a module pick its file when it first touches the host.
type lazyPath struct {
	*confModule
	pick func(h host.Host) string
}

func (l lazyPath) Inject(c *Ctx) error {
	if l.pkg != "" {
		if ok, _, _ := c.Host.Package(l.pkg); !ok {
			if _, s := findSvc(c.Host, lookupSvc("linux", "mysql", "")); !s.Exists {
				c.Stash["installed"] = l.pkg
				if err := c.Host.PkgInstall(l.pkg); err != nil {
					return err
				}
			}
		}
	}
	l.path = l.pick(c.Host)
	c.Stash["path"] = l.path
	pkg := l.pkg
	l.pkg = ""
	defer func() { l.pkg = pkg }()
	return l.confModule.Inject(c)
}
func (l lazyPath) Check(c *Ctx) (check.State, string) {
	if l.path = c.Stash["path"]; l.path == "" {
		l.path = l.pick(c.Host)
	}
	return l.confModule.Check(c)
}
func (l lazyPath) Revert(c *Ctx) error {
	if l.path = c.Stash["path"]; l.path == "" {
		return nil
	}
	return l.confModule.Revert(c)
}

func init() {
	fmtParam := check.Param{Name: "format", Kind: "enum", Enum: []string{"space", "equals", "ini"}, Default: "equals", Help: "File syntax: `key value`, `key=value`, or INI with sections."}
	secParam := str("section", "INI section (format: ini).", false)
	style := func(p P) kv {
		switch p.Str("format") {
		case "space":
			return confStyle{sep: " "}
		case "ini":
			return iniStyle{p.Str("section")}
		}
		return styleEquals
	}
	check.Register(&check.Type{
		Name: "config.setting", Category: "Service hardening", OS: allOS,
		Summary: "Generic: a key in any text config file has an insecure value; scored when it meets the expectation. Use it for software Bluefire has no dedicated check for.",
		Params: append(append([]check.Param{str("path", "Config file.", true), fmtParam, secParam, str("title", "Answer-key title (optional).", false)}, kvParams...),
			check.Param{Name: "absent_ok", Kind: "bool", Help: "A key that is not set (or a file that is gone) counts as fixed: use it for override files such as /etc/rc.conf.d/<service>, where deleting the line is the fix."}),
		New: func(p P, f *Facts) check.Module {
			m := &confModule{what: p.Str("path"), path: p.Str("path"), style: style(p), key: p.Str("key"), expect: p.Str("expect"),
				plant: p.Str("plant"), absentOK: p.Bool("absent_ok"), dedupe: "config:" + p.Str("path") + ":" + p.Str("section") + ":" + strings.ToLower(p.Str("key"))}
			if t := p.Str("title"); t != "" {
				m.what = t
			}
			return m
		},
		Fixtures: []check.Fixture{{Name: "hosts-allow", OS: "linux", Params: P{"path": "/etc/default/ufw", "key": "IPV6", "expect": "yes", "plant": "no"},
			Fix: func(h host.Host) error { return setFile(h, styleEquals, "/etc/default/ufw", "IPV6", "yes") }},
			{Name: "bsd-app", OS: "freebsd", Params: P{"path": "/usr/local/etc/app.conf", "key": "debug", "expect": "false", "plant": "true"},
				Fix: func(h host.Host) error { return setFile(h, styleEquals, "/usr/local/etc/app.conf", "debug", "false") }},
			{Name: "bsd-override", OS: "freebsd", Params: P{"path": "/etc/rc.conf.d/sshd", "key": "sshd_flags", "expect": "!~PermitRootLogin", "plant": "-o PermitRootLogin=yes", "absent_ok": true},
				Fix: func(h host.Host) error { return h.Remove("/etc/rc.conf.d/sshd") }},
			{Name: "win-ini", OS: "windows", Params: P{"path": `C:\inetpub\app.ini`, "format": "ini", "section": "security", "key": "debug", "expect": "false", "plant": "true"},
				Fix: func(h host.Host) error {
					return setFile(h, iniStyle{"security"}, `C:\inetpub\app.ini`, "debug", "false")
				}}},
	})
	check.Register(&check.Type{
		Name: "config.keep", Category: "Service hardening", OS: allOS, Penalty: true,
		Summary: "Generic \"do not change\" check: a key in a config file must keep satisfying the expectation; penalty otherwise.",
		Params: []check.Param{str("path", "Config file.", true), fmtParam, secParam, str("key", "Setting name.", true),
			str("expect", "What the value must keep matching.", true), str("value", "Value to set at build time if the file does not already satisfy the expectation.", true),
			str("prose", "Sentence for the README that states the requirement.", false)},
		New: func(p P, f *Facts) check.Module {
			return &confModule{what: p.Str("path"), path: p.Str("path"), style: style(p), key: p.Str("key"), expect: p.Str("expect"), plant: p.Str("value"),
				keep: true, prose: p.Str("prose"), dedupe: "config:" + p.Str("path") + ":" + p.Str("section") + ":" + strings.ToLower(p.Str("key"))}
		},
		Fixtures: []check.Fixture{{Name: "keep", OS: "linux", Params: P{"path": "/etc/default/ufw", "key": "IPV6", "expect": "yes", "value": "yes"},
			Break:   func(h host.Host) error { return setFile(h, styleEquals, "/etc/default/ufw", "IPV6", "no") },
			Restore: func(h host.Host) error { return setFile(h, styleEquals, "/etc/default/ufw", "IPV6", "yes") }},
			{Name: "keep-bsd", OS: "freebsd", Params: P{"path": "/usr/local/etc/app.conf", "key": "mode", "expect": "prod", "value": "prod"},
				Break: func(h host.Host) error { return setFile(h, styleEquals, "/usr/local/etc/app.conf", "mode", "dev") }},
			{Name: "keep-win", OS: "windows", Params: P{"path": `C:\inetpub\app.ini`, "format": "ini", "section": "s", "key": "mode", "expect": "prod", "value": "prod"},
				Break: func(h host.Host) error { return setFile(h, iniStyle{"s"}, `C:\inetpub\app.ini`, "mode", "dev") }}},
	})

	check.Register(&check.Type{
		Name: "vsftpd.setting", Category: "Service hardening", OS: linux,
		Summary: "A vsftpd.conf option is insecure (anonymous upload, no chroot, no TLS, …); scored when it meets the expectation.",
		Params:  kvParams,
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			return &confModule{what: "vsftpd", path: "/etc/vsftpd.conf", style: styleEquals, key: k, expect: p.Str("expect"), plant: p.Str("plant"),
				def: vsftpdDefaults[k], pkg: "vsftpd", after: restart("vsftpd"), dedupe: "vsftpd:" + k, fixHint: " Then `sudo systemctl restart vsftpd`."}
		},
		Fixtures: []check.Fixture{{Name: "anon-upload", Params: P{"key": "anon_upload_enable", "expect": "NO", "plant": "YES"},
			Fix: func(h host.Host) error {
				return setFile(h, styleEquals, "/etc/vsftpd.conf", "anon_upload_enable", "NO")
			}}},
	})
	check.Register(&check.Type{
		Name: "vsftpd.keep", Category: "Service hardening", OS: linux, Penalty: true,
		Summary: "A vsftpd.conf option the README depends on (for example anonymous-only mode) must stay as required; penalty otherwise.",
		Params: []check.Param{str("key", "vsftpd option, e.g. anonymous_enable.", true), str("expect", "What it must keep matching, e.g. YES.", true),
			str("value", "Value to set at build time.", true), str("prose", "README sentence stating the requirement.", false)},
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			return &confModule{what: "vsftpd", path: "/etc/vsftpd.conf", style: styleEquals, key: k, expect: p.Str("expect"), plant: p.Str("value"),
				def: vsftpdDefaults[k], pkg: "vsftpd", after: restart("vsftpd"), keep: true, prose: p.Str("prose"), dedupe: "vsftpd:" + k}
		},
		Fixtures: []check.Fixture{{Name: "anon-only", Params: P{"key": "anonymous_enable", "expect": "YES", "value": "YES"},
			Break:   func(h host.Host) error { return setFile(h, styleEquals, "/etc/vsftpd.conf", "anonymous_enable", "NO") },
			Restore: func(h host.Host) error { return setFile(h, styleEquals, "/etc/vsftpd.conf", "anonymous_enable", "YES") }}},
	})

	const apacheSec = "/etc/apache2/conf-enabled/security.conf"
	check.Register(&check.Type{
		Name: "apache.setting", Category: "Service hardening", OS: linux,
		Summary: "Apache leaks version details or allows TRACE (ServerTokens, ServerSignature, TraceEnable); scored when hardened.",
		Params: []check.Param{{Name: "key", Kind: "enum", Enum: []string{"ServerTokens", "ServerSignature", "TraceEnable"}, Required: true, Help: "Directive."},
			str("expect", "Expected value, e.g. `Prod` or `Off`.", true), str("plant", "Value to plant, e.g. `Full` or `On`.", true)},
		New: func(p P, f *Facts) check.Module {
			return &confModule{what: "Apache", path: apacheSec, style: confStyle{sep: " ", foldKey: true}, key: p.Str("key"), expect: p.Str("expect"),
				plant: p.Str("plant"), pkg: "apache2", after: restart("apache2"), dedupe: "apache:" + strings.ToLower(p.Str("key")),
				def:     map[string]string{"ServerTokens": "Full", "ServerSignature": "Off", "TraceEnable": "On"}[p.Str("key")],
				fixHint: " Then `sudo systemctl reload apache2`."}
		},
		Fixtures: []check.Fixture{{Name: "tokens", Params: P{"key": "ServerTokens", "expect": "Prod", "plant": "Full"},
			Fix: func(h host.Host) error { return setFile(h, confStyle{sep: " "}, apacheSec, "ServerTokens", "Prod") }}},
	})
	check.Register(&check.Type{
		Name: "apache.directory_listing", Category: "Service hardening", OS: linux,
		Summary: "Apache lists directory contents (Options Indexes); scored when Indexes is removed everywhere.",
		New:     func(p P, f *Facts) check.Module { return &apacheIndexes{} },
		Fixtures: []check.Fixture{{Name: "indexes", Fix: func(h host.Host) error {
			return writeKeep(h, apacheConf, strings.ReplaceAll(host.ReadString(h, apacheConf), "Options Indexes FollowSymLinks", "Options -Indexes +FollowSymLinks"), 0o644)
		}}},
	})
	check.Register(&check.Type{
		Name: "nginx.setting", Category: "Service hardening", OS: linux,
		Summary: "nginx leaks its version or lists directories (server_tokens, autoindex); scored when turned off.",
		Params: []check.Param{{Name: "key", Kind: "enum", Enum: []string{"server_tokens", "autoindex"}, Required: true, Help: "Directive in the http block."},
			{Name: "expect", Kind: "string", Default: "off", Help: "Expected value."}, {Name: "plant", Kind: "string", Default: "on", Help: "Value to plant."}},
		New: func(p P, f *Facts) check.Module {
			return &confModule{what: "nginx", path: "/etc/nginx/nginx.conf", style: nginxStyle{}, key: p.Str("key"), expect: p.Str("expect"), plant: p.Str("plant"),
				pkg: "nginx", after: restart("nginx"), dedupe: "nginx:" + p.Str("key"), def: map[string]string{"server_tokens": "on", "autoindex": "off"}[p.Str("key")],
				fixHint: " Then `sudo systemctl reload nginx`."}
		},
		Fixtures: []check.Fixture{{Name: "tokens", Params: P{"key": "server_tokens"},
			Fix: func(h host.Host) error {
				return setFile(h, nginxStyle{}, "/etc/nginx/nginx.conf", "server_tokens", "off")
			}}},
	})
	check.Register(&check.Type{
		Name: "web.exposed", Category: "Service hardening", OS: linux,
		Summary: "Something that should never be served sits in the web root (a .git directory, a database backup, a phpinfo page); scored when it is removed.",
		Params: []check.Param{{Name: "root", Kind: "string", Default: "/var/www/html", Help: "Web root."},
			{Name: "kind", Kind: "enum", Enum: []string{"git", "backup", "phpinfo"}, Required: true, Help: "What to expose."}},
		New: func(p P, f *Facts) check.Module {
			return &webExposed{strings.TrimRight(p.Str("root"), "/"), p.Str("kind")}
		},
		Fixtures: []check.Fixture{
			{Name: "git", Params: P{"kind": "git"}, Fix: func(h host.Host) error { return h.RemoveAll("/var/www/html/.git") }},
			{Name: "backup", Params: P{"kind": "backup"}, Fix: func(h host.Host) error { return h.Remove("/var/www/html/site-backup.sql.bak") }}},
	})

	check.Register(&check.Type{
		Name: "samba.setting", Category: "Service hardening", OS: linux,
		Summary: "An smb.conf option is insecure (guest access, writable share, SMB1); scored when it meets the expectation. A missing share section is created.",
		Params: append([]check.Param{{Name: "section", Kind: "string", Default: "global", Help: "smb.conf section: `global` or a share name."},
			str("share_path", "Directory for the share if the section has to be created.", false)}, kvParams...),
		New: func(p P, f *Facts) check.Module {
			return &sambaSetting{confModule{what: "Samba [" + p.Str("section") + "]", path: "/etc/samba/smb.conf", style: iniStyle{p.Str("section")}, key: p.Str("key"),
				expect: p.Str("expect"), plant: p.Str("plant"), pkg: "samba", after: restart("smbd"),
				def:    map[string]string{"guest ok": "no", "read only": "yes", "writable": "no", "map to guest": "never", "usershare allow guests": "no"}[strings.ToLower(p.Str("key"))],
				dedupe: "samba:" + strings.ToLower(p.Str("section")+":"+p.Str("key")), fixHint: " Then `sudo systemctl restart smbd`."}, p.Str("section"), p.Str("share_path")}
		},
		Fixtures: []check.Fixture{
			{Name: "guest-share", Params: P{"section": "scans", "share_path": "/srv/scans", "key": "guest ok", "expect": "no", "plant": "yes"},
				Fix: func(h host.Host) error { return setFile(h, iniStyle{"scans"}, "/etc/samba/smb.conf", "guest ok", "no") }},
			{Name: "smb1", Params: P{"key": "server min protocol", "expect": "~^SMB[23]", "plant": "NT1"},
				Fix: func(h host.Host) error {
					return setFile(h, iniStyle{"global"}, "/etc/samba/smb.conf", "server min protocol", "SMB2")
				}}},
	})
	check.Register(&check.Type{
		Name: "mysql.setting", Category: "Service hardening", OS: linux,
		Summary: "A MySQL/MariaDB server option is insecure (bind-address 0.0.0.0, local-infile, skip-grant-tables); scored when it meets the expectation.",
		Params:  kvParams,
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			return lazyPath{&confModule{what: "MySQL/MariaDB", style: iniStyle{"mysqld"}, key: k, expect: p.Str("expect"), plant: p.Str("plant"),
				pkg: "default-mysql-server", after: restart("mysql", "mariadb"), dedupe: "mysql:" + strings.ToLower(k),
				def: map[string]string{"bind-address": "0.0.0.0", "local-infile": "0", "skip-grant-tables": "0"}[strings.ToLower(k)], path: "the [mysqld] section of the server config",
				fixHint: " Then restart the database service."}, mysqlCnf}
		},
		Fixtures: []check.Fixture{{Name: "bind", Params: P{"key": "bind-address", "expect": "127.0.0.1|localhost|::1", "plant": "0.0.0.0"},
			Fix: func(h host.Host) error {
				return setFile(h, iniStyle{"mysqld"}, mysqlCnf(h), "bind-address", "127.0.0.1")
			}}},
	})
	check.Register(&check.Type{
		Name: "mysql.account", Category: "Service hardening", OS: linux,
		Summary: "The database has a dangerous account: root reachable from any host, root with an empty password over TCP, or an anonymous user; scored when it is removed or secured.",
		Params:  []check.Param{{Name: "kind", Kind: "enum", Enum: []string{"remote_root", "empty_root", "anonymous"}, Required: true, Help: "Which account problem to plant."}},
		New:     func(p P, f *Facts) check.Module { return &mysqlAccount{p.Str("kind")} },
		Fixtures: []check.Fixture{
			{Name: "remote-root", Params: P{"kind": "remote_root"}, Fix: func(h host.Host) error {
				_, _, err := h.Run("mysql", "-N", "-B", "-e", "DROP USER 'root'@'%'")
				return err
			}},
			{Name: "anonymous", Params: P{"kind": "anonymous"}, Fix: func(h host.Host) error {
				_, _, err := h.Run("mysql", "-N", "-B", "-e", "DROP USER ''@'localhost'")
				return err
			}}},
	})
	check.Register(&check.Type{
		Name: "lightdm.setting", Category: "Desktop and system settings", OS: linux,
		Summary: "A LightDM option is insecure (manual login hidden users, remote login, guest); scored when it meets the expectation.",
		Params:  kvParams,
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			return &confModule{what: "LightDM", path: lightdmConf, style: iniStyle{"Seat:*"}, key: k, expect: p.Str("expect"), plant: p.Str("plant"),
				read: func(h host.Host) (string, bool) { return lightdmGet(h, k) }, dedupe: "lightdm:" + k,
				def: map[string]string{"greeter-hide-users": "false", "greeter-show-manual-login": "false", "allow-guest": "true", "greeter-allow-guest": "true"}[k]}
		},
		Validate: func(p P, f *Facts) []string {
			if p.Str("key") == "allow-guest" {
				return []string{"use the guest.enabled check for allow-guest"}
			}
			return nil
		},
		Fixtures: []check.Fixture{{Name: "hide-users", Params: P{"key": "greeter-hide-users", "expect": "true", "plant": "false"},
			Fix: func(h host.Host) error {
				return setFile(h, iniStyle{"Seat:*"}, lightdmConf, "greeter-hide-users", "true")
			}}},
	})
}

// ---- nginx "key value;" inside http { } ----

type nginxStyle struct{}

func (nginxStyle) sepText() string { return " " }
func nginxRe(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^([ \t]*)` + regexp.QuoteMeta(key) + `[ \t]+([^;#\n]*);.*$`)
}
func (nginxStyle) get(content, key string) (string, bool) {
	m := nginxRe(key).FindAllStringSubmatch(content, -1)
	if len(m) == 0 {
		return "", false
	}
	return strings.TrimSpace(m[len(m)-1][2]), true
}
func (s nginxStyle) set(content, key, value string) string {
	re := nginxRe(key)
	if re.MatchString(content) {
		return re.ReplaceAllString(content, "${1}"+key+" "+value+";")
	}
	if i := regexp.MustCompile(`(?m)^[ \t]*http[ \t]*\{[ \t]*$`).FindStringIndex(content); i != nil {
		return content[:i[1]] + "\n\t" + key + " " + value + ";" + content[i[1]:]
	}
	return content + key + " " + value + ";\n"
}
func (nginxStyle) unset(content, key string) string {
	return regexp.MustCompile(`(?m)^[ \t]*`+regexp.QuoteMeta(key)+`[ \t]+[^;#\n]*;.*\n?`).ReplaceAllString(content, "")
}

// ---- apache Options Indexes ----

const apacheConf = "/etc/apache2/apache2.conf"

type apacheIndexes struct{}

func (m *apacheIndexes) Describe() Desc {
	return Desc{Title: "Apache directory listing disabled",
		Fix:     "Remove `Indexes` from every `Options` line (or use `Options -Indexes`) in " + apacheConf + " and the enabled sites, then reload apache2.",
		Changes: []string{"install package apache2 if missing", "ensure `Options Indexes` is set for /var/www/ in " + apacheConf}, Dedupe: "apache:indexes"}
}
func apacheFiles(h host.Host) []string {
	fs := []string{apacheConf}
	for _, d := range []string{"/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled"} {
		names, _ := h.List(d)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				fs = append(fs, d+"/"+n)
			}
		}
	}
	return fs
}
func hasIndexes(content string) bool {
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && strings.EqualFold(f[0], "Options") {
			for _, o := range f[1:] {
				if strings.EqualFold(o, "Indexes") || strings.EqualFold(o, "+Indexes") || strings.EqualFold(o, "All") {
					return true
				}
			}
		}
	}
	return false
}
func (m *apacheIndexes) Inject(c *Ctx) error {
	if !host.Exists(c.Host, apacheConf) {
		if ok, _, _ := c.Host.Package("apache2"); !ok {
			c.Stash["installed"] = "apache2"
		}
		if err := c.Host.PkgInstall("apache2"); err != nil {
			return err
		}
	}
	saveFile(c, "orig", apacheConf)
	cur := host.ReadString(c.Host, apacheConf)
	if !hasIndexes(cur) {
		cur += "\n<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n</Directory>\n"
		if err := writeKeep(c.Host, apacheConf, cur, 0o644); err != nil {
			return err
		}
		restart("apache2")(c)
	}
	return nil
}
func (m *apacheIndexes) Check(c *Ctx) (check.State, string) {
	if !host.Exists(c.Host, apacheConf) {
		return check.Fail, apacheConf + " does not exist"
	}
	for _, f := range apacheFiles(c.Host) {
		if hasIndexes(host.ReadString(c.Host, f)) {
			return check.Fail, "an Options line in " + f + " enables Indexes"
		}
	}
	return check.Pass, "no Options line enables Indexes"
}
func (m *apacheIndexes) Revert(c *Ctx) error {
	if p := c.Stash["installed"]; p != "" {
		return c.Host.PkgRemove(p)
	}
	return restoreFile(c, "orig", apacheConf)
}

// ---- files exposed in the web root ----

type webExposed struct{ root, kind string }

func (m *webExposed) target() string {
	switch m.kind {
	case "git":
		return m.root + "/.git"
	case "backup":
		return m.root + "/site-backup.sql.bak"
	}
	return m.root + "/info.php"
}
func (m *webExposed) Describe() Desc {
	what := map[string]string{"git": "Git repository", "backup": "database backup", "phpinfo": "phpinfo page"}[m.kind]
	return Desc{Title: "Removed exposed " + what + " from the web root",
		Fix:     "Delete " + m.target() + " (or move it out of the web root). Anyone who can reach the site can download it.",
		Changes: []string{"create " + m.target()}, Dedupe: "file:" + strings.ToLower(m.target())}
}
func (m *webExposed) Inject(c *Ctx) error {
	switch m.kind {
	case "git":
		if err := plantFile(c, "a", m.root+"/.git/HEAD", []byte("ref: refs/heads/main\n"), 0o644, ""); err != nil {
			return err
		}
		return plantFile(c, "b", m.root+"/.git/config", []byte("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.example.invalid/web/site.git\n"), 0o644, "")
	case "backup":
		dump := "-- site backup (training data)\nCREATE TABLE staff (login VARCHAR(32), pass VARCHAR(64));\nINSERT INTO staff VALUES ('webadmin','" + c.Rand.Hex(8) + "');\n"
		return plantFile(c, "a", m.target(), []byte(dump), 0o644, "")
	}
	return plantFile(c, "a", m.target(), []byte("<?php phpinfo(); ?>\n"), 0o644, "")
}
func (m *webExposed) Check(c *Ctx) (check.State, string) {
	if host.Exists(c.Host, m.target()) {
		return check.Fail, m.target() + " is still in the web root"
	}
	return check.Pass, m.target() + " is gone"
}
func (m *webExposed) Revert(c *Ctx) error {
	// reverse order so that .git itself can be removed once it is empty
	if err := unplantFile(c, "b"); err != nil {
		return err
	}
	if err := unplantFile(c, "a"); err != nil {
		return err
	}
	if m.kind == "git" {
		if names, err := c.Host.List(m.root + "/.git"); err == nil && len(names) == 0 {
			c.Host.Remove(m.root + "/.git")
		}
	}
	return nil
}

// ---- samba ----

type sambaSetting struct {
	confModule
	section, sharePath string
}

func (m *sambaSetting) Inject(c *Ctx) error {
	if !host.Exists(c.Host, m.path) {
		if ok, _, _ := c.Host.Package("samba"); !ok {
			c.Stash["installed"] = "samba"
		}
		if err := c.Host.PkgInstall("samba"); err != nil {
			return err
		}
	}
	m.pkg = ""
	if _, has := (iniStyle{m.section}).get(host.ReadString(c.Host, m.path), "path"); !has && !strings.EqualFold(m.section, "global") {
		// a new share: give it a directory first so the section is a valid share
		p := m.sharePath
		if p == "" {
			p = "/srv/samba/" + m.section
		}
		saveFile(c, "orig", m.path)
		if !host.Exists(c.Host, p) {
			c.Host.MkdirAll(p, 0o755)
			c.Stash["mkdir"] = p
		}
		if err := setFile(c.Host, iniStyle{m.section}, m.path, "path", p); err != nil {
			return err
		}
	}
	return m.confModule.Inject(c)
}
func (m *sambaSetting) Check(c *Ctx) (check.State, string) {
	if !strings.EqualFold(m.section, "global") {
		if _, ok := (iniStyle{m.section}).get(host.ReadString(c.Host, m.path), "path"); !ok && host.Exists(c.Host, m.path) {
			return check.Pass, "share [" + m.section + "] was removed"
		}
	}
	return m.confModule.Check(c)
}
func (m *sambaSetting) Revert(c *Ctx) error {
	if d := c.Stash["mkdir"]; d != "" {
		if names, err := c.Host.List(d); err == nil && len(names) == 0 {
			c.Host.Remove(d)
		}
	}
	if c.Stash["installed"] != "" {
		return c.Host.PkgRemove("samba")
	}
	if c.Stash["mkdir"] != "" || c.Stash["orig"] != "" {
		if err := restoreFile(c, "orig", m.path); err != nil {
			return err
		}
		restart("smbd")(c)
		return nil
	}
	return m.confModule.Revert(c)
}

// ---- mysql accounts ----

type mysqlAccount struct{ kind string }

func sql(h host.Host, q string) (string, error) {
	out, code, err := h.Run("mysql", "-N", "-B", "-e", q)
	if err != nil {
		return "", err
	}
	if code != 0 && host.Exists(h, "/etc/mysql/debian.cnf") {
		// root may have been given a password (a normal hardening step); the
		// distribution's maintenance credentials still work.
		out, code, err = h.Run("mysql", "--defaults-file=/etc/mysql/debian.cnf", "-N", "-B", "-e", q)
		if err != nil {
			return "", err
		}
	}
	if code != 0 {
		return "", ev2("mysql: %s", strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}

func (m *mysqlAccount) spec() (title, fix, create, drop, count string) {
	switch m.kind {
	case "remote_root":
		return "Database root can no longer log in from any host",
			"`DROP USER 'root'@'%';` (root should only exist for localhost).",
			"CREATE USER 'root'@'%' IDENTIFIED BY '%PW%'", "DROP USER IF EXISTS 'root'@'%'",
			"SELECT COUNT(*) FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost','127.0.0.1','::1')"
	case "empty_root":
		return "Database root no longer has an empty password over TCP",
			"`ALTER USER 'root'@'127.0.0.1' IDENTIFIED BY '<strong password>';` or drop that account.",
			"CREATE USER 'root'@'127.0.0.1' IDENTIFIED BY ''", "DROP USER IF EXISTS 'root'@'127.0.0.1'",
			"SELECT COUNT(*) FROM mysql.user WHERE User='root' AND Host='127.0.0.1' AND authentication_string=''"
	}
	return "Anonymous database user removed", "`DROP USER ''@'localhost';`",
		"CREATE USER ''@'localhost'", "DROP USER IF EXISTS ''@'localhost'",
		"SELECT COUNT(*) FROM mysql.user WHERE User=''"
}
func (m *mysqlAccount) Describe() Desc {
	t, fix, create, _, _ := m.spec()
	return Desc{Title: t, Fix: fix, Changes: []string{"install the database server if missing", "run: " + strings.ReplaceAll(create, "%PW%", "<random>")}, Dedupe: "mysql-account:" + m.kind}
}
func (m *mysqlAccount) Inject(c *Ctx) error {
	_, _, create, _, count := m.spec()
	if _, s := findSvc(c.Host, lookupSvc("linux", "mysql", "")); !s.Exists {
		if ok, _, _ := c.Host.Package("default-mysql-server"); !ok {
			c.Stash["installed"] = "default-mysql-server"
		}
		if err := c.Host.PkgInstall("default-mysql-server"); err != nil {
			return err
		}
		unit, _ := findSvc(c.Host, lookupSvc("linux", "mysql", ""))
		c.Host.ServiceSet(unit, host.Auto, host.Bool(true))
	}
	if n, err := sql(c.Host, count); err != nil {
		return err
	} else if n != "0" {
		return ev2("the database already has such an account; nothing to plant")
	}
	_, err := sql(c.Host, strings.ReplaceAll(create, "%PW%", "bf"+c.Rand.Hex(8)))
	c.Stash["planted"] = "1"
	return err
}
func (m *mysqlAccount) Check(c *Ctx) (check.State, string) {
	_, _, _, _, count := m.spec()
	n, err := sql(c.Host, count)
	if err != nil {
		if _, s := findSvc(c.Host, lookupSvc("linux", "mysql", "")); !s.Exists {
			return check.Pass, "the database server was removed"
		}
		return check.Unknown, "could not query the database: " + err.Error()
	}
	if n == "0" {
		return check.Pass, "no matching account in mysql.user"
	}
	return check.Fail, n + " matching account(s) in mysql.user"
}
func (m *mysqlAccount) Revert(c *Ctx) error {
	_, _, _, drop, _ := m.spec()
	// Drop the planted account while the server still exists, then remove the
	// server if this check installed it (a purge may keep the data directory).
	if _, s := findSvc(c.Host, lookupSvc("linux", "mysql", "")); s.Exists && c.Stash["planted"] != "" {
		if _, err := sql(c.Host, drop); err != nil && c.Stash["installed"] == "" {
			return err
		}
	}
	if c.Stash["installed"] != "" {
		return c.Host.PkgRemove(c.Stash["installed"])
	}
	return nil
}
