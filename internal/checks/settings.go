package checks

import (
	"fmt"
	"sort"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

func ev2(format string, a ...any) error { return fmt.Errorf(format, a...) }

// setFile is the competitor-side helper used by fixtures: set key in a file.
func setFile(h host.Host, s kv, path, key, value string) error {
	return writeKeep(h, path, s.set(host.ReadString(h, path), key, value), 0o644)
}

// confModule scores one key in one config file. With keep set it is the
// penalty form: the key must keep satisfying the expectation.
type confModule struct {
	what   string // "SSH daemon", "login.defs"
	path   string
	style  kv
	key    string
	expect string
	plant  string                           // scored: the bad value to plant; keep: a good value to ensure
	def    string                           // value in effect when the key is absent
	read   func(h host.Host) (string, bool) // optional override of the effective-value reader
	after  func(c *Ctx)                     // optional hook after writing (reload a daemon)
	pkg    string                           // package to install first if the file is missing
	keep   bool
	// optional: the file may be absent (a drop-in); the default then applies.
	// absentOK: a key that is set nowhere counts as fixed.
	optional, absentOK bool
	dedupe             string
	fixHint            string
	prose              string
}

func (m *confModule) effective(h host.Host) (string, bool) {
	if m.read != nil {
		return m.read(h)
	}
	return m.style.get(host.ReadString(h, m.path), m.key)
}

// key identifies the setting by file, section and key, so that a dedicated
// check and a generic config check on the same line can never both score.
func (m *confModule) dedupeKey() string {
	if !strings.HasPrefix(m.path, "/") && !strings.Contains(m.path, `:\`) {
		return m.dedupe
	}
	section := ""
	if ini, ok := m.style.(iniStyle); ok {
		section = strings.ToLower(ini.section)
	}
	return "conf:" + strings.ToLower(m.path) + ":" + section + ":" + strings.ToLower(m.key)
}

func (m *confModule) Describe() Desc {
	var pre []string
	if m.pkg != "" {
		pre = []string{"install package " + m.pkg + " if missing"}
	}
	if m.keep {
		return Desc{Title: ev("%s: %s no longer %s", m.what, m.key, expectText(m.expect)),
			Fix:     ev("The README requires %s to stay %s in %s. Put it back.%s", m.key, expectText(m.expect), m.path, m.fixHint),
			Changes: append(pre, ev("ensure %s is %q in %s", m.key, m.plant, m.path)), Dedupe: m.dedupeKey(), Prose: m.prose}
	}
	return Desc{Title: ev("%s: %s set to %s", m.what, m.key, expectText(m.expect)),
		Fix:     ev("In %s set `%s%s<value>` so that the value is %s.%s", m.path, m.key, m.style.sepText(), expectText(m.expect), m.fixHint),
		Changes: append(pre, ev("set %s to %q in %s", m.key, m.plant, m.path)), Dedupe: m.dedupeKey(), Prose: m.prose}
}

func (m *confModule) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) != m.keep {
		if m.keep {
			return ev2("value %q does not satisfy the expectation %q", m.plant, m.expect)
		}
		return ev2("planted value %q already satisfies the expectation %q", m.plant, m.expect)
	}
	if m.pkg != "" && !host.Exists(c.Host, m.path) {
		if ok, _, _ := c.Host.Package(m.pkg); !ok {
			c.Stash["installed"] = m.pkg
		}
		if err := c.Host.PkgInstall(m.pkg); err != nil {
			return err
		}
	}
	if m.keep {
		if v, ok := m.effective(c.Host); (ok && matches(m.expect, v)) || (!ok && m.def != "" && matches(m.expect, m.def)) {
			return nil // already good; nothing to change
		}
	}
	if err := plantConf(c, m.style, m.path, m.key, m.plant); err != nil {
		return err
	}
	if m.after != nil {
		m.after(c)
	}
	return nil
}

func (m *confModule) Check(c *Ctx) (check.State, string) {
	v, ok := m.effective(c.Host)
	if !ok {
		if m.absentOK {
			return check.Pass, ev("%s is not set in %s", m.key, m.path)
		}
		if !m.optional && !host.Exists(c.Host, m.path) {
			return check.Fail, ev("%s does not exist", m.path)
		}
		if m.def == "" {
			return check.Fail, ev("%s is not set in %s", m.key, m.path)
		}
		v = m.def
	}
	if matches(m.expect, v) {
		return check.Pass, ev("%s is %q", m.key, v)
	}
	return check.Fail, ev("%s is %q, expected %s", m.key, v, expectText(m.expect))
}

func (m *confModule) Revert(c *Ctx) error {
	if p := c.Stash["installed"]; p != "" {
		return c.Host.PkgRemove(p)
	}
	if err := revertConf(c, m.style, m.path, m.key); err != nil {
		return err
	}
	if m.after != nil && c.Stash["orig"] != "" {
		m.after(c)
	}
	return nil
}

// ---- sshd ----

const sshdConfig = "/etc/ssh/sshd_config"

var sshDefaults = map[string]string{
	"permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "x11forwarding": "no",
	"maxauthtries": "6", "logingracetime": "120", "protocol": "2", "passwordauthentication": "yes",
	"ignorerhosts": "yes", "hostbasedauthentication": "no", "permituserenvironment": "no",
	"allowtcpforwarding": "yes", "usepam": "no", "clientaliveinterval": "0", "loglevel": "INFO",
}

// FreeBSD builds OpenSSH with different defaults.
var sshDefaultsBSD = map[string]string{"permitrootlogin": "no", "usepam": "yes", "passwordauthentication": "no", "kbdinteractiveauthentication": "yes"}

func sshHint(os string) string {
	if os == "freebsd" {
		return " Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo service sshd restart`."
	}
	return " Check /etc/ssh/sshd_config.d/ for overriding files, then `sudo systemctl restart ssh`."
}

func sshDefault(os, key string) string {
	k := strings.ToLower(key)
	if v, ok := sshDefaultsBSD[k]; ok && os == "freebsd" {
		return v
	}
	return sshDefaults[k]
}

// sshEffective reads sshd's global section, following Include lines the way
// sshd does (first occurrence of a keyword wins).
func sshEffective(h host.Host, key string) (string, bool) {
	var visit func(path string, depth int) (string, bool)
	visit = func(path string, depth int) (string, bool) {
		for _, line := range strings.Split(host.ReadString(h, path), "\n") {
			k, v, ok := splitKV(line)
			if !ok {
				continue
			}
			lk := strings.ToLower(k)
			if lk == "match" {
				break
			}
			if lk == "include" && depth < 4 {
				for _, pat := range strings.Fields(v) {
					if !strings.HasPrefix(pat, "/") {
						pat = "/etc/ssh/" + pat
					}
					for _, f := range globOne(h, pat) {
						if val, ok := visit(f, depth+1); ok {
							return val, true
						}
					}
				}
				continue
			}
			if lk == strings.ToLower(key) {
				return v, true
			}
		}
		return "", false
	}
	return visit(sshdConfig, 0)
}

// globOne expands a pattern with a wildcard only in the last path element.
func globOne(h host.Host, pattern string) []string {
	i := strings.LastIndex(pattern, "/")
	dir, pat := pattern[:i], pattern[i+1:]
	if !strings.ContainsAny(pat, "*?") {
		return []string{pattern}
	}
	names, _ := h.List(dir)
	var out []string
	for _, n := range names {
		if globMatch(pat, n) {
			out = append(out, dir+"/"+n)
		}
	}
	sort.Strings(out)
	return out
}

func globMatch(pat, name string) bool {
	if pat == "" {
		return name == ""
	}
	switch pat[0] {
	case '*':
		for i := 0; i <= len(name); i++ {
			if globMatch(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	case '?':
		return name != "" && globMatch(pat[1:], name[1:])
	}
	return name != "" && pat[0] == name[0] && globMatch(pat[1:], name[1:])
}

func reloadSSH(c *Ctx) {
	if c.Host.OS() == "freebsd" {
		if s, _ := c.Host.Service("sshd"); s.Exists && s.Active {
			c.Host.Run("service", "sshd", "reload")
		}
		return
	}
	for _, u := range []string{"ssh", "sshd"} {
		if s, _ := c.Host.Service(u); s.Exists && s.Active {
			c.Host.Run("systemctl", "reload-or-restart", u)
			return
		}
	}
}

func init() {
	check.Register(&check.Type{
		Name: "ssh.setting", Category: "Service hardening", OS: unix,
		Summary: "An sshd_config keyword has an insecure value; scored when the effective value meets the expectation.",
		Params: []check.Param{
			str("key", "sshd_config keyword, e.g. PermitRootLogin.", true),
			str("expect", "Expected value: exact (`no`), alternatives (`no|prohibit-password`), or comparison (`<=4`).", true),
			str("plant", "Insecure value to plant, e.g. `yes`.", true),
			str("file", "Plant it in this file instead of sshd_config: a drop-in that sshd_config includes, e.g. /etc/ssh/sshd_config.d/10-vendor.conf (it is read before sshd_config's own lines, so its value wins).", false),
		},
		Validate: func(p P, f *Facts) []string {
			if matches(p.Str("expect"), p.Str("plant")) {
				return []string{"plant value already satisfies expect"}
			}
			if fl := p.Str("file"); fl != "" && (!strings.HasPrefix(fl, "/etc/ssh/") || fl == sshdConfig) {
				return []string{"file must be a drop-in under /etc/ssh/ other than sshd_config"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			m := &confModule{what: "SSH daemon", path: sshdConfig, style: styleSSH, key: k,
				expect: p.Str("expect"), plant: p.Str("plant"), def: sshDefault(f.OS, k),
				read:  func(h host.Host) (string, bool) { return sshEffective(h, k) },
				after: reloadSSH, dedupe: "sshd:" + strings.ToLower(k),
				fixHint: sshHint(f.OS)}
			if fl := p.Str("file"); fl != "" {
				m.path, m.optional = fl, true
				m.fixHint = " sshd reads " + fl + " through an Include line before the rest of sshd_config, and the first value it sees wins: fix it there (or delete that file)." + m.fixHint
				return &sshDropIn{m}
			}
			return m
		},
		Fixtures: []check.Fixture{
			{Name: "root-login", Params: P{"key": "PermitRootLogin", "expect": "no", "plant": "yes"},
				Fix: func(h host.Host) error { return setFile(h, styleSSH, sshdConfig, "PermitRootLogin", "no") }},
			{Name: "max-auth", Params: P{"key": "MaxAuthTries", "expect": "<=4", "plant": "12"},
				Fix: func(h host.Host) error { return setFile(h, styleSSH, sshdConfig, "MaxAuthTries", "3") }},
			{Name: "drop-in", OS: "linux", Params: P{"key": "PermitUserEnvironment", "expect": "no", "plant": "yes", "file": "/etc/ssh/sshd_config.d/10-vendor.conf"},
				Fix: func(h host.Host) error { return h.Remove("/etc/ssh/sshd_config.d/10-vendor.conf") }},
			{Name: "drop-in-edit", OS: "linux", Params: P{"key": "X11Forwarding", "expect": "no", "plant": "yes", "file": "/etc/ssh/sshd_config.d/10-vendor.conf"},
				Fix: func(h host.Host) error {
					return setFile(h, styleSSH, "/etc/ssh/sshd_config.d/10-vendor.conf", "X11Forwarding", "no")
				}},
		},
	})

	check.Register(&check.Type{
		Name: "policy.login_defs", Category: "Password policy", OS: linux,
		Summary: "A password-aging value in /etc/login.defs is weak; scored when it meets the expectation.",
		Params: []check.Param{
			{Name: "key", Kind: "enum", Enum: []string{"PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_WARN_AGE", "PASS_MIN_LEN", "LOGIN_RETRIES", "ENCRYPT_METHOD", "UMASK"}, Required: true, Help: "login.defs key."},
			str("expect", "Expected value, e.g. `<=90`.", true),
			str("plant", "Weak value to plant, e.g. `99999`.", true),
		},
		New: func(p P, f *Facts) check.Module {
			return &confModule{what: "login.defs", path: "/etc/login.defs", style: styleSpace, key: p.Str("key"),
				expect: p.Str("expect"), plant: p.Str("plant"), dedupe: "login.defs:" + p.Str("key")}
		},
		Fixtures: []check.Fixture{{Name: "max-days", Params: P{"key": "PASS_MAX_DAYS", "expect": "<=90", "plant": "99999"},
			Fix: func(h host.Host) error { return setFile(h, styleSpace, "/etc/login.defs", "PASS_MAX_DAYS", "60") }}},
	})

	check.Register(&check.Type{
		Name: "sysctl.setting", Category: "Kernel and network", OS: unix,
		Summary: "A kernel parameter is insecure; scored when the configured (and, where readable, the running) value meets the expectation.",
		Params: []check.Param{
			str("key", "sysctl key, e.g. net.ipv4.tcp_syncookies (FreeBSD: security.bsd.see_other_uids).", true),
			str("expect", "Expected value, e.g. `1`.", true),
			str("plant", "Insecure value to plant, e.g. `0`.", true),
			str("file", "Linux: plant it in this sysctl.d file instead of /etc/sysctl.conf, e.g. /usr/lib/sysctl.d/60-tuning.conf (files apply in name order, so a late name wins).", false),
		},
		Validate: func(p P, f *Facts) []string {
			if fl := p.Str("file"); fl != "" {
				if f.OS != "linux" {
					return []string{"file is only for Linux (FreeBSD reads /etc/sysctl.conf and sysctl.conf.local only)"}
				}
				if !strings.HasSuffix(fl, ".conf") || !(strings.HasPrefix(fl, "/etc/sysctl.d/") || strings.HasPrefix(fl, "/usr/lib/sysctl.d/") || strings.HasPrefix(fl, "/run/sysctl.d/")) {
					return []string{"file must be a .conf file in /etc/sysctl.d, /usr/lib/sysctl.d or /run/sysctl.d"}
				}
			}
			if f.RoutesTraffic && (strings.HasSuffix(p.Str("key"), ".ip_forward") || strings.HasSuffix(p.Str("key"), ".forwarding")) && matches(p.Str("expect"), "0") {
				return []string{"routes_traffic is true (the README says this machine forwards packets), so ip_forward=0 must not be scored"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &sysctlCheck{key: p.Str("key"), expect: p.Str("expect"), plant: p.Str("plant"), bsd: f.OS == "freebsd", file: p.Str("file")}
		},
		Fixtures: []check.Fixture{{Name: "syncookies", OS: "linux", Params: P{"key": "net.ipv4.tcp_syncookies", "expect": "1", "plant": "0"},
			Fix: func(h host.Host) error {
				h.PolicySet("sysctl", "net.ipv4.tcp_syncookies", "1")
				return setFile(h, styleSysctl, "/etc/sysctl.conf", "net.ipv4.tcp_syncookies", "1")
			}},
			{Name: "see-other-uids", OS: "freebsd", Params: P{"key": "security.bsd.see_other_uids", "expect": "0", "plant": "1"},
				Fix: func(h host.Host) error {
					h.PolicySet("sysctl", "security.bsd.see_other_uids", "0")
					return setFile(h, styleEquals, "/etc/sysctl.conf", "security.bsd.see_other_uids", "0")
				}},
			{Name: "blackhole", OS: "freebsd", KeepsFix: true, Params: P{"key": "net.inet.tcp.blackhole", "expect": ">=1", "plant": "0"},
				Fix: func(h host.Host) error {
					h.PolicySet("sysctl", "net.inet.tcp.blackhole", "2")
					return setFile(h, styleEquals, "/etc/sysctl.conf.local", "net.inet.tcp.blackhole", "2")
				}},
			{Name: "drop-in", OS: "linux", Params: P{"key": "kernel.kptr_restrict", "expect": ">=1", "plant": "0", "file": "/usr/lib/sysctl.d/60-tuning.conf"},
				Setup: func(h host.Host) error { return h.PolicySet("sysctl", "kernel.kptr_restrict", "1") },
				Fix: func(h host.Host) error {
					h.PolicySet("sysctl", "kernel.kptr_restrict", "2")
					return h.Remove("/usr/lib/sysctl.d/60-tuning.conf")
				}}},
	})
}

type sysctlCheck struct {
	key, expect, plant string
	bsd                bool   // FreeBSD: key=value lines (rc.d/sysctl splits on blanks), no sysctl.d
	file               string // Linux: plant in this sysctl.d file instead of sysctl.conf
}

func (m *sysctlCheck) plantPath() string {
	if m.file != "" {
		return m.file
	}
	return sysctlConf
}

// style is how the configuration files are written: FreeBSD's rc.d/sysctl
// reads `key=value` and would misread `key = value`.
func (m *sysctlCheck) style() confStyle {
	if m.bsd {
		return styleEquals
	}
	return styleSysctl
}

const sysctlConf = "/etc/sysctl.conf"

func (m *sysctlCheck) Describe() Desc {
	if m.bsd {
		return Desc{Title: ev("Kernel parameter %s set to %s", m.key, expectText(m.expect)),
			Fix:     ev("Set `%s=<value>` (%s) in /etc/sysctl.conf (or /etc/sysctl.conf.local), then apply it now with `sudo sysctl %s=<value>`.", m.key, expectText(m.expect), m.key),
			Changes: []string{ev("set %s=%s in %s and in the running kernel", m.key, m.plant, sysctlConf)}, Dedupe: "sysctl:" + m.key}
	}
	return Desc{Title: ev("Kernel parameter %s set to %s", m.key, expectText(m.expect)),
		Fix:     ev("Set `%s = <value>` (%s) in /etc/sysctl.conf or a file in /etc/sysctl.d/, then run `sudo sysctl --system`.", m.key, expectText(m.expect)),
		Changes: []string{ev("set %s = %s in %s and in the running kernel", m.key, m.plant, m.plantPath())}, Dedupe: "sysctl:" + m.key}
}

// configured returns the value the sysctl configuration files will apply at
// boot (later files and later lines win), if any file sets the key.
func (m *sysctlCheck) configured(h host.Host) (string, bool) {
	if m.bsd {
		// rc.d/sysctl reads sysctl.conf, then sysctl.conf.local
		val, found := "", false
		for _, f := range []string{sysctlConf, sysctlConf + ".local"} {
			if v, ok := styleEquals.get(host.ReadString(h, f), m.key); ok {
				val, found = v, true
			}
		}
		return val, found
	}
	files := []string{}
	for _, d := range []string{"/usr/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d"} {
		names, _ := h.List(d)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				files = append(files, d+"/"+n)
			}
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return base(files[i]) < base(files[j]) })
	files = append(files, sysctlConf)
	val, found := "", false
	for _, f := range files {
		if v, ok := styleSysctl.get(host.ReadString(h, f), m.key); ok {
			val, found = v, true
		}
	}
	return val, found
}

func base(p string) string { return p[strings.LastIndex(p, "/")+1:] }

func (m *sysctlCheck) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) {
		return ev2("planted value %q already satisfies the expectation", m.plant)
	}
	if cur, err := c.Host.PolicyGet("sysctl", m.key); err == nil {
		if c.Host.PolicySet("sysctl", m.key, m.plant) == nil {
			c.Stash["runtime"] = cur
		}
	}
	if err := plantConf(c, m.style(), m.plantPath(), m.key, m.plant); err != nil {
		return err
	}
	if v, ok := m.configured(c.Host); !ok || v != m.plant {
		m.Revert(c)
		return ev2("%s = %s in %s is overridden by a later sysctl file (%q)", m.key, m.plant, m.plantPath(), v)
	}
	return nil
}

func (m *sysctlCheck) Check(c *Ctx) (check.State, string) {
	cfg, haveCfg := m.configured(c.Host)
	run, err := c.Host.PolicyGet("sysctl", m.key)
	_, runtimeWritable := c.Stash["runtime"]
	if haveCfg && !matches(m.expect, cfg) {
		return check.Fail, ev("configuration files set %s = %s, expected %s", m.key, cfg, expectText(m.expect))
	}
	if err == nil && runtimeWritable && !matches(m.expect, run) {
		hint := "run `sysctl --system`"
		if m.bsd {
			hint = "run `sysctl " + m.key + "=<value>`"
		}
		return check.Fail, ev("running kernel has %s = %s, expected %s (%s)", m.key, run, expectText(m.expect), hint)
	}
	if !haveCfg && (err != nil || !matches(m.expect, run)) {
		return check.Fail, ev("%s is not configured and the running value is %q", m.key, run)
	}
	return check.Pass, ev("%s: configured=%q running=%q", m.key, cfg, run)
}

func (m *sysctlCheck) Revert(c *Ctx) error {
	if v, ok := c.Stash["runtime"]; ok {
		c.Host.PolicySet("sysctl", m.key, v)
	}
	return revertConf(c, m.style(), m.plantPath(), m.key)
}

// sshDropIn plants an sshd keyword in an included drop-in file. sshd takes
// the first value it reads, so the drop-in must really be included before
// any other line that sets the keyword; the build refuses if it is not.
type sshDropIn struct{ *confModule }

func (m *sshDropIn) Inject(c *Ctx) error {
	if err := m.confModule.Inject(c); err != nil {
		return err
	}
	if v, ok := sshEffective(c.Host, m.key); !ok || v != m.plant {
		m.confModule.Revert(c)
		return ev2("%s is not read before every other %s line (is it included by %s?)", m.path, m.key, sshdConfig)
	}
	return nil
}
