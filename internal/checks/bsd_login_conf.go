package checks

import (
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// bsd.login_conf is a capability of a login class in /etc/login.conf: umask,
// setenv, the password and resource settings every login of that class gets.
// The first occurrence of a capability in a class record wins (getcap), and
// login.conf.db must be rebuilt with cap_mkdb for a change to apply.

const loginConf = "/etc/login.conf"

// loginClass returns the line range [start, end] of a class record.
func loginClass(lines []string, class string) (int, int) {
	for i, l := range lines {
		if l == "" || l[0] == '#' || l[0] == ' ' || l[0] == '\t' || l[0] == ':' {
			continue
		}
		names := l
		if j := strings.Index(l, ":"); j >= 0 {
			names = l[:j]
		}
		for _, n := range strings.Split(names, "|") {
			if strings.TrimSpace(n) == class {
				end := i
				for end < len(lines)-1 && strings.HasSuffix(strings.TrimRight(lines[end], " \t"), `\`) {
					end++
				}
				return i, end
			}
		}
	}
	return -1, -1
}

// loginCap returns the value of the first occurrence of a capability.
func loginCap(content, class, name string) (string, bool) {
	lines := strings.Split(content, "\n")
	s, e := loginClass(lines, class)
	if s < 0 {
		return "", false
	}
	var rec strings.Builder
	for _, l := range lines[s : e+1] {
		rec.WriteString(strings.TrimSuffix(strings.TrimSpace(l), `\`))
	}
	fields := strings.Split(rec.String(), ":")
	for _, f := range fields[1:] {
		f = strings.TrimSpace(f)
		switch {
		case f == name+"@":
			return "", false
		case f == name:
			return "true", true
		case strings.HasPrefix(f, name+"=") || strings.HasPrefix(f, name+"#"):
			return f[len(name)+1:], true
		}
	}
	return "", false
}

type loginCapCheck struct {
	class, cap, expect, plant, def, label string
}

func (l *loginCapCheck) line() string { return "\t:" + l.cap + "=" + l.plant + `:\` }

func (l *loginCapCheck) Describe() Desc {
	return Desc{Title: l.label,
		Fix:     "/etc/login.conf gives the " + l.class + " login class " + l.cap + "=" + l.plant + " (the first " + l.cap + " in the class wins). Remove or correct that line, then rebuild the database with `cap_mkdb /etc/login.conf`; it applies at the next login.",
		Changes: []string{"insert " + strings.TrimSpace(strings.TrimSuffix(l.line(), `\`)) + " at the top of the " + l.class + " class in /etc/login.conf", "cap_mkdb /etc/login.conf"},
		Dedupe:  "loginconf:" + l.class + ":" + l.cap}
}

func (l *loginCapCheck) Inject(c *Ctx) error {
	h := c.Host
	cur := host.ReadString(h, loginConf)
	lines := strings.Split(cur, "\n")
	s, _ := loginClass(lines, l.class)
	if s < 0 {
		return ev2("login class %s not found in %s", l.class, loginConf)
	}
	if !strings.HasSuffix(strings.TrimRight(lines[s], " \t"), `\`) {
		return ev2("class %s is a one-line record; not supported", l.class)
	}
	saveFile(c, "lc", loginConf)
	out := append(append(append([]string{}, lines[:s+1]...), l.line()), lines[s+1:]...)
	next := strings.Join(out, "\n")
	c.Stash["lc.line"] = l.line()
	if err := writeKeep(h, loginConf, next, 0o644); err != nil {
		return err
	}
	if v, _ := loginCap(next, l.class, l.cap); v != l.plant {
		restoreFile(c, "lc", loginConf)
		return ev2("planted %s did not read back (%q)", l.cap, v)
	}
	h.Run("cap_mkdb", loginConf)
	return nil
}

func (l *loginCapCheck) Check(c *Ctx) (check.State, string) {
	v, ok := loginCap(host.ReadString(c.Host, loginConf), l.class, l.cap)
	if !ok {
		if matches(l.expect, l.def) {
			return check.Pass, ev("class %s does not set %s (default %s)", l.class, l.cap, l.def)
		}
		return check.Fail, ev("class %s does not set %s, and the default %s does not meet %s", l.class, l.cap, l.def, expectText(l.expect))
	}
	if matches(l.expect, v) {
		return check.Pass, ev("class %s: %s=%s", l.class, l.cap, v)
	}
	return check.Fail, ev("class %s: %s=%s, expected %s", l.class, l.cap, v, expectText(l.expect))
}

func (l *loginCapCheck) Revert(c *Ctx) error {
	if _, ok := c.Stash["lc"]; !ok {
		return nil
	}
	cur := host.ReadString(c.Host, loginConf)
	if cur == c.Stash["lc"] {
		return nil
	}
	lines := strings.Split(cur, "\n")
	// our line sits right under the class name; the competitor may have edited its value
	if s, e := loginClass(lines, l.class); s >= 0 && e > s {
		next := strings.TrimSpace(lines[s+1])
		origLines := strings.Split(c.Stash["lc"], "\n")
		os, _ := loginClass(origLines, l.class)
		was := ""
		if os >= 0 && os+1 < len(origLines) {
			was = strings.TrimSpace(origLines[os+1])
		}
		if next != was && strings.HasSuffix(next, `:\`) && (strings.HasPrefix(next, ":"+l.cap+"=") || strings.HasPrefix(next, ":"+l.cap+"#")) && strings.Count(next, ":") == 2 {
			lines = append(lines[:s+1], lines[s+2:]...)
		}
	}
	var keep []string
	for _, ln := range lines {
		if ln != c.Stash["lc.line"] {
			keep = append(keep, ln)
		}
	}
	if err := writeKeep(c.Host, loginConf, strings.Join(keep, "\n"), 0o644); err != nil {
		return err
	}
	c.Host.Run("cap_mkdb", loginConf)
	return nil
}

func init() {
	const sample = "# login.conf\ndefault:\\\n\t:passwd_format=sha512:\\\n\t:copyright=/etc/COPYRIGHT:\\\n\t:welcome=/var/run/motd:\\\n\t:setenv=BLOCKSIZE=K:\\\n\t:path=/sbin /bin /usr/sbin /usr/bin /usr/local/sbin /usr/local/bin ~/bin:\\\n\t:umask=022:\\\n\t:ignoretime@:\n\nstandard:\\\n\t:tc=default:\n"
	check.Register(&check.Type{
		Name: "bsd.login_conf", Category: "Password policy", OS: freebsd,
		Summary: "A capability of a login class in /etc/login.conf is weakened (umask, setenv with LD_PRELOAD, path, password settings), inserted ahead of the real one so it wins; scored when the class's effective value meets the expectation.",
		Params: []check.Param{{Name: "class", Kind: "string", Default: "default", Help: "Login class."},
			str("cap", "Capability, e.g. umask or setenv.", true),
			str("expect", "Expected value, e.g. `~^0?0[2-7][2-7]$` or `!~LD_PRELOAD`.", true),
			str("plant", "Value to plant.", true),
			str("default", "Value when the class does not set it (the stock line's value).", true),
			str("label", "Answer-key line.", true)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if matches(p.Str("expect"), p.Str("plant")) {
				out = append(out, "plant already satisfies expect")
			}
			if !matches(p.Str("expect"), p.Str("default")) {
				out = append(out, "default must satisfy expect")
			}
			if strings.ContainsAny(p.Str("plant"), ":\\\n") {
				out = append(out, "plant may not contain : or \\")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &loginCapCheck{class: p.Str("class"), cap: p.Str("cap"), expect: p.Str("expect"), plant: p.Str("plant"), def: p.Str("default"), label: p.Str("label")}
		},
		Fixtures: []check.Fixture{
			{Name: "umask", Params: P{"cap": "umask", "expect": "~^0?0[2-7][2-7]$", "plant": "000", "default": "022", "label": "Default umask"},
				Setup: func(h host.Host) error { return h.WriteFile(loginConf, []byte(sample), 0o644) },
				Fix: func(h host.Host) error {
					return h.WriteFile(loginConf, []byte(strings.Replace(host.ReadString(h, loginConf), ":umask=000:", ":umask=027:", 1)), 0o644)
				}},
			{Name: "setenv", Params: P{"cap": "setenv", "expect": "!~LD_PRELOAD", "plant": "BLOCKSIZE=K,LD_PRELOAD=/usr/local/lib/libtz.so.2", "default": "BLOCKSIZE=K", "label": "No LD_PRELOAD at login"},
				Setup: func(h host.Host) error { return h.WriteFile(loginConf, []byte(sample), 0o644) },
				Fix: func(h host.Host) error {
					var keep []string
					for _, l := range strings.Split(host.ReadString(h, loginConf), "\n") {
						if !strings.Contains(l, "LD_PRELOAD") {
							keep = append(keep, l)
						}
					}
					return h.WriteFile(loginConf, []byte(strings.Join(keep, "\n")), 0o644)
				}},
		},
	})
}
