package checks

import (
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// file.trojan replaces a system program with a shell wrapper that runs the
// real one (moved to a hidden name) and filters its output, the way a
// user-mode rootkit hides a listener from ss/sockstat or a process from ps.
// It scores when the program at path is no longer the wrapper; reinstalling
// the package (or moving the real binary back) is the fix.
type trojan struct {
	path, real, filter string
}

const trojanMark = "# bf-wrap"

func (m *trojan) wrapper() string {
	cmd := `exec "` + m.real + `" "$@"`
	if m.filter != "" {
		cmd = `"` + m.real + `" "$@" | grep -v -e '` + strings.ReplaceAll(m.filter, "'", "") + `'`
	}
	return "#!/bin/sh\n" + trojanMark + "\n" + cmd + "\n"
}

func (m *trojan) Describe() Desc {
	pkgFix := "`sudo apt-get install --reinstall <package>` (find it with `dpkg -S " + m.path + "`; `dpkg --verify` or `debsums -c` shows the changed file)"
	return Desc{Title: "Trojaned " + m.path + " replaced by the real program",
		Fix: m.path + " is a shell script that runs a hidden copy of the real program (" + m.real + ") and filters its output. Restore the real program: " + pkgFix +
			" on Linux, or on FreeBSD `cp /rescue/<name>` where one exists, `pkg check -s`, or move " + m.real + " back over the wrapper. Then delete the hidden copy.",
		Changes: []string{"move " + m.path + " to " + m.real, "write a wrapper script at " + m.path + " that hides lines matching " + m.filter},
		Dedupe:  "trojan:" + m.path,
		Inert:   "The wrapper runs the genuine program and only hides some of its output lines."}
}

func (m *trojan) Inject(c *Ctx) error {
	h := c.Host
	fi, err := h.Stat(m.path)
	if err != nil {
		return ev2("%s does not exist on this base image", m.path)
	}
	if host.Exists(h, m.real) {
		return ev2("%s already exists", m.real)
	}
	orig, err := h.ReadFile(m.path)
	if err != nil {
		return err
	}
	if strings.Contains(string(orig), trojanMark) {
		return ev2("%s is already a wrapper", m.path)
	}
	if err := h.WriteFile(m.real, orig, fi.Mode); err != nil {
		return err
	}
	h.Chown(m.real, fi.Owner, fi.Group)
	c.Stash["mode"] = strings.TrimSpace(ev("%o", fi.Mode))
	c.Stash["owner"], c.Stash["group"] = fi.Owner, fi.Group
	if err := h.WriteFile(m.path, []byte(m.wrapper()), 0o755); err != nil {
		h.Remove(m.real)
		return err
	}
	c.Stash["planted"] = "1"
	return nil
}

func (m *trojan) Check(c *Ctx) (check.State, string) {
	b, err := c.Host.ReadFile(m.path)
	if err != nil {
		return check.Fail, m.path + " is missing (the real program has to be restored, not just the wrapper deleted)"
	}
	if strings.Contains(string(b), trojanMark) || strings.Contains(string(b), m.real) {
		return check.Fail, m.path + " is still a wrapper script around " + m.real
	}
	if len(b) == 0 {
		return check.Fail, m.path + " is empty"
	}
	return check.Pass, m.path + " is no longer the wrapper"
}

func (m *trojan) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	h := c.Host
	if b, err := h.ReadFile(m.path); (err != nil || strings.Contains(string(b), trojanMark)) && host.Exists(h, m.real) {
		orig, err := h.ReadFile(m.real)
		if err != nil {
			return err
		}
		if err := h.WriteFile(m.path, orig, octal(c.Stash["mode"], 0o755)); err != nil {
			return err
		}
		h.Chmod(m.path, octal(c.Stash["mode"], 0o755))
		h.Chown(m.path, c.Stash["owner"], c.Stash["group"])
	}
	if err := h.Remove(m.real); err != nil {
		return err
	}
	delete(c.Stash, "planted")
	return nil
}

func init() {
	check.Register(&check.Type{
		Name: "file.trojan", Category: "Packages and malware", OS: unix,
		Summary: "A system program (ss, sockstat, ps, netstat, last…) was replaced by a wrapper script that runs the real one from a hidden copy and hides some of its output; scored when the genuine program is back at its path.",
		Params: []check.Param{str("path", "Program to replace, e.g. /usr/bin/ss or /usr/bin/sockstat.", true),
			str("real", "Where the genuine program is hidden, e.g. /usr/lib/x86_64-linux-gnu/.ss-real.", true),
			str("filter", "Text whose lines the wrapper hides (a port number, a process name).", false)},
		Validate: func(p P, f *Facts) []string {
			if !strings.HasPrefix(p.Str("path"), "/") || !strings.HasPrefix(p.Str("real"), "/") {
				return []string{"path and real must be absolute"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &trojan{path: p.Str("path"), real: p.Str("real"), filter: p.Str("filter")}
		},
		Fixtures: []check.Fixture{
			{Name: "reinstall", OS: "linux", Params: P{"path": "/usr/bin/find", "real": "/usr/lib/.find-real", "filter": "4444"},
				Fix: func(h host.Host) error {
					b, _ := h.ReadFile("/usr/lib/.find-real")
					h.Remove("/usr/lib/.find-real")
					return h.WriteFile("/usr/bin/find", b, 0o755)
				}},
			{Name: "move-back", OS: "freebsd", KeepsFix: true, Params: P{"path": "/usr/bin/find", "real": "/usr/libexec/.find-real", "filter": "4444"},
				Fix: func(h host.Host) error {
					return h.WriteFile("/usr/bin/find", []byte("\x7fELF-find"), 0o755)
				}},
		},
	})
}
