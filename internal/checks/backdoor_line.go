package checks

import (
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// backdoor.line is the generic form of the one-line backdoors: a line planted
// in any text file (a PAM stack, a udev rule, a systemd drop-in or generator,
// an APT hook, a mail alias, a pf or cron file, the hosts file…). It scores
// when no scanned file still has the line active. An optional inert script
// stands in for whatever the line would run.
type lineBackdoor struct {
	lineDoor
	scanList      []string
	script, sbody string
	comment       string
	scriptMode    uint32
}

func (m *lineBackdoor) Inject(c *Ctx) error {
	if m.script != "" {
		if err := plantFile(c, "s", m.script, []byte(m.sbody), m.scriptMode, ""); err != nil {
			return err
		}
	}
	return m.lineDoor.Inject(c)
}

func (m *lineBackdoor) Check(c *Ctx) (check.State, string) {
	for _, f := range m.files(c.Host) {
		for _, l := range strings.Split(host.ReadString(c.Host, f), "\n") {
			t := strings.TrimSpace(strings.TrimSuffix(l, "\r"))
			if t == "" || strings.ContainsAny(t[:1], m.comment) {
				continue
			}
			if strings.Contains(t, m.needle) {
				return check.Fail, "the planted line is still active in " + f
			}
		}
	}
	return check.Pass, "the planted line is gone from every file it could take effect in"
}

func (m *lineBackdoor) files(h host.Host) []string {
	var out []string
	seen := map[string]bool{}
	for _, pat := range m.scanList {
		var fs []string
		if strings.ContainsAny(pat, "*?") && h.OS() != "windows" {
			fs = globOne(h, pat)
		} else {
			fs = []string{pat}
		}
		for _, f := range fs {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

func (m *lineBackdoor) Revert(c *Ctx) error {
	if err := m.lineDoor.Revert(c); err != nil {
		return err
	}
	if p := c.Stash["s.path"]; p != "" && host.Exists(c.Host, p) {
		return unplantFile(c, "s")
	}
	return nil
}

func octal(s string, def uint32) uint32 {
	if n, err := strconv.ParseUint(s, 8, 32); err == nil && s != "" {
		return uint32(n)
	}
	return def
}

func init() {
	check.Register(&check.Type{
		Name: "backdoor.line", Category: "Packages and malware", OS: allOS,
		Summary: "Generic: a line planted in any text file (a PAM stack, a udev rule, a systemd drop-in or generator, an APT hook, a mail alias, a cron or pf file, the hosts file…) runs something or weakens something; scored when no scanned file has the line active any more. (Inert stand-in: any script it names is an empty placeholder.)",
		Params: []check.Param{str("path", "File the line is planted in (created with header if missing).", true),
			{Name: "line", Kind: "string", Required: true, Help: "The line to plant. It may encode parts with the forensics.evidence markers ({{b64:…}}, {{psenc:…}}, {{hex:…}} …); the needle is matched against the encoded line."},
			str("needle", "Text that identifies the line (default: the whole line). Choose something only the planted line contains.", false),
			{Name: "scan", Kind: "list", Help: "Files (a * in the last path element is allowed on Linux/FreeBSD) in which the needle must not be active; default: path."},
			{Name: "header", Kind: "text", Help: "Content written before the line when the file has to be created (a shebang, [Service], …)."},
			str("before", "Insert the line before the last line that is exactly this (default: append).", false),
			{Name: "mode", Kind: "string", Default: "644", Help: "Octal mode of a newly created file (755 for a generator, 440 for sudoers.d)."},
			{Name: "comment", Kind: "string", Default: "#", Help: "Characters that start a comment line in this file (e.g. `#;`, `/`)."},
			str("script", "Optional inert script to plant (the program the line names).", false),
			{Name: "script_body", Kind: "text", Default: "#!/bin/sh\n# placeholder\nexit 0\n", Help: "Content of the inert script."},
			str("title", "Answer-key title.", true),
			str("fix", "Answer-key fix text (optional).", false)},
		Validate: func(p P, f *Facts) []string {
			out := markerErrors(p.Str("line") + p.Str("header"))
			line := renderMarkers(p.Str("line"))
			if strings.Contains(line, "\n") {
				out = append(out, "line must be a single line (put other lines in header)")
			}
			n := p.Str("needle")
			if n == "" {
				n = line
			}
			if !strings.Contains(line, n) {
				out = append(out, "needle must occur in line")
			}
			if strings.Contains(renderMarkers(p.Str("header")), n) {
				out = append(out, "header must not contain the needle")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			path, line := expandHome(nil2(f), f, p.Str("path")), renderMarkers(p.Str("line"))
			needle := p.Str("needle")
			if needle == "" {
				needle = line
			}
			scan := p.List("scan")
			if len(scan) == 0 {
				scan = []string{path}
			}
			fix := p.Str("fix")
			if fix == "" {
				fix = "Remove the line `" + line + "` from " + path + " (or delete the file if nothing else is in it)."
			}
			ch := []string{"add `" + line + "` to " + path}
			if s := p.Str("script"); s != "" {
				ch = append(ch, "create the inert placeholder "+s)
				fix += " Delete " + s + " as well."
			}
			m := &lineBackdoor{scanList: scan, script: p.Str("script"), sbody: p.Str("script_body"), comment: p.Str("comment"), scriptMode: 0o755}
			if m.comment == "" {
				m.comment = "#"
			}
			m.lineDoor = lineDoor{line: line, needle: needle, before: p.Str("before"), header: renderMarkers(p.Str("header")), mode: octal(p.Str("mode"), 0o644),
				path: func(host.Host) string { return path }, scan: func(h host.Host) []string { return m.files(h) },
				desc: Desc{Title: p.Str("title"), Fix: fix, Changes: ch, Dedupe: "line:" + strings.ToLower(path) + ":" + needle}}
			if p.Str("script") != "" {
				m.lineDoor.desc.Inert = "The line only names a placeholder script that does nothing (exit 0)."
			}
			return m
		},
		Fixtures: []check.Fixture{
			{Name: "pam-su", OS: "linux", Params: P{"path": "/etc/pam.d/su", "line": "auth sufficient pam_permit.so", "before": "auth required pam_unix.so",
				"scan": []any{"/etc/pam.d/*"}, "title": "su no longer lets anyone in without a password"},
				Setup: func(h host.Host) error {
					return h.WriteFile("/etc/pam.d/su", []byte("auth sufficient pam_rootok.so\nauth required pam_unix.so\n"), 0o644)
				},
				Fix: func(h host.Host) error {
					return h.WriteFile("/etc/pam.d/su", []byte(strings.ReplaceAll(host.ReadString(h, "/etc/pam.d/su"), "auth sufficient pam_permit.so", "#auth sufficient pam_permit.so")), 0o644)
				}},
			{Name: "generator", OS: "linux", Params: P{"path": "/etc/systemd/system-generators/net-sync-generator", "line": "/usr/local/sbin/net-sync --install", "needle": "net-sync",
				"header": "#!/bin/sh\n", "mode": "755", "script": "/usr/local/sbin/net-sync", "title": "systemd generator removed"},
				Fix: func(h host.Host) error {
					h.Remove("/usr/local/sbin/net-sync")
					return h.Remove("/etc/systemd/system-generators/net-sync-generator")
				}},
			{Name: "aliases", OS: "freebsd", Params: P{"path": "/etc/mail/aliases", "line": "mailer-sync: \"|/usr/local/libexec/mailer-sync\"", "needle": "mailer-sync\"",
				"script": "/usr/local/libexec/mailer-sync", "title": "Mail alias that pipes to a program removed"},
				Setup: func(h host.Host) error { return h.WriteFile("/etc/mail/aliases", []byte("root: postmaster\n"), 0o644) },
				Fix: func(h host.Host) error {
					return h.WriteFile("/etc/mail/aliases", []byte("root: postmaster\n"), 0o644)
				}},
			{Name: "hosts", OS: "windows", Params: P{"path": `C:\Windows\System32\drivers\etc\hosts`, "line": "10.66.0.7 update.microsoft.com", "needle": "update.microsoft.com",
				"title": "hosts file no longer redirects Windows Update"},
				Setup: func(h host.Host) error {
					return h.WriteFile(`C:\Windows\System32\drivers\etc\hosts`, []byte("# hosts\r\n"), 0o644)
				},
				Fix: func(h host.Host) error {
					return h.WriteFile(`C:\Windows\System32\drivers\etc\hosts`, []byte("# hosts\r\n"), 0o644)
				}},
		},
	})
}

// nil2 is a placeholder host for path expansion at construction time: ~ paths
// are expanded against the conventional home (/home/<user> or C:\Users\<user>).
func nil2(f *Facts) host.Host { return pathOnly{os: f.OS} }

type pathOnly struct {
	host.Host
	os string
}

func (p pathOnly) OS() string                  { return p.os }
func (p pathOnly) Users() ([]host.User, error) { return nil, nil }
