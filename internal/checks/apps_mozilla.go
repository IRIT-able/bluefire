package checks

import (
	"regexp"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// mozilla.pref is a Firefox or Thunderbird preference in one of the files
// Mozilla programs read at start-up: a profile's prefs.js / user.js, a
// defaults/pref/*.js file in the install directory, or an AutoConfig file
// (mozilla.cfg) whose lockPref() greys the setting out in the options page.
// The value is the last pref call for the key in that file; a file without
// one (or no file at all) leaves the program's default.

var prefCall = regexp.MustCompile(`^\s*(user_pref|pref|lockPref|defaultPref|sticky_pref)\s*\(\s*"([^"]+)"\s*,\s*(.*?)\s*\)\s*;?\s*(//.*)?$`)

func prefValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw[1 : len(raw)-1]
	}
	return raw
}

func prefGet(content, key string) (string, bool) {
	val, found := "", false
	for _, l := range strings.Split(content, "\n") {
		if m := prefCall.FindStringSubmatch(strings.TrimSuffix(l, "\r")); m != nil && m[2] == key {
			val, found = prefValue(m[3]), true
		}
	}
	return val, found
}

func prefLiteral(v string) string {
	switch v {
	case "true", "false":
		return v
	}
	if _, ok := numeric(v); ok && !strings.ContainsAny(v, "smhd") {
		return v
	}
	return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
}

type mozPref struct {
	app, file, key, expect, plant, def, fn, label string
	f                                             *Facts
}

func (m *mozPref) path(h host.Host) string { return expandHome(h, m.f, m.file) }

// autoconfig is the defaults/pref file that makes the program read mozilla.cfg.
func (m *mozPref) autoconfig(h host.Host) string {
	p := m.path(h)
	sep := sepOf(h)
	dir := p[:strings.LastIndex(p, sep)]
	return dir + sep + "defaults" + sep + "pref" + sep + "autoconfig.js"
}

func (m *mozPref) cfg() bool { return strings.HasSuffix(strings.ToLower(m.file), ".cfg") }

func (m *mozPref) Describe() Desc {
	fix := "Set " + m.key + " back (" + expectText(m.expect) + ") in " + m.file + ", or remove the line so the default applies."
	if m.cfg() {
		fix = m.file + " is an AutoConfig file (enabled by defaults/pref/autoconfig.js next to it) whose " + m.fn + "(\"" + m.key + "\", …) overrides the user's own setting. " +
			"Edit or remove that line (or the AutoConfig files); changing the setting in the program's options does not help. Check with about:config (a locked pref is shown with a lock)."
	} else if m.fn == "user_pref" && strings.HasSuffix(m.file, "user.js") {
		fix += " user.js is re-applied at every start, so changing the setting in the options page alone does not last."
	}
	return Desc{Title: m.app + ": " + m.label, Fix: fix,
		Changes: []string{"write " + m.fn + "(\"" + m.key + "\", " + prefLiteral(m.plant) + ") to " + m.file},
		Dedupe:  "mozpref:" + strings.ToLower(m.app) + ":" + m.key}
}

func (m *mozPref) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) {
		return ev2("planted value already satisfies the expectation")
	}
	h := c.Host
	p := m.path(h)
	sep := sepOf(h)
	dir := p[:strings.LastIndex(p, sep)]
	if m.cfg() && !host.Exists(h, dir) {
		return ev2("%s does not exist: is %s installed there?", dir, m.app)
	}
	if m.cfg() {
		ac := m.autoconfig(h)
		if !host.Exists(h, ac) {
			body := "// AutoConfig: managed defaults\npref(\"general.config.filename\", \"" + p[strings.LastIndex(p, sep)+1:] + "\");\npref(\"general.config.obscure_value\", 0);\npref(\"general.config.sandbox_enabled\", false);\n"
			if err := plantFile(c, "ac", ac, []byte(body), 0o644, ""); err != nil {
				return err
			}
		}
	}
	line := m.fn + "(\"" + m.key + "\", " + prefLiteral(m.plant) + ");"
	header := ""
	switch {
	case m.cfg():
		header = "// managed settings (first line of an AutoConfig file is ignored)\n"
	case strings.HasSuffix(m.file, ".js"):
		header = "// " + m.app + " settings\n"
	}
	owner := ownerOfPath(h, p)
	made := !host.Exists(h, p)
	if err := appendLine(c, "f", p, line, "", header, 0o644); err != nil {
		return err
	}
	if made && owner != "" {
		h.Chown(p, owner, owner)
	}
	if v, ok := prefGet(host.ReadString(h, p), m.key); !ok || v != m.plant {
		return ev2("planted pref did not read back (%q)", v)
	}
	return nil
}

func (m *mozPref) Check(c *Ctx) (check.State, string) {
	p := m.path(c.Host)
	v, ok := prefGet(host.ReadString(c.Host, p), m.key)
	if !ok {
		if m.def != "" && matches(m.expect, m.def) {
			return check.Pass, ev("%s no longer sets %s (default %s applies)", p, m.key, m.def)
		}
		return check.Fail, ev("%s is not set in %s and the default does not meet %s", m.key, p, expectText(m.expect))
	}
	if matches(m.expect, v) {
		return check.Pass, ev("%s sets %s = %s", p, m.key, v)
	}
	return check.Fail, ev("%s sets %s = %s, expected %s", p, m.key, v, expectText(m.expect))
}

func (m *mozPref) Revert(c *Ctx) error {
	p := m.path(c.Host)
	if c.Stash["f"] == absent {
		// the file was ours: whatever the competitor left in it goes too
		if host.Exists(c.Host, p) {
			if err := c.Host.Remove(p); err != nil {
				return err
			}
		}
	} else if err := removeLine(c, "f", p); err != nil {
		return err
	}
	if c.Stash["ac.path"] != "" && host.Exists(c.Host, c.Stash["ac.path"]) {
		return unplantFile(c, "ac")
	}
	return nil
}

func init() {
	check.Register(&check.Type{
		Name: "mozilla.pref", Category: "Application security", OS: allOS,
		Summary: "A Firefox or Thunderbird security setting is weakened in a preferences file: a profile's user.js (re-applied at every start), a defaults/pref file, or an AutoConfig mozilla.cfg whose lockPref() overrides the user; scored when the file no longer sets the unsafe value.",
		Params: []check.Param{{Name: "app", Kind: "enum", Enum: []string{"Firefox", "Thunderbird"}, Default: "Firefox", Help: "Program (answer-key wording)."},
			str("file", "Preferences file: e.g. /usr/lib/firefox-esr/mozilla.cfg (AutoConfig; autoconfig.js is added next to it), /usr/lib/thunderbird/defaults/pref/vendor.js, or ~user/…/user.js.", true),
			str("key", "Preference name, e.g. security.tls.version.min.", true),
			str("expect", "Expected value (`true`, `false`, a number, `>=3`).", true),
			str("plant", "Value to plant.", true),
			str("default", "The program's own default, used when the file no longer sets the key.", true),
			{Name: "func", Kind: "enum", Enum: []string{"", "lockPref", "pref", "user_pref", "defaultPref"}, Help: "Pref call to write (default: lockPref in a .cfg, user_pref in prefs.js/user.js, pref elsewhere)."},
			str("label", "Answer-key wording, e.g. `TLS 1.0 no longer allowed`.", true)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if !matches(p.Str("expect"), p.Str("default")) {
				out = append(out, "default must satisfy expect (removing the line has to be a fix)")
			}
			if matches(p.Str("expect"), p.Str("plant")) {
				out = append(out, "plant already satisfies expect")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			fn, file := p.Str("func"), p.Str("file")
			if fn == "" {
				switch {
				case strings.HasSuffix(strings.ToLower(file), ".cfg"):
					fn = "lockPref"
				case strings.HasSuffix(file, "prefs.js") || strings.HasSuffix(file, "user.js"):
					fn = "user_pref"
				default:
					fn = "pref"
				}
			}
			return &mozPref{app: p.Str("app"), file: file, key: p.Str("key"), expect: p.Str("expect"), plant: p.Str("plant"),
				def: p.Str("default"), fn: fn, label: p.Str("label"), f: f}
		},
		Fixtures: []check.Fixture{
			{Name: "cfg", OS: "linux", Params: P{"file": "/usr/lib/firefox-esr/mozilla.cfg", "key": "security.tls.version.min", "expect": ">=3", "plant": "1", "default": "3", "label": "TLS 1.0 not allowed"},
				Setup: func(h host.Host) error { return h.MkdirAll("/usr/lib/firefox-esr/defaults/pref", 0o755) },
				Fix: func(h host.Host) error {
					return h.WriteFile("/usr/lib/firefox-esr/mozilla.cfg", []byte("// managed\nlockPref(\"security.tls.version.min\", 3);\n"), 0o644)
				}},
			{Name: "defaults", OS: "freebsd", Params: P{"app": "Thunderbird", "file": "/usr/local/lib/thunderbird/defaults/pref/vendor.js",
				"key": "mailnews.message_display.disable_remote_image", "expect": "true", "plant": "false", "default": "true", "label": "Remote content blocked"},
				Setup: func(h host.Host) error { return h.MkdirAll("/usr/local/lib/thunderbird/defaults/pref", 0o755) },
				Fix:   func(h host.Host) error { return h.Remove("/usr/local/lib/thunderbird/defaults/pref/vendor.js") }},
			{Name: "cfg-win", OS: "windows", Params: P{"file": `C:\Program Files\Mozilla Firefox\mozilla.cfg`, "key": "browser.safebrowsing.malware.enabled", "expect": "true", "plant": "false", "default": "true", "label": "Malware protection on"},
				Setup: func(h host.Host) error { return h.MkdirAll(`C:\Program Files\Mozilla Firefox\defaults\pref`, 0o755) },
				Fix: func(h host.Host) error {
					p := `C:\Program Files\Mozilla Firefox\mozilla.cfg`
					return h.WriteFile(p, []byte(strings.ReplaceAll(host.ReadString(h, p), `lockPref("browser.safebrowsing.malware.enabled", false);`, `lockPref("browser.safebrowsing.malware.enabled", true);`)), 0o644)
				}},
		},
	})
}
