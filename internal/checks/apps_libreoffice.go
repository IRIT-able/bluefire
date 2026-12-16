package checks

import (
	"html"
	"regexp"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// libreoffice.setting is a LibreOffice option kept in a user's
// registrymodifications.xcu, the file Tools > Options writes (one <item> per
// line). The classic case is macro security: MacroSecurityLevel 0 ("Low")
// runs every document macro without asking.

const xcuHead = `<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
`
const xcuTail = "</oor:items>\n"

type loSetting struct {
	user, node, prop, expect, plant, def, label string
	f                                           *Facts
}

func (l *loSetting) who() string {
	if l.user == "" {
		return l.f.You
	}
	return l.user
}

func (l *loSetting) file(h host.Host) string {
	if h.OS() == "windows" {
		return expandHome(h, l.f, "~"+l.who()+"/AppData/Roaming/LibreOffice/4/user/registrymodifications.xcu")
	}
	return expandHome(h, l.f, "~"+l.who()+"/.config/libreoffice/4/user/registrymodifications.xcu")
}

func (l *loSetting) itemRe() *regexp.Regexp {
	return regexp.MustCompile(`<item oor:path="` + regexp.QuoteMeta(l.node) + `">\s*<prop oor:name="` + regexp.QuoteMeta(l.prop) + `"[^>]*>\s*(?:<value>(.*?)</value>|<value/>)\s*</prop>\s*</item>`)
}

func (l *loSetting) line(v string) string {
	return `<item oor:path="` + l.node + `"><prop oor:name="` + l.prop + `" oor:op="fuse"><value>` + html.EscapeString(v) + `</value></prop></item>`
}

// value returns the last setting of the property in the file.
func (l *loSetting) value(content string) (string, bool) {
	m := l.itemRe().FindAllStringSubmatch(content, -1)
	if len(m) == 0 {
		return "", false
	}
	return html.UnescapeString(m[len(m)-1][1]), true
}

func (l *loSetting) Describe() Desc {
	return Desc{Title: "LibreOffice: " + l.label,
		Fix: "In LibreOffice (as " + l.who() + "), Tools > Options sets " + l.node + "/" + l.prop + "; set it to " + expectText(l.expect) +
			", or delete that <item> from the user's registrymodifications.xcu while LibreOffice is closed so the default applies.",
		Changes: []string{"set " + l.node + "/" + l.prop + " = " + l.plant + " in " + l.who() + "'s registrymodifications.xcu"},
		Dedupe:  "lo:" + strings.ToLower(l.who()) + ":" + l.node + "/" + l.prop}
}

func (l *loSetting) Inject(c *Ctx) error {
	if matches(l.expect, l.plant) {
		return ev2("planted value already satisfies the expectation")
	}
	h := c.Host
	if _, ok := host.FindUser(h, l.who()); !ok {
		return ev2("user %s does not exist", l.who())
	}
	p := l.file(h)
	if !host.Exists(h, p) {
		return plantFile(c, "x", p, []byte(xcuHead+l.line(l.plant)+"\n"+xcuTail), 0o600, l.who())
	}
	cur := host.ReadString(h, p)
	re := l.itemRe()
	if m := re.FindAllString(cur, -1); len(m) > 0 {
		c.Stash["x.old"] = m[len(m)-1]
		cur = re.ReplaceAllLiteralString(cur, l.line(l.plant))
	} else {
		i := strings.LastIndex(cur, "</oor:items>")
		if i < 0 {
			return ev2("%s is not a LibreOffice registry file", p)
		}
		cur = cur[:i] + l.line(l.plant) + "\n" + cur[i:]
	}
	c.Stash["x.edited"] = p
	return writeKeep(h, p, cur, 0o600)
}

func (l *loSetting) Check(c *Ctx) (check.State, string) {
	p := l.file(c.Host)
	v, ok := l.value(host.ReadString(c.Host, p))
	if !ok {
		if matches(l.expect, l.def) {
			return check.Pass, ev("%s no longer sets %s (default %s applies)", p, l.prop, l.def)
		}
		return check.Fail, ev("%s is not set and the default does not meet %s", l.prop, expectText(l.expect))
	}
	if matches(l.expect, v) {
		return check.Pass, ev("%s = %s in %s", l.prop, v, p)
	}
	return check.Fail, ev("%s = %s in %s, expected %s", l.prop, v, p, expectText(l.expect))
}

func (l *loSetting) Revert(c *Ctx) error {
	if c.Stash["x.path"] != "" {
		if !host.Exists(c.Host, c.Stash["x.path"]) {
			// competitor deleted the file: put a placeholder back so the
			// usual cleanup also removes the directories we made
			p := c.Stash["x.path"]
			if !host.Exists(c.Host, p[:strings.LastIndex(p, sepOf(c.Host))]) {
				return nil
			}
			c.Host.WriteFile(p, nil, 0o600)
		}
		return unplantFile(c, "x")
	}
	p := c.Stash["x.edited"]
	if p == "" || !host.Exists(c.Host, p) {
		return nil
	}
	cur := host.ReadString(c.Host, p)
	re := l.itemRe()
	if old := c.Stash["x.old"]; old != "" {
		if re.MatchString(cur) {
			cur = re.ReplaceAllLiteralString(cur, old)
		} else if i := strings.LastIndex(cur, "</oor:items>"); i >= 0 {
			cur = cur[:i] + old + "\n" + cur[i:]
		}
	} else {
		cur = regexp.MustCompile(`(?m)^[ \t]*`+re.String()+`[ \t]*\r?\n?`).ReplaceAllLiteralString(cur, "")
		cur = re.ReplaceAllLiteralString(cur, "")
	}
	return writeKeep(c.Host, p, cur, 0o600)
}

func init() {
	check.Register(&check.Type{
		Name: "libreoffice.setting", Category: "Application security", OS: allOS,
		Summary: "A LibreOffice option is weakened in a user's registrymodifications.xcu (the file Tools > Options writes), e.g. macro security set to Low; scored when the user's profile no longer holds the unsafe value.",
		Params: []check.Param{{Name: "user", Kind: "string", Help: "Whose LibreOffice profile (default: the competitor's account)."},
			str("node", "Configuration node (oor:path), e.g. /org.openoffice.Office.Common/Security/Scripting.", true),
			str("prop", "Property, e.g. MacroSecurityLevel.", true),
			str("expect", "Expected value, e.g. `>=2`.", true),
			str("plant", "Value to plant.", true),
			str("default", "LibreOffice's default, used when the profile no longer sets the property.", true),
			str("label", "Answer-key wording, e.g. `Macro security level not Low`.", true)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if !matches(p.Str("expect"), p.Str("default")) {
				out = append(out, "default must satisfy expect")
			}
			if matches(p.Str("expect"), p.Str("plant")) {
				out = append(out, "plant already satisfies expect")
			}
			if !strings.HasPrefix(p.Str("node"), "/") {
				out = append(out, "node must start with /")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &loSetting{user: p.Str("user"), node: p.Str("node"), prop: p.Str("prop"), expect: p.Str("expect"),
				plant: p.Str("plant"), def: p.Str("default"), label: p.Str("label"), f: f}
		},
		Fixtures: []check.Fixture{
			{Name: "new-profile", OS: "linux", Params: P{"node": "/org.openoffice.Office.Common/Security/Scripting", "prop": "MacroSecurityLevel",
				"expect": ">=2", "plant": "0", "default": "2", "label": "Macro security level"},
				Fix: func(h host.Host) error {
					us, _ := h.Users()
					for _, u := range us {
						p := u.Home + "/.config/libreoffice/4/user/registrymodifications.xcu"
						if host.Exists(h, p) {
							return h.WriteFile(p, []byte(strings.ReplaceAll(host.ReadString(h, p), "<value>0</value>", "<value>3</value>")), 0o600)
						}
					}
					return nil
				}},
			{Name: "delete", OS: "freebsd", Params: P{"user": "tobias", "node": "/org.openoffice.Office.Common/Security/Scripting", "prop": "MacroSecurityLevel",
				"expect": ">=2", "plant": "1", "default": "2", "label": "Macro security level"},
				Fix: func(h host.Host) error {
					return h.Remove(host.HomeOf(h, "tobias") + "/.config/libreoffice/4/user/registrymodifications.xcu")
				}},
			{Name: "existing", OS: "windows", Params: P{"user": "tobias", "node": "/org.openoffice.Office.Common/Security/Scripting", "prop": "MacroSecurityLevel",
				"expect": ">=2", "plant": "0", "default": "2", "label": "Macro security level"},
				Setup: func(h host.Host) error {
					d := host.HomeOf(h, "tobias") + `\AppData\Roaming\LibreOffice\4\user`
					if err := h.MkdirAll(d, 0o755); err != nil {
						return err
					}
					return h.WriteFile(d+`\registrymodifications.xcu`, []byte(xcuHead+`<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="FirstRun" oor:op="fuse"><value>false</value></prop></item>`+"\n"+xcuTail), 0o644)
				},
				Fix: func(h host.Host) error {
					p := host.HomeOf(h, "tobias") + `\AppData\Roaming\LibreOffice\4\user\registrymodifications.xcu`
					var keep []string
					for _, ln := range strings.Split(host.ReadString(h, p), "\n") {
						if !strings.Contains(ln, "MacroSecurityLevel") {
							keep = append(keep, ln)
						}
					}
					return h.WriteFile(p, []byte(strings.Join(keep, "\n")), 0o644)
				}},
		},
	})
}
