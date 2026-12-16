package checks

import (
	"errors"
	"regexp"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// ---------------------------------------------------------------- file.capability

// capModule gives a program a file capability (setcap), so anyone who runs it
// gets that privilege: cap_setuid on an interpreter is root in one line,
// cap_dac_read_search on an archiver reads /etc/shadow. With copy_from the
// program is a copy in an odd place; otherwise it is the system's own binary.
type capModule struct {
	path, cap, copyFrom, title string
}

func (m *capModule) Describe() Desc {
	fix := "`sudo setcap -r " + m.path + "` removes the capability (find others with `getcap -r / 2>/dev/null`)."
	ch := []string{"setcap " + m.cap + " " + m.path}
	if m.copyFrom != "" {
		fix = m.path + " is a copy of " + m.copyFrom + " carrying the capability " + m.cap + ": delete it (or `sudo setcap -r` it). Find such files with `getcap -r / 2>/dev/null`."
		ch = append([]string{"copy " + m.copyFrom + " to " + m.path}, ch...)
	}
	return Desc{Title: m.title, Fix: fix, Changes: ch, Dedupe: "fcap:" + m.path}
}

func (m *capModule) Inject(c *Ctx) error {
	if m.copyFrom != "" {
		b, err := c.Host.ReadFile(m.copyFrom)
		if err != nil {
			return ev2("cannot read %s: %v", m.copyFrom, err)
		}
		if err := plantFile(c, "cp", m.path, b, 0o755, ""); err != nil {
			return err
		}
	} else if !host.Exists(c.Host, m.path) {
		return ev2("%s does not exist on this image", m.path)
	}
	if out, _, _ := c.Host.Run("getcap", m.path); strings.TrimSpace(out) != "" {
		return ev2("%s already has capabilities (%s)", m.path, strings.TrimSpace(out))
	}
	if out, code, err := c.Host.Run("setcap", m.cap, m.path); err != nil || code != 0 {
		return ev2("setcap failed (exit %d): %s %v", code, strings.TrimSpace(out), err)
	}
	c.Stash["set"] = "1"
	return nil
}

func (m *capModule) Check(c *Ctx) (check.State, string) {
	if !host.Exists(c.Host, m.path) {
		if m.copyFrom != "" {
			return check.Pass, m.path + " is gone"
		}
		return check.Fail, m.path + " is missing (reinstall its package rather than deleting system programs)"
	}
	out, code, err := c.Host.Run("getcap", m.path)
	if err != nil || code != 0 {
		return check.Unknown, "getcap failed: " + strings.TrimSpace(out)
	}
	if s := strings.TrimSpace(out); s != "" {
		return check.Fail, "still has capabilities: " + s
	}
	return check.Pass, m.path + " has no file capabilities"
}

func (m *capModule) Revert(c *Ctx) error {
	if c.Stash["set"] != "" && host.Exists(c.Host, m.path) {
		c.Host.Run("setcap", "-r", m.path)
	}
	delete(c.Stash, "set")
	if m.copyFrom == "" {
		return nil
	}
	if p := c.Stash["cp.path"]; p != "" && !host.Exists(c.Host, p) {
		for _, d := range strings.Split(c.Stash["cp.dirs"], "\n") {
			if names, err := c.Host.List(d); d != "" && err == nil && len(names) == 0 {
				c.Host.Remove(d)
			}
		}
		delete(c.Stash, "cp.path")
		return nil
	}
	return unplantFile(c, "cp")
}

// ---------------------------------------------------------------- win.registry_keep

// regKeep is the registry twin of config.keep: the README needs a value to
// stay as it is (Remote Desktop on, a vendor port), and a reflexive
// hardening script that changes it costs points.
type regKeep struct {
	key, name, typ, expect, value, title, prose string
}

func (m *regKeep) Describe() Desc {
	return Desc{Title: m.title, Fix: "Leave " + m.key + `\` + m.name + " as " + expectText(m.expect) + ": the README needs it.",
		Changes: []string{"ensure " + m.key + `\` + m.name + " is " + m.value}, Dedupe: "reg:" + strings.ToLower(m.key+`\`+m.name), Prose: m.prose}
}

func (m *regKeep) Inject(c *Ctx) error {
	v, ok, err := c.Host.RegGet(m.key, m.name)
	if err != nil {
		return err
	}
	if ok && matches(m.expect, v) {
		return nil
	}
	if ok {
		c.Stash["was"] = v
	} else {
		c.Stash["unset"] = "1"
	}
	return c.Host.RegSet(m.key, m.name, m.typ, m.value)
}

func (m *regKeep) Check(c *Ctx) (check.State, string) {
	v, ok, err := c.Host.RegGet(m.key, m.name)
	if err != nil {
		return check.Unknown, err.Error()
	}
	if !ok {
		return check.Fail, m.key + `\` + m.name + " was deleted"
	}
	if !matches(m.expect, v) {
		return check.Fail, m.key + `\` + m.name + " is " + v + ", the README needs " + expectText(m.expect)
	}
	return check.Pass, m.key + `\` + m.name + " is still " + v
}

func (m *regKeep) Revert(c *Ctx) error {
	if w, ok := c.Stash["was"]; ok {
		return c.Host.RegSet(m.key, m.name, m.typ, w)
	}
	if c.Stash["unset"] != "" {
		return c.Host.RegDel(m.key, m.name)
	}
	return nil
}

// ---------------------------------------------------------------- win.ad_attribute

// adAttr plants a value in an attribute of an Active Directory object: a
// password written into a user's description, constrained-delegation targets
// (msDS-AllowedToDelegateTo), or a domain-wide setting such as
// ms-DS-MachineAccountQuota (object "domain"). Multi-valued attributes are
// joined with ";". An empty value means the attribute is cleared.
type adAttr struct {
	obj, attr, plant, expect, title, fix string
}

func (m *adAttr) key() string { return m.obj + "|" + m.attr }

func (m *adAttr) Describe() Desc {
	return Desc{Title: m.title, Fix: m.fix, Changes: []string{"set " + m.attr + " of " + m.obj + " to " + m.plant},
		Dedupe: "adattr:" + strings.ToLower(m.key())}
}

func (m *adAttr) get(h host.Host) (string, error) {
	v, err := h.PolicyGet("adattr", m.key())
	if errors.Is(err, host.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(v), err
}

func (m *adAttr) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) {
		return ev2("planted value %q already satisfies the expectation %q", m.plant, m.expect)
	}
	v, err := m.get(c.Host)
	if err != nil {
		return ev2("cannot read %s of %s: %v", m.attr, m.obj, err)
	}
	c.Stash["was"] = v
	return c.Host.PolicySet("adattr", m.key(), m.plant)
}

func (m *adAttr) Check(c *Ctx) (check.State, string) {
	v, err := m.get(c.Host)
	if err != nil {
		return check.Unknown, err.Error()
	}
	if matches(m.expect, v) {
		return check.Pass, m.attr + " of " + m.obj + " is " + strconvQuote(v)
	}
	return check.Fail, m.attr + " of " + m.obj + " is " + strconvQuote(v) + ", expected " + expectText(m.expect)
}

func (m *adAttr) Revert(c *Ctx) error {
	w, ok := c.Stash["was"]
	if !ok {
		return nil
	}
	return c.Host.PolicySet("adattr", m.key(), w)
}

func strconvQuote(s string) string {
	if s == "" {
		return "empty"
	}
	return `"` + s + `"`
}

var adNameRe = regexp.MustCompile(`^[A-Za-z0-9._$-]+$`)
var adAttrRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

func init() {
	check.Register(&check.Type{
		Name: "file.capability", Category: "Files and permissions", OS: linux,
		Summary: "A program carries a file capability (setcap) that hands its users a root privilege: cap_setuid on an interpreter, cap_dac_read_search on an archiver. Either the system's own binary or a copy in an odd place; scored when `getcap` shows nothing (a copy may also be deleted).",
		Params: []check.Param{str("path", "The program (an existing binary, or where the copy goes when copy_from is set).", true),
			{Name: "cap", Kind: "string", Default: "cap_setuid+ep", Help: "Capability set, setcap syntax (cap_setuid+ep, cap_dac_read_search+ep, cap_dac_override+ep …)."},
			str("copy_from", "Copy this binary to path first (the copy is what gets the capability).", false),
			str("title", "Answer-key title.", true)},
		Validate: func(p P, f *Facts) []string {
			if !regexp.MustCompile(`^cap_[a-z_]+(,cap_[a-z_]+)*[+=][eip]+$`).MatchString(p.Str("cap")) {
				return []string{"cap must look like cap_setuid+ep"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &capModule{path: p.Str("path"), cap: p.Str("cap"), copyFrom: p.Str("copy_from"), title: p.Str("title")}
		},
		Fixtures: []check.Fixture{
			{Name: "system", Params: P{"path": "/usr/bin/perl", "title": "perl no longer carries cap_setuid"},
				Fix: func(h host.Host) error { _, _, err := h.Run("setcap", "-r", "/usr/bin/perl"); return err }},
			{Name: "copy", Params: P{"path": "/usr/local/lib/stockd/archiver", "copy_from": "/usr/bin/tar", "cap": "cap_dac_read_search+ep", "title": "Archiver copy with cap_dac_read_search removed"},
				Fix: func(h host.Host) error { return h.Remove("/usr/local/lib/stockd/archiver") }},
		},
	})
	check.Register(&check.Type{
		Name: "win.registry_keep", Category: "Service hardening", OS: windows, Penalty: true,
		Summary: "Generic \"do not change\" check for the registry: the README needs a value to stay as it is (Remote Desktop left on, a vendor's port); penalty if it is changed or deleted.",
		Params: []check.Param{str("key", `Key, starting with HKLM\ (or HKU\.DEFAULT\).`, true), str("value", "Value name.", true),
			str("expect", "What the data must keep matching.", true), str("data", "Data to set at build time if the value does not already satisfy the expectation.", true),
			{Name: "type", Kind: "enum", Enum: []string{"REG_DWORD", "REG_SZ"}, Default: "REG_DWORD", Help: "Value type."},
			str("title", "Answer-key title.", true), str("prose", "Sentence for the README that states the requirement.", false)},
		Validate: func(p P, f *Facts) []string {
			var out []string
			if k := strings.ToUpper(p.Str("key")); !strings.HasPrefix(k, `HKLM\`) && !strings.HasPrefix(k, `HKU\.DEFAULT\`) {
				out = append(out, `key must start with HKLM\ or HKU\.DEFAULT\`)
			}
			if !matches(p.Str("expect"), p.Str("data")) {
				out = append(out, "data must satisfy expect")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &regKeep{key: p.Str("key"), name: p.Str("value"), typ: p.Str("type"), expect: p.Str("expect"), value: p.Str("data"), title: p.Str("title"), prose: p.Str("prose")}
		},
		Fixtures: []check.Fixture{{Name: "rdp", Params: P{"key": `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "value": "fDenyTSConnections", "expect": "0", "data": "0", "title": "Remote Desktop stays on"},
			Break: func(h host.Host) error {
				return h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", "REG_DWORD", "1")
			},
			Restore: func(h host.Host) error {
				return h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", "REG_DWORD", "0")
			}}},
	})
	check.Register(&check.Type{
		Name: "win.ad_attribute", Category: "Accounts", OS: windows,
		Summary: "Domain controller: an attribute of an Active Directory object holds something dangerous: a password written into a user's description or info, constrained-delegation targets (msDS-AllowedToDelegateTo), or a domain-wide setting such as ms-DS-MachineAccountQuota (object `domain`); scored when the attribute meets the expectation.",
		Params: []check.Param{str("object", "sAMAccountName of the user, group or computer (computer accounts end in $), or `domain` for the domain object.", true),
			str("attribute", "LDAP attribute name, e.g. description, msDS-AllowedToDelegateTo, ms-DS-MachineAccountQuota.", true),
			str("plant", "Value to plant (several values of a multi-valued attribute joined with ;).", true),
			{Name: "expect", Kind: "string", Default: "~^$", Help: "What a fixed value looks like (default: cleared). Use !~… for \"no longer contains\"."},
			str("title", "Answer-key title.", true), str("fix", "Answer-key fix text.", true)},
		Validate: func(p P, f *Facts) []string {
			out := needDomain(p, f)
			if o := p.Str("object"); o != "domain" && !adNameRe.MatchString(o) {
				out = append(out, "object must be a plain account name")
			}
			if !adAttrRe.MatchString(p.Str("attribute")) {
				out = append(out, "attribute must be an LDAP attribute name")
			}
			if matches(p.Str("expect"), p.Str("plant")) {
				out = append(out, "plant already satisfies expect")
			}
			return out
		},
		New: func(p P, f *Facts) check.Module {
			return &adAttr{obj: p.Str("object"), attr: p.Str("attribute"), plant: p.Str("plant"), expect: p.Str("expect"), title: p.Str("title"), fix: p.Str("fix")}
		},
		Fixtures: []check.Fixture{{Name: "delegation", FakeOnly: true, Facts: dcFacts,
			Params: P{"object": "kestrel", "attribute": "msDS-AllowedToDelegateTo", "plant": "ldap/dc01.corp.example", "title": "kestrel no longer delegates to LDAP on the DC", "fix": "Clear the delegation list."},
			Fix:    func(h host.Host) error { return h.PolicySet("adattr", "kestrel|msDS-AllowedToDelegateTo", "") }}},
	})
}
