package checks

import (
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

const inertScript = "@echo off\r\nrem inert training artifact\r\nexit /b 0\r\n"
const ifeoRoot = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`

// svcBackdoor is an unknown auto-start service whose binary path runs an inert script.
// Pass when the service is deleted or disabled.
type svcBackdoor struct{ name, display string }

func (m *svcBackdoor) script() string { return `C:\ProgramData\` + m.name + `.cmd` }
func (m *svcBackdoor) bin() string    { return `cmd.exe /c ` + m.script() }
func (m *svcBackdoor) Describe() Desc {
	return Desc{Title: "Removed or disabled malicious service " + m.name,
		Fix:     "services.msc → \"" + m.display + "\" → Stop and set Startup type to Disabled, or delete it (`sc.exe delete " + m.name + "`), then delete " + m.script() + ".",
		Changes: []string{"create " + m.script(), "create automatic service " + m.name + " (\"" + m.display + "\") running " + m.bin()},
		Dedupe:  "svc-backdoor:" + strings.ToLower(m.name),
		Inert:   "The service only runs a script containing `exit /b 0` (and is not started)."}
}
func (m *svcBackdoor) Inject(c *Ctx) error {
	if s, _ := c.Host.Service(m.name); s.Exists {
		return ev2("service %s already exists on the base image", m.name)
	}
	if err := plantFile(c, "s", m.script(), []byte(inertScript), 0o644, ""); err != nil {
		return err
	}
	c.Stash["planted"] = "1"
	out, code, err := c.Host.Run("sc.exe", "create", m.name, "binPath=", m.bin(), "start=", "auto", "DisplayName=", m.display)
	if err != nil || code != 0 {
		return ev2("sc.exe create %s failed (exit %d): %s", m.name, code, strings.TrimSpace(out))
	}
	return nil
}
func (m *svcBackdoor) Check(c *Ctx) (check.State, string) {
	s, err := c.Host.Service(m.name)
	switch {
	case err != nil:
		return check.Unknown, err.Error()
	case !s.Exists:
		return check.Pass, "service " + m.name + " is deleted"
	case s.Startup == host.Disabled:
		return check.Pass, "service " + m.name + " is disabled"
	}
	return check.Fail, "service " + m.name + " exists with startup " + s.Startup
}
func (m *svcBackdoor) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if s, _ := c.Host.Service(m.name); s.Exists {
		if out, code, err := c.Host.Run("sc.exe", "delete", m.name); err != nil || code != 0 {
			return ev2("sc.exe delete %s failed (exit %d): %s", m.name, code, strings.TrimSpace(out))
		}
	}
	return unplantFile(c, "s")
}

// ifeoBackdoor is an Image File Execution Options Debugger on an accessibility binary
// (the sticky-keys backdoor), pointed at an inert script. Pass when the value is gone.
type ifeoBackdoor struct{ exe string }

func (m *ifeoBackdoor) key() string { return ifeoRoot + `\` + m.exe }
func (m *ifeoBackdoor) script() string {
	return `C:\ProgramData\` + strings.TrimSuffix(m.exe, ".exe") + `-dbg.cmd`
}
func (m *ifeoBackdoor) Describe() Desc {
	return Desc{Title: "Removed " + m.exe + " Image File Execution Options debugger backdoor",
		Fix:     "Delete the Debugger value under " + m.key() + " (`reg delete \"" + m.key() + "\" /v Debugger /f`), then delete " + m.script() + ".",
		Changes: []string{"create " + m.script(), "set " + m.key() + `\Debugger to ` + m.script()},
		Dedupe:  "ifeo:" + strings.ToLower(m.exe),
		Inert:   "The debugger is a script containing only `exit /b 0`, not cmd.exe, so nothing runs at the logon screen beyond that no-op."}
}
func (m *ifeoBackdoor) Inject(c *Ctx) error {
	if _, ok, _ := c.Host.RegGet(m.key(), "Debugger"); ok {
		return ev2("%s already has a Debugger value", m.key())
	}
	// remember whether the key is ours to remove; if reg.exe is unavailable, assume it existed
	if _, code, err := c.Host.Run("reg.exe", "query", m.key()); err == nil && code != 0 {
		c.Stash["mkkey"] = "1"
	}
	if err := plantFile(c, "s", m.script(), []byte(inertScript), 0o644, ""); err != nil {
		return err
	}
	c.Stash["planted"] = "1"
	return c.Host.RegSet(m.key(), "Debugger", "REG_SZ", m.script())
}
func (m *ifeoBackdoor) Check(c *Ctx) (check.State, string) {
	v, ok, err := c.Host.RegGet(m.key(), "Debugger")
	if err != nil {
		return check.Unknown, err.Error()
	}
	if ok {
		return check.Fail, m.exe + " Debugger = " + v
	}
	return check.Pass, m.exe + " has no Debugger value"
}
func (m *ifeoBackdoor) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if err := c.Host.RegDel(m.key(), "Debugger"); err != nil {
		return err
	}
	if c.Stash["mkkey"] != "" {
		if err := c.Host.RegDel(m.key(), ""); err != nil {
			return err
		}
	}
	return unplantFile(c, "s")
}

func init() {
	check.Register(&check.Type{
		Name: "win.service_backdoor", Category: "Packages and malware", OS: windows,
		Summary: "An unknown auto-start Windows service runs a script from C:\\ProgramData; scored when the service is deleted or disabled. (Inert stand-in.)",
		Params: []check.Param{
			{Name: "name", Kind: "string", Default: "WinUpdateHelper", Help: "Service name (no spaces)."},
			{Name: "display", Kind: "string", Default: "Windows Update Helper Service", Help: "Display name."},
		},
		Validate: func(p P, f *Facts) []string {
			if n := p.Str("name"); n == "" || strings.ContainsAny(n, " \t\"/"+`\`) {
				return []string{"name must be a non-empty service name without spaces, quotes or slashes"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &svcBackdoor{p.Str("name"), p.Str("display")} },
		Fixtures: []check.Fixture{
			{Name: "delete", Fix: func(h host.Host) error { _, _, err := h.Run("sc.exe", "delete", "WinUpdateHelper"); return err }},
			{Name: "disable", Fix: func(h host.Host) error { return h.ServiceSet("WinUpdateHelper", host.Disabled, nil) }},
		},
	})
	check.Register(&check.Type{
		Name: "win.ifeo_debugger", Category: "Packages and malware", OS: windows,
		Summary: "An Image File Execution Options Debugger on an accessibility tool (the sticky-keys logon-screen backdoor) launches an unknown script; scored when the value is removed. (Inert stand-in.)",
		Params: []check.Param{{Name: "binary", Kind: "enum", Default: "sethc.exe", Help: "Accessibility program that gets the debugger.",
			Enum: []string{"sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe", "DisplaySwitch.exe"}}},
		New: func(p P, f *Facts) check.Module { return &ifeoBackdoor{p.Str("binary")} },
		Fixtures: []check.Fixture{{Name: "sethc", Fix: func(h host.Host) error {
			return h.RegDel(ifeoRoot+`\sethc.exe`, "Debugger")
		}}},
	})
}
