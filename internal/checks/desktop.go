package checks

import (
	"errors"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
	"bluefire/internal/seal"
)

func init() {
	check.Register(&check.Type{
		Name: "desktop.dconf", Category: "Desktop and system settings", OS: linux,
		Summary: "A desktop setting of the (you) user is insecure (screen lock off, no idle timeout…); scored when the dconf key meets the expectation.",
		Params: []check.Param{str("key", "dconf path, e.g. /org/gnome/desktop/screensaver/lock-enabled (Cinnamon: /org/cinnamon/desktop/screensaver/lock-enabled).", true),
			str("expect", "Expected value: `true`, or a comparison such as `<=900` for a uint32 delay.", true),
			str("plant", "Value to plant in GVariant syntax: `false`, `uint32 0`.", true),
			str("default", "Value the desktop uses when the key is unset (leave empty to treat unset as failing).", false),
			str("title", "Answer-key title (optional).", false)},
		New: func(p P, f *Facts) check.Module {
			return &dconfCheck{p.Str("key"), p.Str("expect"), p.Str("plant"), p.Str("default"), p.Str("title"), f.You}
		},
		Fixtures: []check.Fixture{{Name: "lock", Params: P{"key": "/org/gnome/desktop/screensaver/lock-enabled", "expect": "true", "plant": "false", "default": "true"},
			Fix: func(h host.Host) error {
				return h.PolicySet("dconf:kestrel", "/org/gnome/desktop/screensaver/lock-enabled", "true")
			}}},
	})
	check.Register(&check.Type{
		Name: "dm.unchanged", Category: "Desktop and system settings", OS: linux, Penalty: true,
		Summary: "The README says the display manager must stay as it is; penalty if the default display manager is changed or removed.",
		New: func(p P, f *Facts) check.Module {
			return &unchanged{file: "/etc/X11/default-display-manager", what: "display manager"}
		},
		Fixtures: []check.Fixture{{Name: "swap", Setup: func(h host.Host) error {
			return h.WriteFile("/etc/X11/default-display-manager", []byte("/usr/sbin/lightdm\n"), 0o644)
		}, Break: func(h host.Host) error {
			return h.WriteFile("/etc/X11/default-display-manager", []byte("/usr/sbin/gdm3\n"), 0o644)
		}, Restore: func(h host.Host) error {
			return h.WriteFile("/etc/X11/default-display-manager", []byte("/usr/sbin/lightdm\n"), 0o644)
		}}},
	})
	check.Register(&check.Type{
		Name: "timezone.unchanged", Category: "Desktop and system settings", OS: linux, Penalty: true,
		Summary: "The system time zone must not be changed; penalty if it is.",
		New: func(p P, f *Facts) check.Module {
			return &unchanged{file: "/etc/timezone", what: "time zone", tz: true}
		},
		Fixtures: []check.Fixture{{Name: "tz", Setup: func(h host.Host) error {
			return h.WriteFile("/etc/timezone", []byte("America/Chicago\n"), 0o644)
		}, Break: func(h host.Host) error { return h.WriteFile("/etc/timezone", []byte("Asia/Tokyo\n"), 0o644) },
			Restore: func(h host.Host) error { return h.WriteFile("/etc/timezone", []byte("America/Chicago\n"), 0o644) }}},
	})
}

type dconfCheck struct{ key, expect, plant, def, title, user string }

func gv(s string) string {
	return strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "uint32 ")), "'")
}

func (m *dconfCheck) Describe() Desc {
	t := m.title
	if t == "" {
		t = ev("Desktop setting %s is %s", m.key[strings.LastIndex(m.key, "/")+1:], expectText(m.expect))
	}
	return Desc{Title: t, Fix: ev("In the desktop's Settings (Privacy → Screen Lock / Power), or `gsettings`/`dconf write %s <value>` as %s, make the value %s.", m.key, m.user, expectText(m.expect)),
		Changes: []string{ev("dconf write %s %s (as %s)", m.key, m.plant, m.user)}, Dedupe: "dconf:" + m.key}
}
func (m *dconfCheck) Inject(c *Ctx) error {
	if matches(m.expect, gv(m.plant)) {
		return ev2("planted value already satisfies the expectation")
	}
	dom := "dconf:" + m.user
	if cur, err := c.Host.PolicyGet(dom, m.key); err == nil {
		c.Stash["was"] = cur
	}
	return c.Host.PolicySet(dom, m.key, m.plant)
}
func (m *dconfCheck) Check(c *Ctx) (check.State, string) {
	v, err := c.Host.PolicyGet("dconf:"+m.user, m.key)
	if err != nil && !errors.Is(err, host.ErrNotExist) {
		return check.Unknown, err.Error() // could not read the setting: not proof it is at its default
	}
	if err != nil || v == "" {
		if m.def == "" {
			return check.Fail, m.key + " is not set"
		}
		v = m.def
	}
	if matches(m.expect, gv(v)) {
		return check.Pass, m.key + " = " + v
	}
	return check.Fail, ev("%s = %s, expected %s", m.key, v, expectText(m.expect))
}
func (m *dconfCheck) Revert(c *Ctx) error {
	return c.Host.PolicySet("dconf:"+m.user, m.key, c.Stash["was"])
}

// unchanged penalizes any change to a small system file's content.
type unchanged struct {
	file, what string
	tz         bool
}

func (m *unchanged) read(h host.Host) string {
	if s := strings.TrimSpace(host.ReadString(h, m.file)); s != "" || !m.tz {
		return s
	}
	out, _, _ := h.Run("readlink", "-f", "/etc/localtime")
	if t := strings.TrimSpace(out); strings.HasPrefix(t, "/usr/share/zoneinfo/") {
		return strings.TrimPrefix(t, "/usr/share/zoneinfo/")
	}
	// /etc/localtime is a plain file: compare its content instead
	if b, err := h.ReadFile("/etc/localtime"); err == nil && len(b) > 0 {
		return "tzdata:" + seal.SHA256Hex(b)[:16]
	}
	return ""
}
func (m *unchanged) Describe() Desc {
	return Desc{Title: "The " + m.what + " was changed", Fix: "The README says the " + m.what + " must stay as it was. Put it back.",
		Changes: []string{"record the current " + m.what + " (" + m.file + ")"}, Dedupe: "unchanged:" + m.file,
		Prose: "Do not change the " + m.what + " of this machine; other systems depend on it staying as it is."}
}
func (m *unchanged) Inject(c *Ctx) error {
	v := m.read(c.Host)
	if v == "" {
		return ev2("cannot determine the current %s (%s is missing)", m.what, m.file)
	}
	c.Stash["value"] = v
	return nil
}
func (m *unchanged) Check(c *Ctx) (check.State, string) {
	want, ok := c.Stash["value"]
	if !ok {
		return check.Unknown, "no recorded value"
	}
	got := m.read(c.Host)
	if got == want {
		return check.Pass, m.what + " is still " + want
	}
	return check.Fail, ev("%s is %q, was %q at build time", m.what, got, want)
}
func (m *unchanged) Revert(c *Ctx) error { return nil }
