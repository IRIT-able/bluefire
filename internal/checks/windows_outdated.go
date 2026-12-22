package checks

import (
	"regexp"
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

func init() {
	check.Register(&check.Type{
		Name: "program.outdated", Category: "Packages and malware", OS: windows,
		Summary: "A program the README says must be kept up to date is installed at an old version; scored when the installed version is at least min_version. Not installed counts as not fixed (uninstalling earns nothing). Needs the old installer in msi_cache.",
		Params: []check.Param{
			str("name", "Display name (part of it is enough) as shown in Add/Remove Programs, e.g. `7-Zip`.", true),
			str("min_version", "Scored when the installed version is at least this (dotted numbers, e.g. `23.01`).", true),
			str("installer", "Old installer in msi_cache (file name or name without extension, e.g. `7z1900-x64`); must match exactly one .msi/.exe by name prefix or substring.", true)},
		Validate: func(p P, f *Facts) []string {
			var e []string
			if _, ok := parseVersion(p.Str("min_version")); !ok {
				e = append(e, "min_version "+strconv.Quote(p.Str("min_version"))+" is not a dotted numeric version like 23.01")
			}
			if f.IsRequired(p.Str("name")) {
				e = append(e, p.Str("name")+" is listed as required software or an authorized tool, so it cannot also be a scored update")
			}
			return e
		},
		New: func(p P, f *Facts) check.Module {
			return &progOutdated{p.Str("name"), p.Str("min_version"), strings.TrimSuffix(strings.TrimSuffix(p.Str("installer"), ".msi"), ".exe")}
		},
		Fixtures: []check.Fixture{{Name: "upgrade", FakeOnly: true, Params: P{"name": "7-Zip", "min_version": "23.01", "installer": "7-Zip"},
			Fix: func(h host.Host) error { h.(*host.Fake).SetPkgVersion("7-Zip", "23.01"); return nil }}},
	})
}

type progOutdated struct{ name, min, installer string }

func (m *progOutdated) Describe() Desc {
	return Desc{Title: "Updated " + m.name + " to version " + m.min + " or newer",
		Fix:     "Update " + m.name + " to " + m.min + " or newer (its built-in updater or the vendor's installer). The README says it must be kept up to date; uninstalling it does not score.",
		Changes: []string{"install the old " + m.name + " from msi_cache (" + m.installer + ")"}, Dedupe: "program-version:" + strings.ToLower(m.name)}
}

func (m *progOutdated) Installer() string { return m.installer }

func (m *progOutdated) Inject(c *Ctx) error {
	ok, ver, err := c.Host.Package(m.name)
	if err != nil {
		return err
	}
	if ok { // already present: only usable if it is already old; we leave it alone
		if !versionAtLeast(ver, m.min) {
			return nil
		}
		return ev2("%s %s is already installed at or above min_version %s; the base image must not have a new copy", m.name, ver, m.min)
	}
	if err := c.Host.PkgInstall(m.installer); err != nil {
		return ev2("cannot install the old %s (is %q in packages.msi_cache?): %v", m.name, m.installer, err)
	}
	c.Stash["installed"] = "1"
	ok, ver, err = c.Host.Package(m.name)
	if err != nil || !ok {
		return ev2("installed %q but no program named %q appeared (check the name): %v", m.installer, m.name, err)
	}
	if versionAtLeast(ver, m.min) {
		return ev2("installer %q gave %s %s, which already satisfies min_version %s", m.installer, m.name, ver, m.min)
	}
	return nil
}

func (m *progOutdated) Check(c *Ctx) (check.State, string) {
	ok, ver, err := c.Host.Package(m.name)
	if err != nil {
		return check.Unknown, err.Error()
	}
	if !ok {
		return check.Fail, m.name + " is not installed"
	}
	if _, parsed := parseVersion(ver); !parsed {
		return check.Unknown, ev("%s has an unreadable version %q", m.name, ver)
	}
	if versionAtLeast(ver, m.min) {
		return check.Pass, ev("%s is at %s (needs %s)", m.name, ver, m.min)
	}
	return check.Fail, ev("%s is still at %s (needs %s)", m.name, ver, m.min)
}

func (m *progOutdated) Revert(c *Ctx) error {
	if c.Stash["installed"] == "" {
		return nil
	}
	return c.Host.PkgRemove(m.name)
}

var verRe = regexp.MustCompile(`\d+(?:\.\d+)*`)

// parseVersion pulls the dotted numeric version out of a string such as
// "7-Zip 19.00 (x64)": the first number containing a dot, else the first number.
func parseVersion(s string) ([]int, bool) {
	all := verRe.FindAllString(s, -1)
	pick := ""
	for _, a := range all {
		if strings.Contains(a, ".") {
			pick = a
			break
		}
	}
	if pick == "" && len(all) > 0 {
		pick = all[0]
	}
	if pick == "" {
		return nil, false
	}
	var v []int
	for _, part := range strings.Split(pick, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		v = append(v, n)
	}
	return v, true
}

// versionAtLeast reports have >= want, numerically per segment (missing = 0).
// Unparseable input is never "at least".
func versionAtLeast(have, want string) bool {
	h, ok1 := parseVersion(have)
	w, ok2 := parseVersion(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < len(h) || i < len(w); i++ {
		var a, b int
		if i < len(h) {
			a = h[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return a > b
		}
	}
	return true
}
