package checks

import (
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

func init() {
	check.Register(&check.Type{
		Name: "package.prohibited", Category: "Packages and malware", OS: unix,
		Summary: "A hacking tool, game or other unwanted package is installed; scored when it is removed.",
		Params:  []check.Param{str("package", "Package name (john, hydra, nmap, netcat-traditional, ophcrack, aircrack-ng, minetest…).", true)},
		Validate: func(p P, f *Facts) []string {
			if f.IsRequired(p.Str("package")) {
				return []string{"package " + p.Str("package") + " is listed as required software or an authorized tool, so it cannot also be a scored removal"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &pkgCheck{name: pkgName(f.Distro, p.Str("package")), bsd: f.OS == "freebsd"}
		},
		Fixtures: []check.Fixture{{Name: "hydra", Params: P{"package": "hydra"},
			Fix: func(h host.Host) error { return h.PkgRemove("hydra") }}},
	})
	check.Register(&check.Type{
		Name: "package.required", Category: "Packages and malware", OS: unix, Penalty: true,
		Summary: "Required software or an authorized tool must stay installed; penalty if it is removed.",
		Params:  []check.Param{str("package", "Package name. `firefox` becomes firefox-esr on Debian.", true)},
		New: func(p P, f *Facts) check.Module {
			return &pkgCheck{name: pkgName(f.Distro, p.Str("package")), required: true}
		},
		Fixtures: []check.Fixture{{Name: "nmap", Params: P{"package": "nmap"},
			Break: func(h host.Host) error { return h.PkgRemove("nmap") }, Restore: func(h host.Host) error { return h.PkgInstall("nmap") }}},
	})
}

type pkgCheck struct {
	name     string
	required bool
	win      bool
	bsd      bool
}

func (m *pkgCheck) Describe() Desc {
	if m.required {
		return Desc{Title: "Required software " + m.name + " was removed",
			Fix:     "The README lists " + m.name + " as required or authorized. Reinstall it.",
			Changes: []string{"install package " + m.name + " if missing"}, Dedupe: "package:" + m.name}
	}
	fix := "Remove the package: `sudo apt purge " + m.name + "`. It is not on the README's list of authorized software."
	if m.bsd {
		fix = "Remove the package: `sudo pkg delete " + m.name + "`. It is not on the README's list of authorized software."
	}
	if m.win {
		fix = "Uninstall it (Settings → Apps, or Turn Windows features on or off). It is not on the README's list of authorized software."
	}
	return Desc{Title: "Prohibited software " + m.name + " removed",
		Fix:     fix,
		Changes: []string{"install package " + m.name}, Dedupe: "package:" + m.name}
}

func (m *pkgCheck) Inject(c *Ctx) error {
	if ok, _, _ := c.Host.Package(m.name); ok {
		return nil
	}
	c.Stash["installed"] = m.name
	err := c.Host.PkgInstall(m.name)
	if err != nil && m.win && !m.required && missingWindowsInstaller(err) {
		// The check only looks at the display name. A stand-in entry is inert and still earnable.
		return c.Host.PolicySet("programstub", m.name, "1")
	}
	return err
}

func missingWindowsInstaller(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "msi_cache") || strings.Contains(s, "no installer matching")
}

func (m *pkgCheck) Check(c *Ctx) (check.State, string) {
	ok, ver, err := c.Host.Package(m.name)
	if err != nil {
		return check.Unknown, err.Error()
	}
	e := ev("package %s is not installed", m.name)
	if ok {
		e = ev("package %s %s is installed", m.name, ver)
	}
	if ok == m.required {
		return check.Pass, e
	}
	return check.Fail, e
}

func (m *pkgCheck) Revert(c *Ctx) error {
	if p := c.Stash["installed"]; p != "" {
		return c.Host.PkgRemove(p)
	}
	return nil
}

// ---- planted files ----

// plantFile writes a new file, remembering which parent directories it had to create.
func plantFile(c *Ctx, tag, path string, data []byte, mode uint32, owner string) error {
	h := c.Host
	stock := stockHomeFile(h, path) || sameContent(h, path, data)
	if host.Exists(h, path) && !emptyMailbox(h, path) && !stock {
		return ev2("%s already exists; refusing to overwrite it", path)
	}
	if stock { // Revert puts it back
		saveFile(c, tag+".stock", path)
	}
	sep := sepOf(h)
	var made []string
	for d := path[:strings.LastIndex(path, sep)]; d != "" && !host.Exists(h, d); {
		made = append(made, d)
		i := strings.LastIndex(d, sep)
		if i <= 0 {
			break
		}
		d = d[:i]
	}
	if err := h.WriteFile(path, data, mode); err != nil {
		return err
	}
	c.Stash[tag+".path"] = path
	c.Stash[tag+".dirs"] = strings.Join(made, "\n")
	if owner != "" {
		if _, ok := host.FindUser(h, owner); ok {
			for _, p := range append([]string{path}, made...) {
				g := owner
				if h.OS() == "windows" {
					g = ""
				}
				h.Chown(p, owner, g)
			}
		}
	}
	return nil
}

// emptyMailbox reports whether path is an empty mailbox in /var/mail. FreeBSD's `pw useradd -m` creates one with every
// new account, so a scenario that plants that account's mail finds the file already there.
func emptyMailbox(h host.Host, path string) bool {
	if !strings.HasPrefix(path, "/var/mail/") {
		return false
	}
	fi, err := h.Stat(path)
	return err == nil && !fi.IsDir && fi.Size == 0
}

// sameContent reports whether path already holds exactly the content to be planted: a package's own sample file that a
// scenario asks about (a default login, a test client). Nothing is lost by writing it, and revert leaves it there.
func sameContent(h host.Host, path string, data []byte) bool {
	fi, err := h.Stat(path)
	if err != nil || fi.IsDir || fi.Size != int64(len(data)) || len(data) == 0 {
		return false
	}
	cur, err := h.ReadFile(path)
	return err == nil && string(cur) == string(data)
}

// stockHomeFile reports whether path is a start-up file in a home folder that is still exactly the copy every new
// account gets (FreeBSD: /usr/share/skel/dot.mailrc -> ~/.mailrc; Linux: /etc/skel/.bashrc -> ~/.bashrc, and Mint's
// /etc/skel/.config/... -> ~/.config/...). Nobody has written in it, so a scenario may plant its own version. An edited
// one is left alone.
func stockHomeFile(h host.Host, path string) bool {
	us, _ := h.Users()
	for _, u := range us {
		if u.Home == "" || u.Home == "/" || !strings.HasPrefix(path, u.Home+"/.") {
			continue
		}
		rel := path[len(u.Home)+1:]
		cur, err := h.ReadFile(path)
		if err != nil {
			return false
		}
		for _, skel := range []string{"/usr/share/skel/dot" + rel, "/etc/skel/" + rel} {
			if b, err := h.ReadFile(skel); err == nil && string(b) == string(cur) {
				return true
			}
		}
	}
	return false
}

// unplantFile removes a planted file and any directories created for it that are now empty.
func unplantFile(c *Ctx, tag string) error {
	p := c.Stash[tag+".path"]
	if p == "" {
		return nil
	}
	if _, ok := c.Stash[tag+".stock"]; ok { // it replaced a new account's stock file
		return restoreFile(c, tag+".stock", p)
	}
	if err := c.Host.Remove(p); err != nil {
		return err
	}
	for _, d := range strings.Split(c.Stash[tag+".dirs"], "\n") {
		if d == "" {
			continue
		}
		if names, err := c.Host.List(d); err == nil && len(names) == 0 {
			c.Host.Remove(d)
		}
	}
	return nil
}

// ownerOfPath guesses the user whose home contains path.
func ownerOfPath(h host.Host, path string) string {
	us, _ := h.Users()
	best := ""
	for _, u := range us {
		if u.Home != "" && u.Home != "/" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(u.Home)+sepOf(h)) && len(u.Home) > len(best) {
			best = u.Name
		}
	}
	return best
}
