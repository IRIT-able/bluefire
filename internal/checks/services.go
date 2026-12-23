package checks

import (
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

var svcParams = []check.Param{
	str("service", "Friendly name (ssh, apache2, vsftpd, samba, mysql, telnet, rdp, iis…) or an exact unit/service name.", true),
	str("package", "Package that provides it, if Bluefire's table does not know the service (Linux).", false),
}

func init() {
	check.Register(&check.Type{
		Name: "service.required", Category: "Services", OS: allOS, Penalty: true,
		Summary: "A critical service must stay installed, enabled and running; penalty otherwise.",
		Params:  svcParams,
		New: func(p P, f *Facts) check.Module {
			return &svcCheck{name: p.Str("service"), def: lookupSvc(f.OS, p.Str("service"), p.Str("package")), required: true}
		},
		Fixtures: []check.Fixture{
			{Name: "stopped", OS: "linux", Params: P{"service": "ssh"},
				Break:   func(h host.Host) error { return h.ServiceSet("ssh", "", host.Bool(false)) },
				Restore: func(h host.Host) error { return h.ServiceSet("ssh", "", host.Bool(true)) }},
			{Name: "stopped-bsd", OS: "freebsd", Params: P{"service": "ssh"},
				Break:   func(h host.Host) error { return h.ServiceSet("sshd", "", host.Bool(false)) },
				Restore: func(h host.Host) error { return h.ServiceSet("sshd", "", host.Bool(true)) }},
			{Name: "disabled-win", OS: "windows", Params: P{"service": "rdp"},
				Break:   func(h host.Host) error { return h.ServiceSet("TermService", host.Disabled, nil) },
				Restore: func(h host.Host) error { return h.ServiceSet("TermService", host.Auto, nil) }},
		},
	})
	check.Register(&check.Type{
		Name: "service.prohibited", Category: "Services", OS: allOS,
		Summary: "A service the README does not call for is running; scored when it is stopped and disabled, or removed. On Windows both the startup type and the running state are checked.",
		Params:  svcParams,
		Validate: func(p P, f *Facts) []string {
			for _, c := range f.CriticalServices {
				if canonSvc(c) == canonSvc(p.Str("service")) {
					return []string{"service " + p.Str("service") + " is listed under services.critical, so it cannot also be a scored removal"}
				}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			return &svcCheck{name: p.Str("service"), def: lookupSvc(f.OS, p.Str("service"), p.Str("package"))}
		},
		Fixtures: []check.Fixture{
			{Name: "stop-disable", OS: "linux", Params: P{"service": "vsftpd"},
				Fix: func(h host.Host) error { return h.ServiceSet("vsftpd", host.Disabled, host.Bool(false)) }},
			{Name: "purge", OS: "linux", Params: P{"service": "snmp"},
				Fix: func(h host.Host) error { return h.PkgRemove("snmpd") }},
			{Name: "stop-disable-bsd", OS: "freebsd", Params: P{"service": "vsftpd"},
				Fix: func(h host.Host) error { return h.ServiceSet("vsftpd", host.Disabled, host.Bool(false)) }},
			{Name: "purge-bsd", OS: "freebsd", Params: P{"service": "snmp"},
				Fix: func(h host.Host) error { return h.PkgRemove("net-snmp") }},
			{Name: "inetd-bsd", OS: "freebsd", Params: P{"service": "inetd"},
				Fix: func(h host.Host) error { return h.ServiceSet("inetd", host.Disabled, host.Bool(false)) }},
			{Name: "win", OS: "windows", Params: P{"service": "remote-registry"},
				Fix: func(h host.Host) error { return h.ServiceSet("RemoteRegistry", host.Disabled, host.Bool(false)) }},
		},
	})
}

type svcCheck struct {
	name     string
	def      svcDef
	required bool
}

func (m *svcCheck) Describe() Desc {
	ch := []string{"ensure service " + m.name + " is enabled and running"}
	if m.def.pkg != "" {
		ch = append([]string{"install package " + m.def.pkg + " if missing"}, ch...)
	}
	if m.required {
		return Desc{Title: "Critical service " + m.name + " is stopped, disabled or removed",
			Fix:     "The README names " + m.name + " as a critical service: keep it installed, enabled and running.",
			Changes: ch, Dedupe: "service:" + canonSvc(m.name), Also: m.pkgKeys()}
	}
	return Desc{Title: "Service " + m.name + " stopped and disabled (or removed)",
		Fix:     "The README does not list " + m.name + " as required. Stop and disable it (Linux: `sudo systemctl disable --now <unit>` or purge the package; Windows: set Startup type to Disabled and stop it).",
		Changes: ch, Dedupe: "service:" + canonSvc(m.name), Also: m.pkgKeys()}
}

// pkgKeys: removing the package also satisfies (or breaks) the service check.
func (m *svcCheck) pkgKeys() []string {
	var out []string
	for _, p := range strings.Fields(m.def.pkg) {
		out = append(out, "package:"+p)
	}
	return out
}

func (m *svcCheck) Inject(c *Ctx) error {
	h := c.Host
	unit, s := findSvc(h, m.def)
	if !s.Exists {
		if m.def.pkg == "" {
			return ev2("service %s does not exist on this machine and no package is known for it", m.name)
		}
		var added []string
		for _, p := range strings.Fields(m.def.pkg) {
			if ok, _, _ := h.Package(p); !ok {
				added = append(added, p)
			}
		}
		c.Stash["installed"] = strings.Join(added, " ")
		if err := h.PkgInstall(strings.Fields(m.def.pkg)...); err != nil {
			return err
		}
		if unit, s = findSvc(h, m.def); !s.Exists {
			return ev2("installed %s but found none of the units %v", m.def.pkg, m.def.units)
		}
	} else {
		c.Stash["startup"], c.Stash["active"] = s.Startup, strconv.FormatBool(s.Active)
	}
	c.Stash["unit"] = unit
	return h.ServiceSet(unit, host.Auto, host.Bool(true))
}

func (m *svcCheck) Check(c *Ctx) (check.State, string) {
	unit, s, err := readSvc(c.Host, m.def)
	if err != nil {
		return check.Unknown, unit + ": " + err.Error()
	}
	desc := ev("%s: exists=%v startup=%s running=%v", unit, s.Exists, s.Startup, s.Active)
	if m.required {
		if s.Exists && s.Active && s.Startup == host.Auto {
			return check.Pass, desc
		}
		return check.Fail, desc
	}
	if !s.Exists || (!s.Active && s.Startup != host.Auto) {
		return check.Pass, desc
	}
	// A shared super-server (inetd) may stay; removing the service's own package is a fix.
	if pk := strings.Fields(m.def.pkg); len(pk) > 1 {
		if ok, _, err := c.Host.Package(pk[0]); err == nil && !ok {
			return check.Pass, desc + "; package " + pk[0] + " is not installed"
		}
	}
	return check.Fail, desc
}

func (m *svcCheck) Revert(c *Ctx) error {
	h := c.Host
	if p := c.Stash["installed"]; p != "" {
		return h.PkgRemove(strings.Fields(p)...)
	}
	unit := c.Stash["unit"]
	if unit == "" {
		return nil
	}
	if s, _ := h.Service(unit); !s.Exists {
		return nil // removed by the competitor; nothing of ours is left to undo
	}
	return h.ServiceSet(unit, c.Stash["startup"], host.Bool(c.Stash["active"] == "true"))
}
