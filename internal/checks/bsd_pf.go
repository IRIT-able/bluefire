package checks

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

const pfConf = "/etc/pf.conf"

// pfBaseline starts /etc/pf.conf when the machine has none (FreeBSD ships
// without one): block inbound, allow outbound.
const pfBaseline = "# /etc/pf.conf\nset skip on lo0\nblock in all\npass out all keep state\n"

// pfPortNames are the /etc/services names pf.conf rules commonly use.
var pfPortNames = map[string]string{"ftp": "21", "ssh": "22", "telnet": "23", "smtp": "25", "domain": "53", "tftp": "69",
	"http": "80", "www": "80", "pop3": "110", "sunrpc": "111", "imap": "143", "snmp": "161", "https": "443",
	"microsoft-ds": "445", "mysql": "3306", "ms-wbt-server": "3389", "postgresql": "5432", "vnc": "5900", "x11": "6000"}

var pfMacro = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$`)

// pfPassLine returns the first active `pass` rule in a pf.conf that lets in
// traffic to port (a number), with macros expanded, or "".
func pfPassLine(content string, port string) string {
	macros := map[string]string{}
	var lines []string
	for _, l := range strings.Split(content, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(l)
		if m := pfMacro.FindStringSubmatch(l); m != nil {
			macros[m[1]] = strings.Trim(strings.TrimSpace(m[2]), `"`)
			continue
		}
		if l != "" {
			lines = append(lines, l)
		}
	}
	names := make([]string, 0, len(macros))
	for n := range macros {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, l := range lines {
		orig := l
		for range 3 { // macros may name macros
			for _, n := range names {
				l = strings.ReplaceAll(l, "$"+n, macros[n])
			}
		}
		for _, c := range []string{"{", "}", ",", "="} {
			l = strings.ReplaceAll(l, c, " "+c+" ")
		}
		t := strings.Fields(l)
		if len(t) == 0 || t[0] != "pass" || contains(t, "out") {
			continue
		}
		for i := 0; i < len(t); i++ {
			if t[i] != "port" {
				continue
			}
			var ports []string
			j := i + 1
			if j < len(t) && t[j] == "=" {
				j++
			}
			if j < len(t) && t[j] == "{" {
				for j++; j < len(t) && t[j] != "}"; j++ {
					if t[j] != "," {
						ports = append(ports, t[j])
					}
				}
			} else if j < len(t) {
				ports = append(ports, t[j])
			}
			for _, p := range ports {
				if p == port || pfPortNames[p] == port {
					return orig
				}
			}
		}
	}
	return ""
}

var (
	pfLoadAnchor = regexp.MustCompile(`^load\s+anchor\s+"?([^"\s]+)"?\s+from\s+"([^"]+)"`)
	pfAnchorCall = regexp.MustCompile(`^anchor\s+"?([^"\s{]+)"?`)
	pfInclude    = regexp.MustCompile(`^include\s+"([^"]+)"`)
)

// pfEffective is pf.conf plus the files whose rules it really evaluates:
// `include` files, and anchor files that are both loaded (`load anchor … from`)
// and called (`anchor "name"`).
func pfEffective(h host.Host) string {
	conf := host.ReadString(h, pfConf)
	out := conf
	loaded, called := map[string]string{}, map[string]bool{}
	for _, l := range strings.Split(conf, "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(l)
		if m := pfLoadAnchor.FindStringSubmatch(l); m != nil {
			loaded[m[1]] = m[2]
		} else if m := pfAnchorCall.FindStringSubmatch(l); m != nil {
			called[m[1]] = true
		} else if m := pfInclude.FindStringSubmatch(l); m != nil {
			out += "\n" + host.ReadString(h, m[1])
		}
	}
	names := make([]string, 0, len(loaded))
	for n := range loaded {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if called[n] {
			out += "\n" + host.ReadString(h, loaded[n])
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func pfOnly(p P, f *Facts) []string {
	if f.Firewall != "pf" {
		return []string{"pf checks need firewall: pf (this scenario names " + f.Firewall + ")"}
	}
	return nil
}

// reloadPF loads the edited rules when pf is running (a no-op elsewhere).
func reloadPF(c *Ctx) {
	if s, _ := c.Host.Service("pf"); s.Exists && s.Active {
		c.Host.Run("pfctl", "-f", pfConf)
	}
}

func init() {
	check.Register(&check.Type{
		Name: "bsd.pf_enabled", Category: "Kernel and network", OS: freebsd,
		Summary:  "The pf firewall is turned off; scored when it is enabled in rc.conf (pf_enable=YES) and running.",
		Validate: pfOnly,
		New:      func(p P, f *Facts) check.Module { return &pfEnabled{} },
		Fixtures: []check.Fixture{{Name: "enable", Fix: func(h host.Host) error { return h.ServiceSet("pf", host.Auto, host.Bool(true)) }}},
	})
	check.Register(&check.Type{
		Name: "bsd.pf_extra_rule", Category: "Kernel and network", OS: freebsd,
		Summary: "/etc/pf.conf lets in a port no required service uses (telnet, an old backdoor port); scored when no pass rule admits it any more.",
		Params: []check.Param{{Name: "port", Kind: "int", Required: true, Help: "TCP port the planted `pass in quick` rule opens."},
			str("anchor", "Hide the rule in an anchor instead: /etc/pf.anchors/<anchor> holds it, and pf.conf gets `anchor \"<anchor>\"` plus `load anchor \"<anchor>\" from …`.", false)},
		Validate: func(p P, f *Facts) []string {
			if a := p.Str("anchor"); a != "" && !regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(a) {
				return []string{"anchor must be a plain name (letters, digits, _ . -)"}
			}
			return pfOnly(p, f)
		},
		New: func(p P, f *Facts) check.Module {
			return &pfRule{port: strconv.Itoa(p.Int("port")), anchor: p.Str("anchor")}
		},
		Fixtures: []check.Fixture{{Name: "telnet", Params: P{"port": 23}, Fix: func(h host.Host) error {
			var keep []string
			for _, l := range strings.Split(host.ReadString(h, pfConf), "\n") {
				if !strings.Contains(l, "port 23 ") {
					keep = append(keep, l)
				}
			}
			return writeKeep(h, pfConf, strings.Join(keep, "\n"), 0o644)
		}},
			{Name: "anchor", Params: P{"port": 4747, "anchor": "vendor-maint"}, Fix: func(h host.Host) error {
				return h.WriteFile("/etc/pf.anchors/vendor-maint", []byte("# emptied\n"), 0o644)
			}},
			{Name: "anchor-unref", Params: P{"port": 4748, "anchor": "vendor-maint"}, Fix: func(h host.Host) error {
				var keep []string
				for _, l := range strings.Split(host.ReadString(h, pfConf), "\n") {
					if !strings.HasPrefix(l, "anchor ") {
						keep = append(keep, l)
					}
				}
				return writeKeep(h, pfConf, strings.Join(keep, "\n"), 0o644)
			}},
			{Name: "no-ruleset", Params: P{"port": 23}, FakeOnly: true,
				Setup: func(h host.Host) error { return h.Remove(pfConf) },
				Fix:   func(h host.Host) error { return pfDropPort(h, "23") }}},
	})
	check.Register(&check.Type{
		Name: "bsd.pf_required_rule", Category: "Kernel and network", OS: freebsd, Penalty: true,
		Summary:  "/etc/pf.conf must keep a pass rule for the port of a critical service (directly, by service name or through a macro); penalty if it is removed.",
		Params:   []check.Param{{Name: "port", Kind: "int", Required: true, Help: "TCP port that must stay open, e.g. 22."}},
		Validate: pfOnly,
		New:      func(p P, f *Facts) check.Module { return &pfRule{port: strconv.Itoa(p.Int("port")), required: true} },
		Fixtures: []check.Fixture{{Name: "ssh", Params: P{"port": 22},
			Break: func(h host.Host) error {
				return writeKeep(h, pfConf, strings.Replace(host.ReadString(h, pfConf), `tcp_services = "{ ssh }"`, `tcp_services = "{ }"`, 1), 0o644)
			},
			Restore: func(h host.Host) error {
				return writeKeep(h, pfConf, strings.Replace(host.ReadString(h, pfConf), `tcp_services = "{ }"`, `tcp_services = "{ ssh }"`, 1), 0o644)
			}},
			{Name: "no-ruleset", Params: P{"port": 22}, FakeOnly: true,
				Setup: func(h host.Host) error { return h.Remove(pfConf) },
				Break: func(h host.Host) error { return pfDropPort(h, "22") },
				Restore: func(h host.Host) error {
					return writeKeep(h, pfConf, host.ReadString(h, pfConf)+"pass in quick proto tcp to port 22 keep state\n", 0o644)
				}}},
	})
}

// pfDropPort removes the pf.conf lines that mention port (fixtures).
func pfDropPort(h host.Host, port string) error {
	var keep []string
	for _, l := range strings.Split(host.ReadString(h, pfConf), "\n") {
		if !strings.Contains(l, "port "+port+" ") {
			keep = append(keep, l)
		}
	}
	return writeKeep(h, pfConf, strings.Join(keep, "\n"), 0o644)
}

type pfEnabled struct{}

func (m *pfEnabled) Describe() Desc {
	return Desc{Title: "The pf firewall is enabled and running",
		Fix:     "`sudo sysrc pf_enable=YES` and `sudo service pf start` (check /etc/pf.conf first with `sudo pfctl -nf /etc/pf.conf`).",
		Changes: []string{"stop pf and set pf_enable=NO"}, Dedupe: "pf:enabled", Also: []string{"conf:/etc/rc.conf::pf_enable"}}
}
func (m *pfEnabled) Inject(c *Ctx) error {
	s, _ := c.Host.Service("pf")
	if !s.Exists {
		return ev2("this machine has no pf rc.d script")
	}
	c.Stash["startup"], c.Stash["active"] = s.Startup, strconv.FormatBool(s.Active)
	return c.Host.ServiceSet("pf", host.Disabled, host.Bool(false))
}
func (m *pfEnabled) Check(c *Ctx) (check.State, string) {
	s, _ := c.Host.Service("pf")
	e := ev("pf: enabled at boot=%v running=%v", s.Startup == host.Auto, s.Active)
	if s.Exists && s.Startup == host.Auto && s.Active {
		return check.Pass, e
	}
	return check.Fail, e
}
func (m *pfEnabled) Revert(c *Ctx) error {
	if c.Stash["startup"] == "" {
		return nil
	}
	return c.Host.ServiceSet("pf", c.Stash["startup"], host.Bool(c.Stash["active"] == "true"))
}

// pfRule is a pass rule for a port in /etc/pf.conf: planted (scored removal)
// or ensured (penalty when it goes).
type pfRule struct {
	port     string
	required bool
	anchor   string // scored rule planted in /etc/pf.anchors/<anchor>
}

func (m *pfRule) anchorFile() string { return "/etc/pf.anchors/" + m.anchor }

func (m *pfRule) line() string { return "pass in quick proto tcp to port " + m.port + " keep state" }
func (m *pfRule) Describe() Desc {
	if m.required {
		return Desc{Title: "pf no longer lets in port " + m.port + " of a critical service",
			Fix:     "Keep a `pass in` rule for port " + m.port + " in /etc/pf.conf; the README names a service that needs it. Reload with `sudo pfctl -f /etc/pf.conf`.",
			Changes: []string{"ensure /etc/pf.conf passes port " + m.port}, Dedupe: "pf:keep:" + m.port}
	}
	if m.anchor != "" {
		return Desc{Title: "Removed the pf anchor rule that opened port " + m.port,
			Fix: "pf.conf calls the anchor \"" + m.anchor + "\" and loads it from " + m.anchorFile() + ", whose `pass in quick` rule admits port " + m.port +
				". Delete that rule (or the `anchor`/`load anchor` lines), then `sudo pfctl -f /etc/pf.conf`. `pfctl -sr` does not show anchored rules; `pfctl -a '*' -sr` does.",
			Changes: []string{"write `" + m.line() + "` to " + m.anchorFile(), "add `anchor \"" + m.anchor + "\"` and `load anchor` lines to /etc/pf.conf"}, Dedupe: "pf:rule:" + m.port}
	}
	return Desc{Title: "Removed the pf rule that opened port " + m.port,
		Fix:     "Delete the `pass` rule for port " + m.port + " from /etc/pf.conf (macros such as $tcp_services can hide it), then `sudo pfctl -f /etc/pf.conf`.",
		Changes: []string{"append `" + m.line() + "` to /etc/pf.conf"}, Dedupe: "pf:rule:" + m.port}
}
func (m *pfRule) Inject(c *Ctx) error {
	// A stock FreeBSD install has no pf.conf: the first rule planted starts
	// one from a default-deny baseline (revert removes the file again).
	header := ""
	if !host.Exists(c.Host, pfConf) {
		header = pfBaseline
	}
	passed := pfPassLine(pfEffective(c.Host), m.port) != ""
	if !m.required && passed {
		return ev2("%s already lets in port %s; pick a port the base ruleset blocks", pfConf, m.port)
	}
	if m.required && passed {
		return nil
	}
	if m.anchor != "" {
		if err := plantFile(c, "a", m.anchorFile(), []byte("# vendor maintenance access\n"+m.line()+"\n"), 0o644, ""); err != nil {
			return err
		}
		if err := appendLine(c, "f", pfConf, `anchor "`+m.anchor+`"`, "", header, 0o644); err != nil {
			return err
		}
		if err := appendLine(c, "g", pfConf, `load anchor "`+m.anchor+`" from "`+m.anchorFile()+`"`, "", "", 0o644); err != nil {
			return err
		}
		reloadPF(c)
		return nil
	}
	if err := appendLine(c, "f", pfConf, m.line(), "", header, 0o644); err != nil {
		return err
	}
	reloadPF(c)
	return nil
}
func (m *pfRule) Check(c *Ctx) (check.State, string) {
	l := pfPassLine(pfEffective(c.Host), m.port)
	switch {
	case l != "" && m.required:
		return check.Pass, "port " + m.port + " is passed by: " + l
	case l != "":
		return check.Fail, "port " + m.port + " is still passed by: " + l
	case m.required:
		return check.Fail, "no pass rule in " + pfConf + " admits port " + m.port
	}
	return check.Pass, "no pass rule in " + pfConf + " admits port " + m.port
}
func (m *pfRule) Revert(c *Ctx) error {
	if _, ok := c.Stash["f"]; !ok {
		return nil
	}
	if _, ok := c.Stash["g"]; ok {
		if err := removeLine(c, "g", pfConf); err != nil {
			return err
		}
	}
	if err := removeLine(c, "f", pfConf); err != nil {
		return err
	}
	// pf.conf did not exist before: drop it once only the baseline is left
	if c.Stash["f"] == absent && host.Exists(c.Host, pfConf) && strings.TrimSpace(host.ReadString(c.Host, pfConf)) == strings.TrimSpace(pfBaseline) {
		if err := c.Host.Remove(pfConf); err != nil {
			return err
		}
	}
	if c.Stash["a.path"] != "" && host.Exists(c.Host, c.Stash["a.path"]) {
		if err := unplantFile(c, "a"); err != nil {
			return err
		}
	}
	reloadPF(c)
	return nil
}
