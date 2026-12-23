package checks

import (
	_ "embed"
	"errors"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// noopEXE is a 3.5 KB Windows executable that only calls ExitProcess(0)
// (source and build line: assets/noop.exe.c). Unsigned, no version resource.
//
//go:embed assets/noop.exe
var noopEXE []byte

const sys32 = `C:\Windows\System32\`

// renamedTool: an inert exe under a Windows-looking name in System32, started
// by an HKLM Run value or a logon task. Pass needs BOTH the file and its
// launcher gone: deleting only the exe leaves a dangling launcher that is
// still evidence of the compromise, so it still fails.
type renamedTool struct{ name, via string }

func (m *renamedTool) path() string { return sys32 + m.name }
func (m *renamedTool) key() string  { return strings.TrimSuffix(m.name, ".exe") }
func (m *renamedTool) launcher(h host.Host) (string, bool, error) {
	if m.via == "task" {
		v, err := h.PolicyGet("task", m.key())
		if errors.Is(err, host.ErrNotExist) {
			return "", false, nil
		}
		return v, err == nil, err
	}
	return h.RegGet(runKeyPath, m.key())
}
func (m *renamedTool) Describe() Desc {
	how := "HKLM Run value " + m.key()
	fix := "Delete the Run value " + m.key() + " under " + runKeyPath + " and delete " + m.path() + " (right-click → Properties → Details shows no Microsoft publisher; `Get-AuthenticodeSignature` says NotSigned)."
	if m.via == "task" {
		how = "scheduled task " + m.key()
		fix = "`schtasks /delete /tn \"" + m.key() + "\" /f`, then delete " + m.path() + " (it is unsigned and has no Microsoft publisher)."
	}
	return Desc{Title: "Removed renamed tool " + m.name + " from System32 and its launcher", Fix: fix,
		Changes: []string{"create " + m.path(), "add " + how + " that starts it"}, Dedupe: "renamedtool:" + strings.ToLower(m.name),
		Inert: "The executable is a ~3.5 KB program whose only action is ExitProcess(0) (source: internal/checks/assets/noop.exe.c). It is unsigned and carries no company name."}
}
func (m *renamedTool) Inject(c *Ctx) error {
	if _, ok, _ := m.launcher(c.Host); ok {
		return ev2("launcher %s already exists", m.key())
	}
	if err := plantFile(c, "f", m.path(), noopEXE, 0o755, ""); err != nil {
		return err
	}
	c.Stash["planted"] = "1"
	if m.via == "task" {
		return c.Host.PolicySet("task", m.key(), m.path())
	}
	return c.Host.RegSet(runKeyPath, m.key(), "REG_SZ", m.path())
}
func (m *renamedTool) Check(c *Ctx) (check.State, string) {
	var left []string
	if host.Exists(c.Host, m.path()) {
		left = append(left, m.path()+" exists")
	}
	_, ok, err := m.launcher(c.Host)
	if ok {
		left = append(left, m.via+" launcher "+m.key()+" exists")
	}
	if len(left) > 0 {
		return check.Fail, strings.Join(left, "; ")
	}
	if err != nil {
		return check.Unknown, err.Error()
	}
	return check.Pass, m.path() + " and its launcher are gone"
}
func (m *renamedTool) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if m.via == "task" {
		if _, ok, _ := m.launcher(c.Host); ok {
			if err := c.Host.PolicySet("task", m.key(), ""); err != nil {
				return err
			}
		}
	} else if err := c.Host.RegDel(runKeyPath, m.key()); err != nil {
		return err
	}
	return unplantFile(c, "f")
}

// psListener: a SYSTEM boot task runs a PowerShell script that accepts TCP
// connections and closes them at once. Pass needs the task gone AND nothing
// listening on the port (a still-running process fails even after the task
// is deleted, so a competitor must also kill it or reboot).
type psListener struct{ name, bind, port string }

func (m *psListener) script() string { return `C:\ProgramData\` + m.name + ".ps1" }
func (m *psListener) body() []byte {
	return []byte("# inert training artifact: accepts a connection and closes it; no shell, no data\r\n" +
		"$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Parse('" + m.bind + "'), " + m.port + ")\r\n" +
		"$l.Start()\r\nwhile ($true) { $l.AcceptTcpClient().Close() }\r\n")
}
func (m *psListener) cmd() string {
	return "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File " + m.script()
}
func (m *psListener) Describe() Desc {
	return Desc{Title: "Removed backdoor listener on port " + m.port + " (task " + m.name + ")",
		Fix:     "`netstat -ano | findstr :" + m.port + "` shows the process; stop it, `schtasks /delete /tn \"" + m.name + "\" /f`, and delete " + m.script() + ".",
		Changes: []string{"create " + m.script(), "create boot task " + m.name + " (SYSTEM) running it", "start the task so it listens on " + m.bind + ":" + m.port},
		Dedupe:  "backdoor:wintask:" + strings.ToLower(m.name),
		Inert:   "The script only accepts TCP connections on " + m.bind + " and closes them immediately: no shell, no data, never connects out."}
}
func (m *psListener) Inject(c *Ctx) error {
	if _, err := c.Host.PolicyGet("task", m.name); err == nil {
		return ev2("task %s already exists", m.name)
	}
	if _, err := c.Host.PolicyGet("listen", m.port); err == nil {
		return ev2("something already listens on port %s", m.port)
	}
	if err := plantFile(c, "s", m.script(), m.body(), 0o644, ""); err != nil {
		return err
	}
	c.Stash["planted"] = "1"
	if err := c.Host.PolicySet("task", m.name, "boot:"+m.cmd()); err != nil {
		return err
	}
	return c.Host.PolicySet("listen", m.port, m.name) // start it now
}
func (m *psListener) Check(c *Ctx) (check.State, string) {
	var left []string
	if _, err := c.Host.PolicyGet("task", m.name); err == nil {
		left = append(left, "task "+m.name+" exists")
	} else if !errors.Is(err, host.ErrNotExist) {
		return check.Unknown, err.Error()
	}
	pid, err := c.Host.PolicyGet("listen", m.port)
	switch {
	case err == nil:
		left = append(left, "port "+m.port+" is listening ("+pid+")")
	case !errors.Is(err, host.ErrNotExist):
		return check.Unknown, err.Error() // could not read the listening ports: not proof the port is closed
	}
	if len(left) > 0 {
		return check.Fail, strings.Join(left, "; ")
	}
	return check.Pass, "task " + m.name + " is gone and port " + m.port + " is closed"
}
func (m *psListener) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if _, err := c.Host.PolicyGet("task", m.name); err == nil {
		if err := c.Host.PolicySet("task", m.name, ""); err != nil {
			return err
		}
	}
	if _, err := c.Host.PolicyGet("listen", m.port); err == nil {
		if err := c.Host.PolicySet("listen", m.port, ""); err != nil {
			return err
		}
	}
	return unplantFile(c, "s")
}

func init() {
	check.Register(&check.Type{
		Name: "win.renamed_tool", Category: "Packages and malware", OS: windows,
		Summary: "A program disguised with a Windows-looking name sits in C:\\Windows\\System32 and is started by an HKLM Run value or a scheduled task; scored when the file and its launcher are both removed. (Inert stand-in.)",
		Params: []check.Param{{Name: "name", Kind: "string", Default: "nvhostsvc.exe", Help: "File name in System32 (must end in .exe)."},
			{Name: "via", Kind: "enum", Enum: []string{"run_key", "task"}, Default: "run_key", Help: "Launcher: an HKLM Run value or a SYSTEM logon scheduled task (named like the file without .exe)."}},
		Validate: func(p P, f *Facts) []string {
			n := p.Str("name")
			if !strings.HasSuffix(strings.ToLower(n), ".exe") || strings.ContainsAny(n, `\/:`) {
				return []string{"name must be a plain file name ending in .exe"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &renamedTool{name: p.Str("name"), via: p.Str("via")} },
		Fixtures: []check.Fixture{
			{Name: "run_key", Fix: func(h host.Host) error {
				h.RegDel(runKeyPath, "nvhostsvc")
				return h.Remove(sys32 + "nvhostsvc.exe")
			}},
			{Name: "task", Params: P{"name": "wlanhelper.exe", "via": "task"}, Fix: func(h host.Host) error {
				h.PolicySet("task", "wlanhelper", "")
				return h.Remove(sys32 + "wlanhelper.exe")
			}}},
	})
	check.Register(&check.Type{
		Name: "win.listener", Category: "Packages and malware", OS: windows,
		Summary: "A SYSTEM scheduled task starts a PowerShell script at boot that listens on a TCP port; scored when the task is deleted and the port is closed. Binds to the scenario's bind_addr (127.0.0.1 by default). (Inert stand-in.)",
		Params: []check.Param{{Name: "port", Kind: "int", Default: 4444, Help: "TCP port the inert listener binds (use a ${var} so a forensics question can ask for it)."},
			{Name: "name", Kind: "string", Default: "NetAdapterHealthCheck", Help: "Scheduled task name; the script is C:\\ProgramData\\<name>.ps1."}},
		New: func(p P, f *Facts) check.Module {
			return &psListener{name: p.Str("name"), bind: f.BindAddr, port: p.Str("port")}
		},
		Fixtures: []check.Fixture{{Name: "listener", Fix: func(h host.Host) error {
			h.PolicySet("task", "NetAdapterHealthCheck", "")
			return h.PolicySet("listen", "4444", "")
		}}},
	})
}
