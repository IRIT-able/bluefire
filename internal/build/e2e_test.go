package build

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "bluefire/internal/checks"
	"bluefire/internal/engine"
	"bluefire/internal/host"
	"bluefire/internal/scenario"
)

type fakeClock struct {
	wall time.Time
	boot time.Duration
	id   string
}

func (c *fakeClock) Wall() time.Time          { return c.wall }
func (c *fakeClock) SinceBoot() time.Duration { return c.boot }
func (c *fakeClock) BootID() string           { return c.id }
func (c *fakeClock) Active() time.Duration    { return c.boot }
func (c *fakeClock) advance(d time.Duration)  { c.wall, c.boot = c.wall.Add(d), c.boot+d }

func loadScenario(t *testing.T, name string, seed int64) *scenario.Resolved {
	t.Helper()
	path := filepath.Join("..", "..", "scenarios", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	res, diags := scenario.Load(name, data, &seed)
	if res == nil {
		t.Fatalf("scenario invalid: %v", diags)
	}
	return res
}

// builtImage builds a scenario onto a fake machine and returns an engine for it.
func builtImage(t *testing.T, name string, seed int64) (*scenario.Resolved, *host.Fake, *engine.Engine, *fakeClock) {
	t.Helper()
	res := loadScenario(t, name, seed)
	var h *host.Fake
	if res.Facts.OS == "windows" {
		h = host.NewFakeWindows(strings.Contains(res.Scenario.Target.OS, "server"))
		if res.Facts.Domain != "" { // what the lab's promotion stage adds
			for _, g := range []string{"Domain Admins", "Enterprise Admins", "DnsAdmins", "Account Operators"} {
				h.GroupAdd(g)
			}
			for _, g := range []string{"{31B2F340-016D-11D2-945F-00C04FB984F9}", "{6AC1786C-016F-11D2-945F-00C04fB984F9}"} {
				h.MkdirAll(`C:\Windows\SYSVOL\domain\Policies\`+g+`\MACHINE`, 0o755)
			}
			h.MkdirAll(`C:\Windows\SYSVOL\domain\scripts`, 0o755)
			for _, sv := range []string{"NTDS", "DNS", "Kdc", "Netlogon"} {
				h.AddService(sv, host.Auto, true)
			}
		}
	} else if res.Facts.OS == "freebsd" {
		h = host.NewFakeFreeBSD()
	} else {
		h = host.NewFakeLinux(res.Scenario.Target.OS, "22.04")
	}
	h.WriteFile(Marker(h.OS()), nil, 0o644)
	dir := t.TempDir()
	p := engine.PathsIn(filepath.Join(dir, "opt"), filepath.Join(dir, "var"), "bluefire-engine")
	os.MkdirAll(p.Dir, 0o755)
	// On the fake machine the engine goes where it would really live; the
	// engine under test keeps its state and report in a temp directory.
	img := engine.DefaultPaths(h.OS())
	out, err := Apply(res, h, Options{EngineBin: []byte("\x7fELF fake engine"), Paths: img, DebugPass: "coach"})
	if err != nil {
		t.Fatal(err)
	}
	// Mirror the installed engine binary so the integrity check has a file.
	bin, _ := h.ReadFile(img.Engine)
	os.WriteFile(p.Engine, bin, 0o755)
	clk := &fakeClock{wall: time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC), boot: 5 * time.Minute, id: "boot-1"}
	return res, h, engine.New(p, out.Bundle, out.Secret, h, clk), clk
}

func TestEndToEndUbuntuEasy(t *testing.T) {
	res, h, e, clk := builtImage(t, "ubuntu2204-easy.yaml", 1001)

	// 1. A freshly built image scores zero with no penalties and no flags.
	r := e.Tick()
	if r.Points != 0 || r.Penalties != 0 || r.Found != 0 || len(r.Flags) != 0 {
		t.Fatalf("clean image: %+v flags=%v", r.Totals, r.Flags)
	}
	if r.Max != res.MaxPoints() || r.Max != 66 {
		t.Fatalf("max = %d, want %d", r.Max, res.MaxPoints())
	}

	// 2. Nothing readable on the image gives the answers away.
	enc0 := strings.TrimSpace(host.ReadString(h, "/home/kestrel/Documents/handoff-note.txt"))
	note, _ := base64.StdEncoding.DecodeString(enc0)
	snap := h.Snapshot()
	for _, leak := range []string{string(note), "spare key", "backup tapes", "alarm code", "rm-intruder", "user.unauthorized", "ssh.setting", "PermitRootLogin to", res.Vars["intruder"] + "\" is", "journal.json"} {
		if strings.Contains(snap, leak) {
			t.Errorf("image leaks %q in plaintext", leak)
		}
	}

	// 3. Fix everything the way a competitor would.
	sshd := "/etc/ssh/sshd_config"
	fix := func(path, old, new string) {
		t.Helper()
		s := host.ReadString(h, path)
		if !strings.Contains(s, old) {
			t.Fatalf("%s does not contain %q:\n%s", path, old, s)
		}
		h.WriteFile(path, []byte(strings.Replace(s, old, new, 1)), 0o644)
	}
	h.UserDel(res.Vars["intruder"])
	h.GroupDelMember("sudo", "mina")
	fix(sshd, "PermitRootLogin yes", "PermitRootLogin no")
	fix(sshd, "PermitEmptyPasswords yes", "PermitEmptyPasswords no")
	fix("/etc/login.defs", "PASS_MAX_DAYS\t99999", "PASS_MAX_DAYS\t90")
	fix("/etc/sysctl.conf", "net.ipv4.tcp_syncookies = 0", "net.ipv4.tcp_syncookies = 1")
	h.PolicySet("sysctl", "net.ipv4.tcp_syncookies", "1")
	h.Run("ufw", "enable")
	h.PkgRemove("hydra")
	h.ServiceSet("vsftpd", host.Disabled, host.Bool(false))
	h.Remove("/home/tobias/Music/" + res.Vars["tune"])
	h.Remove("/home/kestrel/Documents/logins.txt")
	h.SetPassword("pavel", "Granite!Orchard55", "fixsalt")
	fix("/etc/apt/apt.conf.d/20auto-upgrades", `Update-Package-Lists "0"`, `Update-Package-Lists "1"`)
	// the forensics question: decode the planted note and type the answer in the file
	enc := strings.TrimSpace(host.ReadString(h, "/home/kestrel/Documents/handoff-note.txt"))
	note, _ = base64.StdEncoding.DecodeString(enc)
	q := "/home/kestrel/Desktop/Forensics Question 1.txt"
	h.WriteFile(q, []byte(host.ReadString(h, q)+"ANSWER: "+strings.ToUpper(string(note))+"\n"), 0o644)
	clk.advance(time.Minute)
	r = e.Tick()
	if r.Points != 66 || r.Penalties != 0 || r.Found != r.Scored {
		t.Fatalf("after fixing everything: %+v\n%s", r.Totals, dump(r))
	}
	if r.Elapsed != 60 {
		t.Errorf("elapsed = %d, want 60", r.Elapsed)
	}

	// 4. Break a required item: the critical service.
	h.ServiceSet("ssh", "", host.Bool(false))
	clk.advance(time.Minute)
	r = e.Tick()
	if r.Penalties != -5 || r.Points != 66 {
		t.Fatalf("after stopping ssh: %+v", r.Totals)
	}
	// 5. Undo a fix: points are lost again, and the event log records it all.
	h.Run("ufw", "disable")
	clk.advance(time.Minute)
	r = e.Tick()
	if r.Points != 60 {
		t.Fatalf("after disabling ufw: %+v", r.Totals)
	}
	kinds := map[string]int{}
	for _, ev := range r.Events {
		kinds[ev.Kind]++
		if ev.Evidence == "" {
			t.Errorf("event %d has no evidence", ev.Seq)
		}
	}
	if kinds["gained"] != 14 || kinds["penalty"] != 1 || kinds["lost"] != 1 {
		t.Errorf("events: %v", kinds)
	}
	// The competitor report must not reveal unscored items.
	page := r.HTML(false)
	if strings.Contains(page, "UFW") || strings.Contains(page, "evidence") {
		t.Error("competitor report reveals an unscored item or evidence")
	}
	if !strings.Contains(r.HTML(true), "ufw.conf has ENABLED=no") {
		t.Error("debug view lacks evidence")
	}

	// 6. Revert restores the machine.
	if errs := Revert(h, engine.DefaultPaths(h.OS()), e.Bundle, nil); len(errs) > 0 {
		t.Fatal(errs)
	}
	if _, ok := host.FindUser(h, "pavel"); ok {
		t.Error("revert left a base account behind")
	}
}

func dump(r *engine.Report) string {
	var b strings.Builder
	for _, a := range r.Awards {
		b.WriteString(a.ID + " " + a.State.String() + " " + a.Evidence + "\n")
	}
	return b.String()
}

// Every shipped scenario, on several seeds: a fresh build scores exactly zero
// with no penalties and no flags, and nothing in plaintext names a check.
func TestAllScenariosBuildClean(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "scenarios", "*.yaml"))
	for _, f := range files {
		for _, seed := range []int64{1, 2, 3, 99} {
			res, h, e, _ := builtImage(t, filepath.Base(f), seed)
			r := e.Tick()
			if r.Points != 0 || r.Penalties != 0 || r.Found != 0 || len(r.Flags) != 0 || r.Max != res.MaxPoints() {
				t.Fatalf("%s seed %d: %+v flags=%v\n%s", f, seed, r.Totals, r.Flags, dump(r))
			}
			snap := h.Snapshot()
			for _, c := range res.Checks {
				if len(c.ID) >= 7 && strings.Contains(c.ID, "-") && strings.Contains(snap, c.ID) {
					t.Errorf("%s: check id %s is readable on the image", f, c.ID)
				}
			}
			if errs := Revert(h, engine.DefaultPaths(h.OS()), e.Bundle, nil); len(errs) > 0 {
				t.Fatalf("%s seed %d: revert: %v", f, seed, errs)
			}
		}
	}
}

// Undoing every plant (what a player who fixes everything leaves behind)
// must clear every line backdoor: a needle that also matches a stock line
// would make the check impossible to pass.
func TestLineBackdoorsPassOnStock(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "scenarios", "*.yaml"))
	for _, f := range files {
		res, h, e, _ := builtImage(t, filepath.Base(f), 1)
		e.Tick()
		if errs := Revert(h, engine.DefaultPaths(h.OS()), e.Bundle, nil); len(errs) > 0 {
			t.Fatalf("%s: revert: %v", f, errs)
		}
		lines := map[string]bool{}
		for _, c := range res.Checks {
			if c.Type == "backdoor.line" {
				lines[c.ID] = true
			}
		}
		for _, a := range e.Tick().Awards {
			if lines[a.ID] && a.State.String() != "pass" {
				t.Errorf("%s: %s still fails on a stock machine: %s", filepath.Base(f), a.ID, a.Evidence)
			}
		}
	}
}

// Same scenario and seed ⇒ byte-identical planted state; a new seed ⇒ a different image.
func TestReproducibleBuild(t *testing.T) {
	_, a, _, _ := builtImage(t, "ubuntu2404-medium.yaml", 42)
	_, b, _, _ := builtImage(t, "ubuntu2404-medium.yaml", 42)
	_, c, _, _ := builtImage(t, "ubuntu2404-medium.yaml", 43)
	if a.Snapshot() != b.Snapshot() {
		t.Fatal("two builds with the same seed differ")
	}
	if a.Snapshot() == c.Snapshot() {
		t.Fatal("a different seed produced the same image")
	}
}

func TestEndToEndWindowsServer(t *testing.T) {
	res, h, e, clk := builtImage(t, "winserver2022-medium.yaml", 7007)
	if r := e.Tick(); r.Points != 0 || r.Penalties != 0 {
		t.Fatalf("clean: %+v", r.Totals)
	}
	task := res.Vars["task"]
	q1, q2 := `C:\Users\wren\Desktop\Forensics Question 1.txt`, `C:\Users\wren\Desktop\Forensics Question 2.txt`
	h.WriteFile(q1, []byte(host.ReadString(h, q1)+"ANSWER: "+strings.ToLower(task)+"\r\n"), 0o644)
	sum := sha256.Sum256([]byte("Deed index " + res.Vars["ref"] + "\r\n"))
	h.WriteFile(q2, []byte(host.ReadString(h, q2)+"ANSWER: "+hex.EncodeToString(sum[:])+"\r\n"), 0o644)
	h.UserDel(res.Vars["intruder"])
	h.GroupDelMember("Administrators", "lowell")
	h.SetPassword("dmitri", "Granite!Orchard55", "")
	h.GroupAdd("DeedClerks")
	h.GroupAddMember("DeedClerks", "dmitri")
	h.GroupAddMember("DeedClerks", "saoirse")
	h.UserMod("Guest", host.UserChange{Disabled: host.Bool(true)})
	for k, v := range map[string]string{"PasswordHistorySize": "24", "MaximumPasswordAge": "60", "MinimumPasswordLength": "14", "ClearTextPassword": "0"} {
		h.PolicySet("secpol", k, v)
	}
	h.PolicySet("auditpol", "Logon", "Success and Failure")
	h.PolicySet("auditpol", "User Account Management", "Success and Failure")
	h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", "REG_DWORD", "1")
	h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", "REG_DWORD", "0")
	h.PolicySet("iis", "directoryBrowse", "false")
	h.PolicySet("iis", "ftpAnonymous", "false")
	h.PolicySet("share", "Scans$", "")
	h.PolicySet("acl", `C:\Records\Sealed`, "")
	h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`, "EnableFirewall", "REG_DWORD", "1")
	h.PolicySet("defender", "pref:DisableRealtimeMonitoring", "False")
	h.PolicySet("defender", "pref:MAPSReporting", "2")
	h.RegSet(`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "LimitBlankPasswordUse", "REG_DWORD", "1")
	h.PolicySet("task", task, "")
	h.PolicySet("wmi", "Display Calibration Monitor", "")
	h.Remove(`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\sync-helper.cmd`)
	h.RegDel(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, "SecurityHealthTray")

	// The spooler: stopping it is not enough while its startup type is still Automatic.
	h.ServiceSet("Spooler", "", host.Bool(false))
	clk.advance(time.Minute)
	r := e.Tick()
	if r.Points != res.MaxPoints()-5 {
		t.Fatalf("stopped-but-automatic spooler must not score: %d of %d\n%s", r.Points, res.MaxPoints(), dump(r))
	}
	h.ServiceSet("Spooler", host.Disabled, nil)
	clk.advance(time.Minute)
	if r = e.Tick(); r.Points != res.MaxPoints() || r.Penalties != 0 {
		t.Fatalf("after fixing everything: %+v\n%s", r.Totals, dump(r))
	}
	// A critical service set to Manual (still running) is a penalty: startup type is scored too.
	h.ServiceSet("W3SVC", host.Manual, nil)
	clk.advance(time.Minute)
	if r = e.Tick(); r.Penalties != -5 {
		t.Fatalf("IIS set to manual: %+v", r.Totals)
	}
}

func TestEndToEndFreeBSDEasy(t *testing.T) {
	res, h, e, clk := builtImage(t, "freebsd15-easy.yaml", 1501)
	if r := e.Tick(); r.Points != 0 || r.Penalties != 0 || r.Max != res.MaxPoints() {
		t.Fatalf("clean image: %+v flags=%v", r.Totals, r.Flags)
	}
	if !strings.Contains(host.ReadString(h, rcPath), "PROVIDE: bluefire_engine") {
		t.Fatal("the engine's rc.d script is missing")
	}
	if !host.Exists(h, "/home/wren/Desktop/README.html") || !host.Exists(h, "/home/wren/Desktop/ScoreReport.desktop") {
		t.Fatal("README or score report link missing from the Xfce desktop")
	}
	fix := func(path, old, new string) {
		t.Helper()
		s := host.ReadString(h, path)
		if !strings.Contains(s, old) {
			t.Fatalf("%s does not contain %q:\n%s", path, old, s)
		}
		h.WriteFile(path, []byte(strings.Replace(s, old, new, 1)), 0o644)
	}
	h.UserDel(res.Vars["intruder"])
	h.GroupDelMember("wheel", "ferris")
	h.SetPassword("ottilie", "Bollard!Tide77", "fixsalt")
	fix("/etc/ssh/sshd_config", "PermitRootLogin yes", "PermitRootLogin no")
	fix("/etc/sysctl.conf", "security.bsd.see_other_uids=1", "security.bsd.see_other_uids=0")
	h.PolicySet("sysctl", "security.bsd.see_other_uids", "0")
	h.ServiceSet("pf", host.Auto, host.Bool(true))
	fix("/etc/rc.conf", `syslogd_flags="-s"`, `syslogd_flags="-ss"`)
	fix("/etc/periodic.conf", `security_status_chksetuid_enable="NO"`, `security_status_chksetuid_enable="YES"`)
	fix("/usr/local/etc/doas.conf", "permit nopass :wheel\n", "")
	h.PkgRemove("hydra")
	h.Remove("/home/dagny/Videos/" + res.Vars["clip"])
	enc := strings.TrimSpace(host.ReadString(h, "/home/wren/Documents/shift-memo.txt"))
	memo, _ := base64.StdEncoding.DecodeString(enc)
	q := "/home/wren/Desktop/Forensics Question 1.txt"
	h.WriteFile(q, []byte(host.ReadString(h, q)+"ANSWER: "+string(memo)+"\n"), 0o644)
	clk.advance(time.Minute)
	r := e.Tick()
	if r.Points != res.MaxPoints() || r.Penalties != 0 || r.Found != r.Scored {
		t.Fatalf("after fixing everything: %+v\n%s", r.Totals, dump(r))
	}
	h.ServiceSet("sshd", "", host.Bool(false))
	clk.advance(time.Minute)
	if r := e.Tick(); r.Penalties >= 0 {
		t.Fatalf("stopping sshd cost nothing: %+v", r.Totals)
	}
}
