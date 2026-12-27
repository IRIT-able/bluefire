// Package build applies a resolved scenario to a machine and installs the
// scoring engine. Everything goes through host.Host, so the whole pipeline
// also runs against the in-memory fake.
package build

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/docs"
	"bluefire/internal/engine"
	"bluefire/internal/host"
	"bluefire/internal/scenario"
	"bluefire/internal/seal"
)

// Marker is the file whose presence says "this machine is a disposable practice VM".
func Marker(goos string) string {
	if goos == "windows" {
		return `C:\bluefire-practice-vm`
	}
	return "/etc/bluefire-practice-vm"
}

type Options struct {
	EngineBin []byte       // the bluefire-engine binary for the target
	Paths     engine.Paths // where the engine lives on the image
	DebugPass string       // enables the coach debug view when not empty
	NoReview  bool         // leave the answer key off the image: the review page then shows results only
	Cleanup   []string     // extra files to delete at finalize (scenario file, builder binary)
	KeepTools bool         // skip log/history cleanup (for debugging a scenario)
	Start     bool         // start the engine now instead of at the next boot (testing)
	Log       io.Writer
}

// Result is what a build produced.
type Result struct {
	Bundle *seal.Bundle
	Secret []byte
}

const journalName = "journal.json"

func logf(o *Options, format string, a ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, format+"\n", a...)
	}
}

// order returns the checks in injection order. Forensics questions go last
// because they describe state planted by the other checks. The checks that
// change APT's sources go right before them: with the security repository off,
// a package whose libraries are already here in the security version cannot be
// installed any more.
func order(cs []scenario.CheckDef) []scenario.CheckDef {
	rank := func(t string) int {
		switch {
		case strings.HasPrefix(t, "forensics."):
			return 2
		case t == "apt.security_repo" || t == "apt.rogue_source":
			return 1
		}
		return 0
	}
	out := append([]scenario.CheckDef(nil), cs...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i].Type) < rank(out[j].Type) })
	return out
}

// Apply plants the scenario on h and installs the engine.
func Apply(res *scenario.Resolved, h host.Host, o Options) (_ *Result, err error) {
	if !host.Exists(h, Marker(h.OS())) {
		return nil, fmt.Errorf("refusing to build: %s does not exist.\nBluefire deliberately weakens the machine it runs on. Create that file inside a disposable practice VM to confirm this is one", Marker(h.OS()))
	}
	if h.OS() != res.Facts.OS {
		return nil, fmt.Errorf("scenario targets %s but this machine runs %s", res.Scenario.Target.OS, h.OS())
	}
	if len(o.EngineBin) == 0 {
		return nil, fmt.Errorf("no engine binary given")
	}
	// One long-lived PowerShell for the whole build on Windows (host.Windows.StartWorker): a build runs a
	// few hundred scripts, and each start of its own powershell.exe costs 1-5 s on a practice VM.
	if w, ok := h.(interface {
		StartWorker()
		StopWorker()
	}); ok {
		w.StartWorker()
		defer w.StopWorker()
	}
	// Answer-free progress for a lab monitor (engine.Status): stage and counts, never a check ID.
	status := host.Join(h, o.Paths.Data, engine.StatusName)
	progress := func(stage string, done int) {
		j, _ := json.Marshal(engine.Status{Stage: stage, Done: done, Total: len(res.Checks)})
		h.WriteFile(status, j, 0o644)
	}
	defer func() {
		if err != nil {
			progress("failed", 0)
		}
	}()
	stash := map[string]map[string]string{"": {}}
	journal := host.Join(h, o.Paths.Data, journalName)
	saveJournal := func() {
		j, _ := json.Marshal(stash)
		h.WriteFile(journal, j, 0o600)
	}
	var done []scenario.CheckDef
	undo := func() {
		for i := len(done) - 1; i >= 0; i-- {
			if m, _ := scenario.Module(&done[i], &res.Facts); m != nil {
				m.Revert(&check.Ctx{Host: h, Stash: stash[done[i].ID]})
			}
		}
		revertBase(h, stash[""])
		h.Remove(journal)
	}

	logf(&o, "== accounts")
	progress("accounts", 0)
	if err := applyBase(res, h, stash[""], &o); err != nil {
		revertBase(h, stash[""])
		return nil, fmt.Errorf("base setup: %w", err)
	}
	saveJournal()

	for i, c := range order(res.Checks) {
		m, _ := scenario.Module(&c, &res.Facts)
		stash[c.ID] = map[string]string{}
		logf(&o, "== %s (%s)", c.ID, c.Type)
		progress("checks", i+1)
		ctx := &check.Ctx{Host: h, Stash: stash[c.ID], Rand: res.Source.Stream("check/" + c.ID)}
		done = append(done, c)
		if err := m.Inject(ctx); err != nil {
			undo()
			return nil, fmt.Errorf("check %s (%s): inject failed: %w (everything applied so far was reverted)", c.ID, c.Type, err)
		}
		saveJournal()
	}

	defender := false
	for _, c := range res.Checks {
		defender = defender || strings.HasPrefix(c.Type, "win.defender")
	}
	if d, ok := h.(interface{ WaitDefender() error }); ok && defender {
		if err := d.WaitDefender(); err != nil {
			logf(&o, "  %v", err) // the pass below names the checks that need it
		}
	}

	// Sanity pass: straight after injection every scored check must fail and
	// every penalty check must pass, otherwise the image would start with free
	// points or a standing penalty. The checks only read, so it runs as one
	// scoring pass, the way the engine scores: each distinct system query runs
	// once (on Windows a PowerShell start each, 1-5 s, about forty per pass).
	var bad []string
	var down []scenario.CheckDef // required services that do not run
	if p, ok := h.(interface{ BeginPass() }); ok {
		p.BeginPass()
	}
	for _, c := range res.Checks {
		m, t := scenario.Module(&c, &res.Facts)
		// Check with sealed params, exactly as the engine will.
		cc := c
		if t.Seal != nil {
			cc.Params = t.Seal(t.WithDefaults(c.Params))
			m, _ = scenario.Module(&cc, &res.Facts)
		}
		st, evd := m.Check(&check.Ctx{Host: h, Stash: stash[c.ID]})
		want := check.Fail
		if t.Penalty {
			want = check.Pass
		}
		if st != want {
			bad = append(bad, fmt.Sprintf("  %s (%s): expected %v right after build, got %v: %s", c.ID, c.Type, want, st, evd))
			if c.Type == "service.required" {
				down = append(down, c)
			}
		}
	}
	if p, ok := h.(interface{ EndPass() }); ok {
		p.EndPass() // undo() and what follows change the system again: read it live
	}
	for _, c := range down { // before undo: afterwards nobody can tell why
		unit := stash[c.ID]["unit"]
		if unit == "" {
			unit, _ = c.Params["service"].(string)
		}
		if why := serviceWhy(h, unit); why != "" {
			bad = append(bad, "  what "+unit+" says when it is started once more:", why)
		}
	}
	if len(bad) > 0 {
		undo()
		return nil, fmt.Errorf("the built image would not start in the expected state (reverted):\n%s", strings.Join(bad, "\n"))
	}

	logf(&o, "== README")
	progress("README", len(res.Checks))
	if err := writeReadme(res, h); err != nil {
		undo()
		return nil, err
	}

	logf(&o, "== scoring engine")
	progress("scoring engine", len(res.Checks))
	secret := res.Source.Stream("image-secret").Bytes(32)
	bin := seal.AppendTrailer(o.EngineBin, secret[:16])
	b := &seal.Bundle{Version: 1, ScenarioID: res.Scenario.ID, Name: res.Scenario.Name, Facts: res.Facts,
		Groups: res.Groups, Stash: stash, Engine: res.Scenario.Engine, EngineSHA: seal.SHA256Hex(bin)}
	for _, c := range res.Checks {
		if t := check.Lookup(c.Type); t != nil && t.Seal != nil {
			c.Params = t.Seal(t.WithDefaults(c.Params))
		}
		b.Checks = append(b.Checks, c)
	}
	if o.DebugPass != "" {
		b.DebugHash = seal.HashAnswer(o.DebugPass, res.Source.Stream("debug-salt").Hex(8))
	}
	if !o.NoReview {
		b.Review = seal.Seal(seal.ReviewKey(secret), []byte(docs.AnswerKeyHTML(res)))
	}
	if err := installEngine(h, o.Paths, bin, secret, b, res, o.Start); err != nil {
		undo()
		return nil, fmt.Errorf("installing the engine: %w", err)
	}
	h.Remove(journal)
	if !o.KeepTools {
		// The worker logs its exit (event 403, with its whole command line) in the PowerShell log:
		// end it before cleanup clears that log. Cleanup's own scripts start their own processes.
		if w, ok := h.(interface{ StopWorker() }); ok {
			w.StopWorker()
		}
		logf(&o, "== cleanup")
		progress("cleanup", len(res.Checks))
		cleanup(h, &o)
		for _, c := range res.Checks {
			m, _ := scenario.Module(&c, &res.Facts)
			if ac, ok := m.(check.AfterCleanup); ok {
				if err := ac.AfterCleanup(&check.Ctx{Host: h, Stash: stash[c.ID]}); err != nil {
					logf(&o, "warning: %s: re-planting evidence after cleanup failed: %v", c.ID, err)
				}
			}
		}
	}
	return &Result{Bundle: b, Secret: secret}, nil
}

// applyBase makes the accounts the README talks about exist.
func applyBase(res *scenario.Resolved, h host.Host, st map[string]string, o *Options) error {
	sc := res.Scenario
	var created []string
	defer func() { st["created_users"] = strings.Join(created, ",") }()
	ensure := func(name string) (bool, error) {
		if _, ok := host.FindUser(h, name); ok {
			return false, nil
		}
		if err := h.UserAdd(host.UserSpec{Name: name, UID: -1}); err != nil {
			return false, err
		}
		created = append(created, name)
		return true, nil
	}
	r := res.Source.Stream("base")
	salt := func() string { return r.From("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 16) }
	admin := host.AdminGroup(h)
	// The (you) account: created if missing; an existing password is never touched.
	isNew, err := ensure(sc.You.Name)
	if err != nil {
		return err
	}
	if isNew {
		// A new account needs a password to be usable. Use the scenario's, or
		// generate one from the seed and tell the author.
		pw := sc.You.Password
		if pw == "" {
			pw = "Bf-" + r.From("abcdefghjkmnpqrstuvwxyz", 6) + "-" + r.From("23456789", 4)
			logf(o, "   created the (you) account %s with generated password %s (set you.password to choose it)", sc.You.Name, pw)
		}
		if err := h.SetPassword(sc.You.Name, pw, salt()); err != nil {
			return err
		}
	}
	if !host.IsAdmin(h, sc.You.Name) {
		if err := h.GroupAddMember(admin, sc.You.Name); err != nil {
			return err
		}
	}
	for _, a := range sc.Users.Admins {
		if _, err := ensure(a.Name); err != nil {
			return err
		}
		if a.Password != "" {
			if err := h.SetPassword(a.Name, a.Password, salt()); err != nil {
				return err
			}
		}
		if !host.IsAdmin(h, a.Name) {
			if err := h.GroupAddMember(admin, a.Name); err != nil {
				return err
			}
		}
	}
	for _, u := range sc.Users.Standard {
		isNew, err := ensure(u)
		if err != nil {
			return err
		}
		if isNew {
			if err := h.SetPassword(u, "Bf!"+r.From("abcdefghjkmnpqrstuvwxyz23456789", 14), salt()); err != nil {
				return err
			}
		}
	}
	if h.OS() == "windows" {
		chromeDefault(h, st, o)
	}
	return nil
}

// Every Windows practice image gets Google Chrome as its web browser, like the
// CyberPatriot images: installed from msi_cache when missing, and made the
// default for every account (the policy applies at each logon; the DISM import
// covers profiles created later).
const (
	defAssocXML = `C:\Windows\DefaultAssociations.xml`
	defAssocKey = `HKLM\SOFTWARE\Policies\Microsoft\Windows\System`
)

var chromeAssoc = []string{".htm", ".html", ".shtml", ".xht", ".xhtml", "http", "https"}

func chromeDefault(h host.Host, st map[string]string, o *Options) {
	if ok, _, _ := h.Package("Google Chrome"); !ok {
		if err := h.PkgInstall("Google Chrome"); err != nil {
			logf(o, "   Google Chrome not installed (%v): this image keeps Edge as its browser", err)
			return
		}
		st["chrome_installed"] = "1"
	}
	x := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<DefaultAssociations>\r\n"
	for _, a := range chromeAssoc {
		x += `  <Association Identifier="` + a + `" ProgId="ChromeHTML" ApplicationName="Google Chrome" />` + "\r\n"
	}
	x += "</DefaultAssociations>\r\n"
	if err := h.WriteFile(defAssocXML, []byte(x), 0o644); err != nil {
		logf(o, "   could not write %s: %v", defAssocXML, err)
		return
	}
	if v, ok, _ := h.RegGet(defAssocKey, "DefaultAssociationsConfiguration"); ok {
		st["assoc_was"] = v
	}
	h.RegSet(defAssocKey, "DefaultAssociationsConfiguration", "REG_SZ", defAssocXML)
	h.Run("dism.exe", "/online", "/Import-DefaultAppAssociations:"+defAssocXML)
	st["chrome_default"] = "1"
	logf(o, "   Google Chrome is the default browser")
}

func revertBase(h host.Host, st map[string]string) {
	if st["chrome_default"] != "" {
		if v := st["assoc_was"]; v != "" {
			h.RegSet(defAssocKey, "DefaultAssociationsConfiguration", "REG_SZ", v)
		} else {
			h.RegDel(defAssocKey, "DefaultAssociationsConfiguration")
		}
		h.Run("dism.exe", "/online", "/Remove-DefaultAppAssociations")
		h.Remove(defAssocXML)
	}
	if st["chrome_installed"] != "" {
		h.PkgRemove("Google Chrome")
	}
	for _, u := range strings.Split(st["created_users"], ",") {
		if u != "" {
			if _, ok := host.FindUser(h, u); ok {
				h.UserDel(u)
			}
		}
	}
}

func desktop(h host.Host, user string) string { return host.DesktopOf(h, user) }

func writeReadme(res *scenario.Resolved, h host.Host) error {
	d := desktop(h, res.Facts.You)
	p := host.Join(h, d, "README.html")
	if err := h.WriteFile(p, []byte(docs.ReadmeHTML(res)), 0o644); err != nil {
		return err
	}
	g := res.Facts.You
	if h.OS() == "windows" {
		g = ""
	}
	h.Chown(d, res.Facts.You, g)
	h.Chown(p, res.Facts.You, g)
	return nil
}

const unitPath = "/etc/systemd/system/bluefire-engine.service"

// rcPath is the engine's rc.d script on FreeBSD; daemon(8) restarts the engine if it exits.
const rcPath = "/usr/local/etc/rc.d/bluefire_engine"

func rcScript(p engine.Paths) string {
	return `#!/bin/sh
#
# PROVIDE: bluefire_engine
# REQUIRE: LOGIN NETWORKING
# KEYWORD: shutdown
#
# Bluefire scoring engine (practice image). Stopping it is recorded.

. /etc/rc.subr

name="bluefire_engine"
rcvar="bluefire_engine_enable"

load_rc_config $name
: ${bluefire_engine_enable:="NO"}

pidfile="/var/run/${name}.pid"
procname="/usr/sbin/daemon"
command="/usr/sbin/daemon"
command_args="-f -R 3 -P ${pidfile} -t ${name} ` + p.Engine + ` run"

run_rc_command "$1"
`
}

func installEngine(h host.Host, p engine.Paths, bin, secret []byte, b *seal.Bundle, res *scenario.Resolved, start bool) error {
	if err := h.WriteFile(p.Engine, bin, 0o755); err != nil {
		return err
	}
	if err := h.WriteFile(p.ID, []byte(hex.EncodeToString(secret[16:])+"\n"), 0o600); err != nil {
		return err
	}
	if err := h.WriteFile(p.Bundle, seal.SealBundle(secret, b), 0o600); err != nil {
		return err
	}
	h.Remove(p.State)
	h.Remove(p.Anchor)
	you := res.Facts.You
	d := desktop(h, you)
	if h.OS() == "windows" {
		// Only SYSTEM and Administrators may touch the engine and its data.
		for _, dir := range []string{p.Dir, p.Data} {
			// Set on the folder only: the files inherit. (Applying it file by file
			// with /T left the engine binary with no usable ACL: "access denied" at start.)
			h.Run("icacls.exe", dir, "/inheritance:r", "/grant:r", "SYSTEM:(OI)(CI)F", "Administrators:(OI)(CI)F", "/Q")
		}
		// competitors need to open the score report
		h.Run("icacls.exe", p.Dir, "/grant", "Users:(OI)(CI)RX", "/Q")
		link := host.Join(h, d, "Bluefire Score Report.url")
		h.WriteFile(link, []byte("[InternetShortcut]\r\nURL=file:///"+strings.ReplaceAll(p.Report, `\`, "/")+"\r\n"), 0o644)
		if b.Engine.StartButton {
			if err := installStartGate(h, p, b); err != nil {
				return err
			}
		}
		h.Run("sc.exe", "stop", "BluefireEngine")
		h.Run("sc.exe", "delete", "BluefireEngine")
		// Quote the path only if it needs it: sc.exe stores the value verbatim.
		binPath := p.Engine + " service"
		if strings.Contains(p.Engine, " ") {
			binPath = `"` + p.Engine + `" service`
		}
		if out, code, err := h.Run("sc.exe", "create", "BluefireEngine", "binPath=", binPath, "start=", "auto", "DisplayName=", "Bluefire Scoring Engine"); err != nil || code != 0 {
			return fmt.Errorf("sc create: %v %s", err, out)
		}
		h.Run("sc.exe", "failure", "BluefireEngine", "reset=", "0", "actions=", "restart/5000/restart/5000/restart/5000")
		h.Run("sc.exe", "description", "BluefireEngine", "Scores this practice image. Stopping it is recorded.")
		if start {
			if out, code, err := h.Run("sc.exe", "start", "BluefireEngine"); err != nil || code != 0 {
				return fmt.Errorf("the scoring service was installed but did not start: %v %s", err, strings.TrimSpace(out))
			}
		}
		return nil
	}
	if h.OS() == "freebsd" {
		if err := h.WriteFile(rcPath, []byte(rcScript(p)), 0o555); err != nil {
			return err
		}
		link := d + "/ScoreReport.desktop"
		h.WriteFile(link, []byte("[Desktop Entry]\nType=Link\nName=Bluefire Score Report\nIcon=text-html\nURL=file://"+p.Report+"\n"), 0o755)
		h.Chown(link, you, you)
		// Enabled for the next boot but not started (see the systemd case below).
		var active *bool
		if start {
			active = host.Bool(true)
		}
		if err := h.ServiceSet("bluefire_engine", host.Auto, active); err != nil {
			if _, code, err2 := h.Run("sysrc", "bluefire_engine_enable=YES"); err2 != nil || code != 0 {
				return fmt.Errorf("enabling the engine's rc.d service: %w", err)
			}
		}
		return nil
	}
	unit := "[Unit]\nDescription=Bluefire scoring engine (practice image)\nAfter=multi-user.target\n\n[Service]\nExecStart=" + p.Engine + " run\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n"
	if err := h.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	link := d + "/ScoreReport.desktop"
	h.WriteFile(link, []byte("[Desktop Entry]\nType=Link\nName=Bluefire Score Report\nIcon=text-html\nURL=file://"+p.Report+"\n"), 0o755)
	h.Chown(link, you, you)
	h.Run("systemctl", "daemon-reload")
	// The engine is enabled for the next boot but not started: a template that
	// keeps running after the build must not eat into every clone's round time
	// or give all clones the same instance id.
	var active *bool
	if start {
		active = host.Bool(true)
	}
	if err := h.ServiceSet("bluefire-engine.service", host.Auto, active); err != nil {
		h.Run("systemctl", "enable", "bluefire-engine.service")
	}
	return nil
}

// emptyLog empties a log file in place. A new file renamed over it would leave
// syslogd/rsyslogd writing to the old, deleted one, so the evidence a scenario
// logs after the cleanup (forensics.evidence, store syslog) never reached the
// file on disk. Falls back to WriteFile where truncate(1) is missing.
func emptyLog(h host.Host, l string) {
	fi, err := h.Stat(l)
	if err != nil || fi.IsDir {
		return
	}
	if _, code, err := h.Run("truncate", "-s", "0", l); err == nil && code == 0 && host.ReadString(h, l) == "" {
		return
	}
	h.WriteFile(l, nil, fi.Mode)
}

// cleanup removes what would give the answers away: histories, the build
// inputs, and the log entries the build itself produced.
func cleanup(h host.Host, o *Options) {
	for _, f := range o.Cleanup {
		h.Remove(f)
	}
	if h.OS() == "windows" {
		us, _ := h.Users()
		for _, u := range us {
			h.Remove(host.Join(h, host.HomeOf(h, u.Name), `AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`))
		}
		for _, l := range []string{"Security", "System", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell/Operational"} {
			h.Run("wevtutil.exe", "cl", l)
		}
		return
	}
	us, _ := h.Users()
	for _, u := range us {
		if u.Home == "" || u.Home == "/" || !host.Exists(h, u.Home) {
			continue
		}
		for _, f := range []string{".bash_history", ".zsh_history", ".python_history", ".lesshst", ".sudo_as_admin_successful", ".local/share/fish/fish_history", ".mysql_history", ".viminfo", ".wget-hsts"} {
			h.Remove(u.Home + "/" + f)
		}
	}
	for _, l := range []string{"/var/log/auth.log", "/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/dpkg.log", "/var/log/syslog", "/var/log/ufw.log", "/var/log/lastlog", "/var/log/faillog", "/var/log/alternatives.log"} {
		emptyLog(h, l)
	}
	if names, err := h.List("/var/log/apt"); err == nil {
		for _, n := range names {
			if strings.HasSuffix(n, ".xz") || strings.HasSuffix(n, ".gz") {
				h.Remove("/var/log/apt/" + n)
			}
		}
	}
	if names, err := h.List("/var/log"); err == nil {
		for _, n := range names {
			if strings.HasSuffix(n, ".gz") || strings.HasSuffix(n, ".1") || strings.HasSuffix(n, ".old") {
				h.Remove("/var/log/" + n)
			}
		}
	}
	if h.OS() == "freebsd" {
		for _, u := range us {
			if u.Home != "" && u.Home != "/" && host.Exists(h, u.Home) {
				h.Remove(u.Home + "/.sh_history") // sh(1) and csh(1) keep their own histories
				h.Remove(u.Home + "/.history")
			}
		}
		for _, l := range []string{"/var/log/messages", "/var/log/security", "/var/log/auth.log", "/var/log/cron", "/var/log/maillog", "/var/log/utx.log", "/var/log/utx.lastlogin", "/var/log/userlog"} {
			emptyLog(h, l)
		}
		if names, err := h.List("/var/log"); err == nil {
			for _, n := range names {
				if strings.HasSuffix(n, ".bz2") || strings.HasSuffix(n, ".xz") || strings.HasSuffix(n, ".zst") {
					h.Remove("/var/log/" + n)
				}
			}
		}
		h.Run("pkg", "clean", "-y", "-a")
		return
	}
	h.Run("journalctl", "--rotate")
	h.Run("journalctl", "--vacuum-time=1s")
	h.Run("apt-get", "clean")
}

const startGateRunKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`

// installStartGate makes every logon open the engine's /start page full screen until the round
// runs: "preparing" while the first pass scores, then a Start round button. A launcher script
// rather than Edge directly, so after Start (or with no engine) logons stay normal.
func installStartGate(h host.Host, p engine.Paths, b *seal.Bundle) error {
	port := b.Engine.ReportPort
	if port <= 0 {
		port = 8640
	}
	script := fmt.Sprintf(`# Bluefire start gate: until the round starts, show the Start round page full screen at logon.
$api = 'http://127.0.0.1:%[1]d/api/round'
for ($i = 0; $i -lt 120; $i++) { try { $r = Invoke-RestMethod $api -TimeoutSec 5; break } catch { Start-Sleep 5 } }
if (-not $r -or $r.started) { exit }
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { Start-Process 'http://127.0.0.1:%[1]d/start'; exit }
Start-Process $edge '--kiosk http://127.0.0.1:%[1]d/start --edge-kiosk-type=fullscreen --no-first-run'
`, port)
	gate := host.Join(h, p.Dir, "start.ps1")
	if err := h.WriteFile(gate, []byte(strings.ReplaceAll(script, "\n", "\r\n")), 0o644); err != nil {
		return err
	}
	return h.RegSet(startGateRunKey, "BluefireStart", "REG_SZ", `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "`+gate+`"`)
}

// Revert undoes a build using the sealed bundle on the image.
func Revert(h host.Host, p engine.Paths, b *seal.Bundle, log io.Writer) []error {
	var errs []error
	if h.OS() == "windows" {
		h.Run("sc.exe", "stop", "BluefireEngine")
		h.Run("sc.exe", "delete", "BluefireEngine")
		h.RegDel(startGateRunKey, "BluefireStart")
	} else if h.OS() == "freebsd" {
		h.ServiceSet("bluefire_engine", host.Disabled, host.Bool(false))
		h.Run("sysrc", "-x", "bluefire_engine_enable")
		h.Remove(rcPath)
	} else {
		h.ServiceSet("bluefire-engine.service", host.Disabled, host.Bool(false))
		h.Remove(unitPath)
		h.Run("systemctl", "daemon-reload")
	}
	cs := order(b.Checks)
	for i := len(cs) - 1; i >= 0; i-- {
		m, _ := scenario.Module(&cs[i], &b.Facts)
		if m == nil {
			continue
		}
		if log != nil {
			fmt.Fprintf(log, "== revert %s (%s)\n", cs[i].ID, cs[i].Type)
		}
		st := b.Stash[cs[i].ID]
		if st == nil {
			st = map[string]string{}
		}
		if err := m.Revert(&check.Ctx{Host: h, Stash: st}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cs[i].ID, err))
		}
	}
	d := desktop(h, b.Facts.You)
	for _, f := range []string{"README.html", "ScoreReport.desktop", "Bluefire Score Report.url"} {
		h.Remove(host.Join(h, d, f))
	}
	revertBase(h, b.Stash[""])
	h.RemoveAll(p.Dir)
	h.RemoveAll(p.Data)
	return errs
}

// serviceWhy starts a service that does not run once more and returns what it, the system log and its own log say, so that a
// failed build names the reason. Empty on Windows, on a fake host and for a name that is not a plain service name.
func serviceWhy(h host.Host, unit string) string {
	script := ""
	switch h.OS() {
	case "freebsd":
		script = `service "$1" onestart 2>&1 | tail -n 8; sleep 3; service "$1" onestatus 2>&1 | tail -n 2; grep -i -e "$1" /var/log/messages | tail -n 8`
	case "linux":
		script = `systemctl start "$1" 2>&1 | tail -n 4; sleep 3; systemctl is-active "$1"; journalctl -u "$1" -n 12 --no-pager -o cat`
	}
	if _, fake := h.(*host.Fake); fake || script == "" || !plainUnit.MatchString(unit) {
		return ""
	}
	script += `; for f in /var/log/"$1".log /var/log/"$1"/*.log; do [ -s "$f" ] && { echo "$f:"; tail -n 6 "$f"; }; done 2>/dev/null`
	out, _, _ := h.Run("sh", "-c", script, "sh", unit)
	out = strings.TrimSpace(out)
	if len(out) > 4000 {
		out = out[:4000]
	}
	return "    " + strings.ReplaceAll(out, "\n", "\n    ")
}

var plainUnit = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]*$`)
