//go:build windows

package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows drives Windows 10/11 and Server 2019/2022 through the built-in
// tools (net, secedit, auditpol, PowerShell) and native service/registry APIs.
type Windows struct {
	MSICache   string
	CmdTimeout time.Duration // per command; 0 means the build default (20 min)

	mu       sync.Mutex
	secCache map[string]string
	secAt    time.Time
	audCache map[string]string
	audAt    time.Time
	dc       *bool // domain controller; nil until asked

	// Scoring-pass cache: query output by script, kept from BeginPass to the next BeginPass.
	// nil outside the engine (builds and selftest change the system and must always read it live).
	pmu  sync.Mutex
	pass map[string]psResult

	// Build-time PowerShell worker (windows_psworker.go); off unless StartWorker.
	wmu       sync.Mutex
	useWorker bool
	worker    *psWorker
}

type psResult struct {
	out string
	err error
}

func Local() Host { return &Windows{} }

// BeginPass starts a scoring pass: every distinct PowerShell query (users, groups, programs,
// features, Defender) and the secedit/auditpol exports then run once per pass instead of once
// per check. Checks only read, so nothing in a pass can make the cached answers stale; a change a
// competitor makes during a pass is seen by the next one. Each query costs a PowerShell start
// (1-5 s on a Windows 11 VM), and a 58-check scenario ran about forty of them per pass.
func (w *Windows) BeginPass() {
	w.pmu.Lock()
	w.pass = map[string]psResult{}
	w.pmu.Unlock()
	w.mu.Lock()
	w.secCache, w.audCache = nil, nil
	w.mu.Unlock()
}

// EndPass turns the cache off again, for a caller that goes back to changing the system afterwards
// (the build's sanity pass, before a revert): from here every query reads the system live.
func (w *Windows) EndPass() {
	w.pmu.Lock()
	w.pass = nil
	w.pmu.Unlock()
	w.mu.Lock()
	w.secCache, w.audCache = nil, nil
	w.mu.Unlock()
}

func (w *Windows) inPass() bool {
	w.pmu.Lock()
	defer w.pmu.Unlock()
	return w.pass != nil
}

func (w *Windows) SetPkgCache(dir string) { w.MSICache = dir }
func (w *Windows) OS() string             { return "windows" }

func (w *Windows) Distro() Distro {
	d := Distro{ID: "windows"}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		build, _, _ := k.GetStringValue("CurrentBuildNumber")
		inst, _, _ := k.GetStringValue("InstallationType")
		d.Version, d.Server = "10.0."+build, strings.Contains(strings.ToLower(inst), "server")
	}
	return d
}

func wrap(path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", path, ErrNotExist)
	}
	return err
}

func (w *Windows) ReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(p)
	return b, wrap(p, err)
}
func (w *Windows) WriteFile(p string, data []byte, mode uint32) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	os.Chmod(p, 0o666) // clear a read-only attribute left by an earlier write
	return os.WriteFile(p, data, 0o666)
}
func (w *Windows) Remove(p string) error {
	os.Chmod(p, 0o666)
	err := os.Remove(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
func (w *Windows) RemoveAll(p string) error             { return os.RemoveAll(p) }
func (w *Windows) MkdirAll(p string, mode uint32) error { return os.MkdirAll(p, 0o755) }
func (w *Windows) Stat(p string) (FileInfo, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return FileInfo{}, wrap(p, err)
	}
	return FileInfo{Mode: uint32(st.Mode().Perm()), Size: st.Size(), IsDir: st.IsDir()}, nil
}

// Chmod and Chown are no-ops: Windows permissions are ACLs (see the win.acl check).
func (w *Windows) Chmod(p string, mode uint32) error { return nil }
func (w *Windows) Chown(p, user, group string) error { return nil }

func (w *Windows) List(dir string) ([]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, wrap(dir, err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

func (w *Windows) Walk(root string, fn func(string, FileInfo) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		return fn(p, FileInfo{Mode: uint32(st.Mode().Perm()), Size: st.Size(), IsDir: st.IsDir()})
	})
}

// SetCmdTimeout limits how long any single command may run (the engine uses a short one,
// so one hung check cannot stall scoring).
func (w *Windows) SetCmdTimeout(d time.Duration) { w.CmdTimeout = d }

func (w *Windows) Run(name string, args ...string) (string, int, error) {
	limit := w.CmdTimeout
	if limit <= 0 {
		limit = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// After the kill, stop waiting for output even if a grandchild (DISM, TiWorker helpers)
	// still holds the pipe open; without this CombinedOutput can block forever.
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), -1, fmt.Errorf("%s timed out after %s", name, limit)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode(), nil
	}
	if err != nil {
		return string(out), -1, err
	}
	return string(out), 0, nil
}

func (w *Windows) must(name string, args ...string) error {
	out, code, err := w.Run(name, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s %s: exit %d: %s", name, strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return nil
}

// ps runs a PowerShell script and returns its trimmed output.
// asSystem runs a PowerShell script as LocalSystem through a one-shot scheduled task and waits for it (two
// minutes at most). For the few things Windows refuses to do for an account that has no interactive logon.
func (w *Windows) asSystem(script string) error {
	const o = `C:\Windows\Temp\bf-sys.out`
	inner := "$r = try { & { " + script + " } *>&1 | Out-Null; 'BF-OK' } catch { 'BF-ERR: ' + $_ }; Set-Content -LiteralPath '" + o + "' $r"
	u := utf16.Encode([]rune(inner))
	raw := make([]byte, 2*len(u))
	for i, c := range u {
		raw[2*i], raw[2*i+1] = byte(c), byte(c>>8)
	}
	enc := base64.StdEncoding.EncodeToString(raw)
	out, err := w.runPS("Remove-Item '" + o + "' -Force -ErrorAction SilentlyContinue; " +
		"$a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -NonInteractive -EncodedCommand " + enc + "'; " +
		"Register-ScheduledTask -TaskName bf-sys -Action $a -User 'NT AUTHORITY\\SYSTEM' -RunLevel Highest -Force | Out-Null; Start-ScheduledTask -TaskName bf-sys; " +
		"$end = (Get-Date).AddMinutes(2); do { Start-Sleep -Milliseconds 500; $r = Get-Content '" + o + "' -ErrorAction SilentlyContinue } until ((\"$r\" -match 'BF-(OK|ERR)') -or (Get-Date) -gt $end); " +
		"Unregister-ScheduledTask -TaskName bf-sys -Confirm:$false; Remove-Item '" + o + "' -Force -ErrorAction SilentlyContinue; if ($r) { \"$r\" } else { 'BF-ERR: no result within 2 minutes' }")
	if err != nil {
		return err
	}
	if i := strings.Index(out, "BF-ERR:"); i >= 0 {
		return fmt.Errorf("as SYSTEM: %s", strings.TrimSpace(out[i+7:]))
	}
	return nil
}

// mpRetry runs a Defender preference cmdlet again (at most 17 tries, 15 s apart) while Defender's service does not
// answer: 0x800106ba (RPC server unavailable), 0x800106b5 (RPC server too busy) or 0x80041013 (its WMI provider did not load;
// that code is only in the error's id, not in its text). A Defender platform update during
// the build restarts the service for a minute or more, and builds failed on it. A stopped service is started.
func mpRetry(cmd string) string {
	return "for ($i = 1; ; $i++) { try { " + cmd + " -ErrorAction Stop; break } catch { if ($i -ge 17 -or \"$_ $($_.FullyQualifiedErrorId)\" -notmatch '0x(800106b[a5]|80041013)') { throw }; Start-Service WinDefend -ErrorAction SilentlyContinue; Start-Sleep 15 } }"
}

// WaitDefender waits (as long as mpRetry does) until Defender's service answers a read. The build's sanity pass asks it only
// once, so a service that is just restarting would fail a good image. On a time-out it says what state the service is in.
func (w *Windows) WaitDefender() error {
	if _, err := w.ps("$null = . { " + mpRetry("Get-MpPreference") + " }"); err != nil {
		st, _ := w.ps("$s = Get-CimInstance Win32_Service -Filter \"Name='WinDefend'\"; \"WinDefend is $($s.State), start mode $($s.StartMode), exit code $($s.ExitCode); \" + ((Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7023, 7031, 7034, 7036, 7040 } -MaxEvents 60 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'Defender Antivirus' } | Select-Object -First 5 | ForEach-Object { \"$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Message)\" }) -join ' | ')")
		return fmt.Errorf("Defender's service did not answer: %w (%s)", err, st)
	}
	return nil
}

func (w *Windows) ps(script string) (string, error) {
	w.pmu.Lock()
	if r, ok := w.pass[script]; ok { // errors too: a query that timed out must not cost 90 s per check
		w.pmu.Unlock()
		return r.out, r.err
	}
	w.pmu.Unlock()
	out, err := w.runPS(script)
	w.pmu.Lock()
	if w.pass != nil {
		w.pass[script] = psResult{out, err}
	}
	w.pmu.Unlock()
	return out, err
}

func (w *Windows) runPS(script string) (string, error) {
	if out, handled, err := w.viaWorker(script); handled {
		return out, err
	}
	out, code, err := w.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
		"$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "+script)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("powershell: %s", strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}

// jsonList decodes ConvertTo-Json output, which is an object (not an array) when there is one item.
func jsonList[T any](s string) []T {
	var many []T
	if s == "" {
		return nil
	}
	if json.Unmarshal([]byte(s), &many) == nil {
		return many
	}
	var one T
	if json.Unmarshal([]byte(s), &one) == nil {
		return []T{one}
	}
	return nil
}

func rid(sid string) int {
	n, _ := strconv.Atoi(sid[strings.LastIndex(sid, "-")+1:])
	return n
}

func (w *Windows) Users() ([]User, error) {
	if w.isDC() {
		return w.dcUsers()
	}
	out, err := w.ps(`@(Get-LocalUser | ForEach-Object { $a=[ADSI]("WinNT://./"+$_.Name+",user"); [pscustomobject]@{Name=$_.Name;Enabled=[bool]$_.Enabled;SID=$_.SID.Value;Desc=[string]$_.Description;Expired=[int]$a.PasswordExpired.Value} }) | ConvertTo-Json -Compress`)
	if err != nil {
		return nil, err
	}
	type rec struct {
		Name, SID, Desc string
		Enabled         bool
		Expired         int
	}
	var us []User
	for _, r := range jsonList[rec](out) {
		us = append(us, User{Name: r.Name, UID: rid(r.SID), Comment: r.Desc, Home: `C:\Users\` + r.Name, Disabled: !r.Enabled, MustChange: r.Expired == 1})
	}
	return us, nil
}

func (w *Windows) Groups() ([]Group, error) {
	if w.isDC() {
		return w.dcGroups()
	}
	out, err := w.ps(`@(Get-LocalGroup | ForEach-Object { $m=@(); try { $m=@(([ADSI]("WinNT://./"+$_.Name+",group")).Invoke("Members") | ForEach-Object { $_.GetType().InvokeMember("Name","GetProperty",$null,$_,$null) }) } catch {}; [pscustomobject]@{Name=$_.Name;SID=$_.SID.Value;Members=$m} }) | ConvertTo-Json -Compress -Depth 4`)
	if err != nil {
		return nil, err
	}
	type rec struct {
		Name, SID string
		Members   []string
	}
	var gs []Group
	for _, r := range jsonList[rec](out) {
		g := Group{Name: r.Name, GID: rid(r.SID)}
		for _, m := range r.Members {
			g.Members = append(g.Members, StripDomain(m))
		}
		gs = append(gs, g)
	}
	return gs, nil
}

func (w *Windows) UserAdd(s UserSpec) error {
	if w.isDC() {
		return w.dcUserAdd(s)
	}
	if _, err := w.ps("New-LocalUser -Name " + psq(s.Name) + " -NoPassword -Description " + psq(s.Comment) + " | Out-Null"); err != nil {
		return err
	}
	w.Run("net.exe", "localgroup", "Users", s.Name, "/add")
	return nil
}

func (w *Windows) UserDel(name string) error {
	if _, ok := FindUser(w, name); !ok {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	return w.must("net.exe", "user", name, "/delete")
}

func (w *Windows) UserMod(name string, c UserChange) error {
	if c.Disabled != nil {
		v := "yes"
		if *c.Disabled {
			v = "no"
		}
		if err := w.must("net.exe", "user", name, "/active:"+v); err != nil {
			return err
		}
	}
	if c.MustChange != nil {
		v := "0"
		if *c.MustChange {
			v = "1"
		}
		if _, err := w.ps(`$u=[ADSI]("WinNT://./` + strings.ReplaceAll(name, `"`, "") + `,user"); $u.PasswordExpired=` + v + `; $u.SetInfo()`); err != nil {
			return err
		}
	}
	return nil
}

// SetPassword sets a password. Planting a deliberately weak one can be
// refused by the password policy, so the policy is relaxed for the call and
// then put back exactly as it was.
func (w *Windows) SetPassword(name, plain, salt string) error {
	if w.isDC() {
		return w.dcSetPassword(name, plain)
	}
	set := func() error {
		_, err := w.ps(`$u=[ADSI]("WinNT://./` + strings.ReplaceAll(name, `"`, "") + `,user"); $u.SetPassword(` + psq(plain) + `); $u.SetInfo()`)
		return err
	}
	if set() == nil {
		return nil
	}
	saved := map[string]string{}
	for _, k := range []string{"PasswordComplexity", "MinimumPasswordLength", "MinimumPasswordAge", "PasswordHistorySize"} {
		saved[k], _ = w.PolicyGet("secpol", k)
		w.PolicySet("secpol", k, "0")
	}
	err := set()
	for k, v := range saved {
		if v != "" {
			w.PolicySet("secpol", k, v)
		}
	}
	return err
}

var procLogonUser = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")

// PasswordIs tests a password with a network logon. Several "failures" still
// prove the password was right (blank-password restriction, disabled account…).
func (w *Windows) PasswordIs(name, plain string) (bool, error) {
	if _, ok := FindUser(w, name); !ok {
		return false, fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	u, _ := windows.UTF16PtrFromString(name)
	d, _ := windows.UTF16PtrFromString(".")
	p, _ := windows.UTF16PtrFromString(plain)
	var tok windows.Token
	r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(p)), 3, 0, uintptr(unsafe.Pointer(&tok)))
	if r != 0 {
		tok.Close()
		return true, nil
	}
	switch e.(windows.Errno) {
	case 1327, 1330, 1331, 1385, 1907, 1328, 1329: // account restriction, expired, disabled, logon type, must change, hours, workstation
		return true, nil
	case 1326: // ERROR_LOGON_FAILURE
		return false, nil
	case 1909: // locked out: Windows answers this whatever the password is
		return false, fmt.Errorf("account %s is locked out, so its password cannot be tested right now", name)
	}
	return false, fmt.Errorf("LogonUser: %v", e)
}

func (w *Windows) GroupAdd(name string) error { return w.must("net.exe", "localgroup", name, "/add") }
func (w *Windows) GroupDel(name string) error {
	if _, ok := FindGroup(w, name); !ok {
		return nil
	}
	if w.isDC() {
		_, err := w.ps("Remove-ADGroup -Confirm:$false -Identity " + psq(name))
		return err
	}
	return w.must("net.exe", "localgroup", name, "/delete")
}
func (w *Windows) GroupAddMember(group, user string) error {
	if InGroup(w, group, user) {
		return nil
	}
	if w.isDC() {
		return w.dcGroupMember(group, user, true)
	}
	return w.must("net.exe", "localgroup", group, user, "/add")
}
func (w *Windows) GroupDelMember(group, user string) error {
	if !InGroup(w, group, user) {
		return nil
	}
	if w.isDC() {
		return w.dcGroupMember(group, user, false)
	}
	return w.must("net.exe", "localgroup", group, user, "/delete")
}

func (w *Windows) Service(name string) (Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return Service{}, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return Service{}, nil // does not exist
	}
	defer s.Close()
	out := Service{Exists: true, Startup: Manual}
	if cfg, err := s.Config(); err == nil {
		switch cfg.StartType {
		case mgr.StartAutomatic, 0, 1: // boot and system start count as automatic
			out.Startup = Auto
		case mgr.StartDisabled:
			out.Startup = Disabled
		}
	}
	if st, err := s.Query(); err == nil {
		out.Active = st.State == svc.Running || st.State == svc.StartPending
	}
	return out, nil
}

func (w *Windows) ServiceSet(name, startup string, active *bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service %s: %w", name, ErrNotExist)
	}
	defer s.Close()
	setStart := func() error {
		if startup == "" {
			return nil
		}
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		cfg.StartType = map[string]uint32{Auto: mgr.StartAutomatic, Manual: mgr.StartManual, Disabled: mgr.StartDisabled}[startup]
		return s.UpdateConfig(cfg)
	}
	if startup != Disabled {
		if err := setStart(); err != nil {
			return err
		}
	}
	if active != nil {
		st, _ := s.Query()
		if *active && st.State != svc.Running {
			// A disabled dependency makes Start fail with 1068 (Server 2022 ships
			// upnphost and its SSDPSRV both disabled): allow the dependencies first.
			if cfg, err := s.Config(); err == nil {
				enableDeps(m, cfg.Dependencies, 0)
			}
			// 1056: already running (trigger-started or still starting) is fine
			if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return err
			}
		}
		if !*active && st.State != svc.Stopped {
			// A service that is still starting or stopping refuses a stop request;
			// wait for it to settle and try again.
			var err error
			for i := 0; i < 60; i++ {
				if st, _ = s.Query(); st.State == svc.Stopped {
					err = nil
					break
				}
				if st.State == svc.Running || st.State == svc.Paused {
					_, err = s.Control(svc.Stop)
					if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
						err = nil
						break
					}
				}
				time.Sleep(250 * time.Millisecond)
			}
			if st, _ = s.Query(); st.State != svc.Stopped && err != nil {
				return err
			}
		}
	}
	if startup == Disabled {
		return setStart()
	}
	return nil
}

// Packages: "feature:Name" is a Windows optional feature; anything else is an
// installed program matched against its display name in Add/Remove Programs.
// The query is generic and filtered here: command lines end up in the
// PowerShell event log, which must not name what the engine is looking for.
const uninstallQuery = `@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName,DisplayVersion,UninstallString,PSChildName) | ConvertTo-Json -Compress`

type program struct{ DisplayName, DisplayVersion, UninstallString, PSChildName string }

func (w *Windows) programs(name string) ([]program, error) {
	out, err := w.ps(uninstallQuery)
	if err != nil {
		return nil, err
	}
	var hit []program
	for _, p := range jsonList[program](out) {
		if strings.Contains(strings.ToLower(p.DisplayName), strings.ToLower(name)) {
			hit = append(hit, p)
		}
	}
	return hit, nil
}

// features lists the enabled optional features (one generic query).
func (w *Windows) features() (map[string]bool, error) {
	out, err := enabledFeaturesJSON(w.ps)
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, f := range jsonList[string](out) {
		m[strings.ToLower(f)] = true
	}
	return m, nil
}

func (w *Windows) Package(name string) (bool, string, error) {
	if f, ok := strings.CutPrefix(name, "feature:"); ok {
		fs, err := w.features()
		if err != nil {
			return false, "", err
		}
		return fs[strings.ToLower(f)], "", nil
	}
	ps, err := w.programs(name)
	if err != nil {
		return false, "", err
	}
	if len(ps) > 0 {
		return true, ps[0].DisplayVersion, nil
	}
	return false, "", nil
}

func (w *Windows) PkgInstall(names ...string) error {
	for _, n := range names {
		if f, ok := strings.CutPrefix(n, "feature:"); ok {
			if err := enableFeature(w.ps, f); err != nil {
				return err
			}
			continue
		}
		if w.MSICache == "" {
			return fmt.Errorf("cannot install %q: set packages.msi_cache to a directory holding its installer", n)
		}
		inst := FindInstaller(w.MSICache, n)
		switch {
		case inst == "":
			return fmt.Errorf("no installer matching %q in %s", n, w.MSICache)
		case strings.HasSuffix(strings.ToLower(inst), ".msi"):
			if err := w.must("msiexec.exe", "/i", inst, "/qn", "/norestart"); err != nil {
				return err
			}
		default:
			if err := w.must(inst, "/S", "/quiet", "/norestart"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *Windows) PkgRemove(names ...string) error {
	for _, n := range names {
		if f, ok := strings.CutPrefix(n, "feature:"); ok {
			if _, err := w.ps("Disable-WindowsOptionalFeature -Online -NoRestart -FeatureName " + psq(f) + " | Out-Null"); err != nil {
				return err
			}
			continue
		}
		ps, err := w.programs(n)
		if err != nil {
			return err
		}
		for _, p := range ps {
			if strings.HasPrefix(p.PSChildName, "bf-stub-") {
				if err := w.RegDel(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+p.PSChildName, ""); err != nil {
					return err
				}
				continue
			}
			if strings.HasPrefix(p.PSChildName, "{") {
				if err := w.must("msiexec.exe", "/x", p.PSChildName, "/qn", "/norestart"); err != nil {
					return err
				}
			} else if p.UninstallString != "" {
				// The uninstall string is a ready-made command line with its own
				// quotes; hand it to cmd.exe verbatim instead of re-quoting it.
				cmd := exec.Command("cmd.exe")
				cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /s /c "` + p.UninstallString + ` /S"`}
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("uninstalling %s: %v: %s", p.DisplayName, err, strings.TrimSpace(string(out)))
				}
			}
		}
	}
	return nil
}

func (w *Windows) secpol() (map[string]string, error) {
	pass := w.inPass()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.secCache != nil && (pass || time.Since(w.secAt) < 5*time.Second) {
		return w.secCache, nil
	}
	tmp := filepath.Join(os.TempDir(), "bf-sec-"+strconv.Itoa(os.Getpid())+".inf")
	defer os.Remove(tmp)
	if err := w.must("secedit.exe", "/export", "/cfg", tmp, "/areas", "SECURITYPOLICY", "/quiet"); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(tmp)
	if err != nil {
		return nil, err
	}
	w.secCache, w.secAt = ParseSecedit(DecodeUTF16(b)), time.Now()
	return w.secCache, nil
}

func (w *Windows) audit() (map[string]string, error) {
	pass := w.inPass()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.audCache != nil && (pass || time.Since(w.audAt) < 5*time.Second) {
		return w.audCache, nil
	}
	out, code, err := w.Run("auditpol.exe", "/get", "/category:*", "/r")
	if err != nil || code != 0 {
		return nil, fmt.Errorf("auditpol: %v %s", err, out)
	}
	w.audCache, w.audAt = ParseAuditpol(out), time.Now()
	return w.audCache, nil
}

const appcmd = `C:\Windows\System32\inetsrv\appcmd.exe`
const lsaKey = `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa`

func (w *Windows) PolicyGet(domain, key string) (string, error) {
	switch domain {
	case "secpol":
		m, err := w.secpol()
		if err != nil {
			return "", err
		}
		if v, ok := m[strings.ToLower(key)]; ok {
			return v, nil
		}
		return "", fmt.Errorf("%s: %w", key, ErrNotExist)
	case "auditpol":
		m, err := w.audit()
		if err != nil {
			return "", err
		}
		if v, ok := m[strings.ToLower(key)]; ok {
			return v, nil
		}
		return "", fmt.Errorf("audit subcategory %s: %w", key, ErrNotExist)
	case "defender":
		kind, prop, _ := strings.Cut(key, ":")
		if kind == "exclusion" { // prop is a path; "True" while Defender skips it
			out, err := w.ps("@((Get-MpPreference).ExclusionPath) -contains " + psq(prop))
			return strings.TrimSpace(out), err
		}
		cmd := "Get-MpPreference"
		if kind == "status" {
			cmd = "Get-MpComputerStatus"
		}
		// fetch the whole object; the property is picked here, not on the command line
		out, err := w.ps(cmd + " | ConvertTo-Json -Compress -Depth 1")
		if err != nil {
			return "", err
		}
		var all map[string]any
		if json.Unmarshal([]byte(out), &all) != nil {
			return "", fmt.Errorf("unexpected %s output", cmd)
		}
		for k, v := range all {
			if strings.EqualFold(k, prop) {
				s := fmt.Sprint(v)
				if b, ok := v.(bool); ok {
					s = map[bool]string{true: "True", false: "False"}[b]
				}
				return s, nil
			}
		}
		return "", fmt.Errorf("%s: %w", prop, ErrNotExist)
	case "mitigation": // key is a system exploit-protection name (CFG, DEP ...): ON, OFF or NOTSET
		out, err := w.ps("\"$((Get-ProcessMitigation -System)." + strings.Map(alnum, key) + ".Enable)\"")
		return strings.TrimSpace(out), err
	case "right": // key is a user right (SeInteractiveLogonRight ...); the value lists who holds it
		return w.rightGet(key)
	case "aduac": // key is user:flag (no_preauth, never_expires, not_required, reversible): True or False
		u, flag, _ := strings.Cut(key, ":")
		prop := adFlags[flag]
		if prop == "" {
			return "", fmt.Errorf("unknown account flag %s", flag)
		}
		return w.ps("[string](Get-ADUser " + psq(u) + " -Properties " + prop + ")." + prop)
	case "adspn": // key is user:spn; "True" while the account carries that service principal name
		u, spn, _ := strings.Cut(key, ":")
		out, err := w.ps("[string](@((Get-ADUser " + psq(u) + " -Properties ServicePrincipalName).ServicePrincipalName) -contains " + psq(spn) + ")")
		return strings.TrimSpace(out), err
	case "adminsdholder": // key is a user; "True" while an Allow ACE for them is on AdminSDHolder
		out, err := w.ps(adminSDHolderPS(key) + "[string]([bool]@((Get-Acl $d).Access | Where-Object { $_.IdentityReference.Value -eq $n -and $_.AccessControlType -eq 'Allow' }).Count)")
		return strings.TrimSpace(out), err
	case "dnsxfer": // key is a DNS zone; the value is who may transfer it (NoTransfer, TransferAnyServer ...)
		return w.ps("[string](Get-DnsServerZone -Name " + psq(key) + ").SecureSecondaries")
	case "bcd": // key is a boot setting of the current entry (nx); absent = Windows' default
		out, _, err := w.Run("bcdedit.exe", "/enum", "{current}")
		if err != nil {
			return "", err
		}
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) == 2 && strings.EqualFold(f[0], key) {
				return f[1], nil
			}
		}
		return "", fmt.Errorf("boot setting %s: %w", key, ErrNotExist)
	case "lsa": // key is an LSA notification package; "True" while it is registered
		out, err := w.ps("@((Get-ItemProperty " + psq(lsaKey) + ").'Notification Packages') -contains " + psq(key))
		return strings.TrimSpace(out), err
	case "wmi":
		out, err := w.ps("@(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | ForEach-Object { $_.Name }) | ConvertTo-Json -Compress")
		if err != nil {
			return "", err
		}
		for _, n := range jsonList[string](out) {
			if strings.EqualFold(n, key) {
				return "1", nil
			}
		}
		return "", fmt.Errorf("wmi filter %s: %w", key, ErrNotExist)
	case "bits":
		// All users' BITS jobs by display name, matched here so the query names nothing.
		out, err := w.ps("@(Get-BitsTransfer -AllUsers | ForEach-Object { $_.DisplayName }) | ConvertTo-Json -Compress")
		if err != nil {
			return "", err
		}
		for _, n := range jsonList[string](out) {
			if strings.EqualFold(n, key) {
				return "1", nil
			}
		}
		return "", fmt.Errorf("bits job %s: %w", key, ErrNotExist)
	case "share":
		v, ok, err := w.RegGet(`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`, key)
		if err != nil || ok {
			return v, err
		}
		return "", fmt.Errorf("share %s: %w", key, ErrNotExist)
	case "task":
		_, code, err := w.Run("schtasks.exe", "/query", "/tn", key)
		if err != nil {
			return "", err // timed out: not ErrNotExist, a failed read must not score
		}
		if code == 0 {
			return "1", nil
		}
		return "", fmt.Errorf("task %s: %w", key, ErrNotExist)
	case "listen":
		// key is a TCP port; the value is the owning process id. One generic query for every listening
		// port, filtered here: the PowerShell log must not name the port (D33), and it is cached per pass.
		out, err := w.ps(`@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalPort) $($_.OwningProcess)" }) | ConvertTo-Json -Compress`)
		if err != nil {
			return "", fmt.Errorf("listening ports: %v", err) // not ErrNotExist: a failed read must not score
		}
		for _, l := range jsonList[string](out) {
			if port, pid, ok := strings.Cut(l, " "); ok && port == strconv.Itoa(atoiSafe(key)) {
				return pid, nil
			}
		}
		return "", fmt.Errorf("nothing listens on %s: %w", key, ErrNotExist)
	case "acl":
		out, code, err := w.Run("icacls.exe", key)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("%s: %w", key, ErrNotExist)
		}
		if IcaclsGrantsEveryone(out) {
			return "everyone-write", nil
		}
		return "", fmt.Errorf("no Everyone write ACE on %s: %w", key, ErrNotExist)
	case "iis":
		// /text:<attribute> prints just the effective value. Directory browsing
		// is read for the default site, so a fix made at site level counts.
		section, attr := iisKey(key)
		args := []string{"list", "config", "-section:" + section, "/text:" + attr}
		if key != "ftpAnonymous" {
			if out, code, err := w.Run(appcmd, "list", "config", "Default Web Site", "-section:"+section, "/text:"+attr); err == nil && code == 0 && strings.TrimSpace(out) != "" {
				return strings.ToLower(strings.TrimSpace(out)), nil
			}
		}
		out, code, err := w.Run(appcmd, args...)
		if err != nil || code != 0 {
			return "", fmt.Errorf("appcmd: %v %s", err, strings.TrimSpace(out))
		}
		if v := strings.ToLower(strings.TrimSpace(out)); v != "" {
			return v, nil
		}
		return "false", nil
	}
	return "", ErrUnsupported
}

func alnum(r rune) rune {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
		return r
	}
	return -1
}

func iisKey(key string) (section, attr string) {
	if key == "ftpAnonymous" {
		return "system.applicationHost/sites", "siteDefaults.ftpServer.security.authentication.anonymousAuthentication.enabled"
	}
	return "system.webServer/directoryBrowse", "enabled"
}

func (w *Windows) PolicySet(domain, key, value string) error {
	switch domain {
	case "secpol":
		w.mu.Lock()
		w.secCache = nil
		w.mu.Unlock()
		dir := os.TempDir()
		inf, db := filepath.Join(dir, "bf-set.inf"), filepath.Join(dir, "bf-set.sdb")
		defer os.Remove(inf)
		defer os.Remove(db)
		if w.isDC() {
			if err := w.gpoEdit(domainPolicy, "System Access", key, value, false); err != nil {
				return err
			}
		}
		body := "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\n" + key + " = " + value + "\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"
		if err := os.WriteFile(inf, []byte(body), 0o600); err != nil {
			return err
		}
		return w.must("secedit.exe", "/configure", "/db", db, "/cfg", inf, "/areas", "SECURITYPOLICY", "/quiet")
	case "auditpol":
		w.mu.Lock()
		w.audCache = nil
		w.mu.Unlock()
		if w.isDC() {
			if err := w.gpoAudit(key, value); err != nil {
				return err
			}
		}
		s, f := AuditFlags(value)
		return w.must("auditpol.exe", "/set", "/subcategory:"+key, "/success:"+s, "/failure:"+f)
	case "defender":
		kind, prop, _ := strings.Cut(key, ":")
		if kind == "exclusion" {
			verb := "Remove"
			if strings.EqualFold(value, "true") {
				verb = "Add"
			}
			_, err := w.ps(mpRetry(verb + "-MpPreference -ExclusionPath " + psq(prop)))
			return err
		}
		v := value
		if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
			v = "$" + strings.ToLower(v)
		} else if _, err := strconv.Atoi(v); err != nil {
			v = psq(v)
		}
		_, err := w.ps(mpRetry("Set-MpPreference -" + strings.Map(alnum, prop) + " " + v))
		return err
	case "mitigation":
		verb := "-Enable "
		if strings.EqualFold(value, "off") {
			verb = "-Disable "
		}
		_, err := w.ps("Set-ProcessMitigation -System " + verb + strings.Map(alnum, key))
		return err
	case "right":
		return w.rightSet(key, value)
	case "aduac":
		u, flag, _ := strings.Cut(key, ":")
		prop := adFlags[flag]
		if prop == "" {
			return fmt.Errorf("unknown account flag %s", flag)
		}
		_, err := w.ps("Set-ADAccountControl -Identity " + psq(u) + " -" + prop + " $" + strings.ToLower(strconv.FormatBool(strings.EqualFold(value, "true"))))
		return err
	case "adspn":
		u, spn, _ := strings.Cut(key, ":")
		op := "Remove"
		if strings.EqualFold(value, "true") {
			op = "Add"
		}
		_, err := w.ps("Set-ADUser " + psq(u) + " -ServicePrincipalNames @{" + op + "=" + psq(spn) + "}")
		return err
	case "adminsdholder":
		script := adminSDHolderPS(key) + "$acl = Get-Acl $d; "
		if strings.EqualFold(value, "true") {
			script += "$r = New-Object System.DirectoryServices.ActiveDirectoryAccessRule((Get-ADUser " + psq(key) + ").SID, 'GenericAll', 'Allow'); $acl.AddAccessRule($r); "
		} else {
			script += "@($acl.Access | Where-Object { $_.IdentityReference.Value -eq $n }) | ForEach-Object { [void]$acl.RemoveAccessRule($_) }; "
		}
		_, err := w.ps(script + "Set-Acl -Path $d -AclObject $acl")
		return err
	case "dnsxfer":
		_, err := w.ps("Set-DnsServerPrimaryZone -Name " + psq(key) + " -SecureSecondaries " + strings.Map(alnum, value))
		return err
	case "bcd":
		return w.must("bcdedit.exe", "/set", "{current}", strings.Map(alnum, key), strings.Map(alnum, value))
	case "lsa":
		add := ""
		if strings.EqualFold(value, "true") {
			add = "$v += " + psq(key) + "; "
		}
		_, err := w.ps("$k = " + psq(lsaKey) + "; $v = @((Get-ItemProperty $k).'Notification Packages' | Where-Object { $_ -and $_ -ne " + psq(key) + " }); " +
			add + "Set-ItemProperty $k 'Notification Packages' ([string[]]$v) -Type MultiString")
		return err
	case "wmi":
		n := psq(key)
		if value == "" {
			_, err := w.ps("Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Filter.Name -eq " + n + " } | Remove-CimInstance; " +
				"Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Filter \"Name=" + n + "\" | Remove-CimInstance; " +
				"Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter \"Name=" + n + "\" | Remove-CimInstance")
			return err
		}
		// value is the (inert) command line the consumer runs
		_, err := w.ps("$f=New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{Name=" + n + ";EventNamespace='root\\cimv2';QueryLanguage='WQL';Query=\"SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Minute=7\"}; " +
			"$c=New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{Name=" + n + ";CommandLineTemplate=" + psq(value) + "}; " +
			"New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{Filter=[ref]$f;Consumer=[ref]$c} | Out-Null")
		return err
	case "bits":
		// BITS refuses jobs for an account without an interactive logon (0x800704DD), and the build runs as a
		// batch task: create and remove the job as SYSTEM.
		n := psq(key)
		if value == "" {
			return w.asSystem("Get-BitsTransfer -AllUsers | Where-Object { $_.DisplayName -eq " + n + " } | Remove-BitsTransfer")
		}
		// value is the (inert) script the job's notify command runs. The job downloads from a closed local port,
		// so it stays in a retry loop and keeps the command registered, the way BITS persistence works.
		b := func(args ...string) string {
			q := make([]string, len(args))
			for i, a := range args {
				q[i] = psq(a)
			}
			return "& bitsadmin.exe " + strings.Join(q, " ") + " | Out-Null; if ($LASTEXITCODE) { throw 'bitsadmin " + args[0] + " exit ' + $LASTEXITCODE }; "
		}
		return w.asSystem(b("/create", key) +
			b("/addfile", key, "http://127.0.0.1:9/update.bin", `C:\ProgramData\`+key+`.tmp`) +
			// bitsadmin re-reads the raw command line. A split PowerShell argument list is
			// "Invalid number of arguments" on /SetNotifyCmdLine. One cmd /c line is what it accepts.
			"& cmd.exe /c " + psq(bitsNotifyCmd(key, value)) + "; if ($LASTEXITCODE) { throw 'bitsadmin /SetNotifyCmdLine exit ' + $LASTEXITCODE }; " +
			b("/SetMinRetryDelay", key, "60") +
			b("/resume", key))
	case "programstub":
		// No installer in msi_cache: an Add/Remove entry is enough for the player to remove.
		// The key name is how PkgRemove tells a stand-in from a real uninstall string.
		path := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + stubUninstallID(key)
		if value == "" {
			return w.RegDel(path, "")
		}
		if err := w.RegSet(path, "DisplayName", "REG_SZ", key); err != nil {
			return err
		}
		return w.RegSet(path, "DisplayVersion", "REG_SZ", "0")
	case "share":
		if value == "" {
			return w.must("net.exe", "share", key, "/delete", "/y")
		}
		os.MkdirAll(value, 0o755)
		return w.must("net.exe", "share", key+"="+value, "/grant:Everyone,FULL")
	case "task":
		if value == "" {
			return w.must("schtasks.exe", "/delete", "/tn", key, "/f")
		}
		if cmd, ok := strings.CutPrefix(value, "boot:"); ok { // start at boot instead of at logon
			return w.must("schtasks.exe", "/create", "/tn", key, "/tr", cmd, "/sc", "onstart", "/ru", "SYSTEM", "/f")
		}
		return w.must("schtasks.exe", "/create", "/tn", key, "/tr", value, "/sc", "onlogon", "/ru", "SYSTEM", "/f")
	case "listen":
		// "" stops whatever listens on the port; otherwise value is a scheduled task to start now
		if value == "" {
			_, err := w.ps("Get-NetTCPConnection -State Listen -LocalPort " + strconv.Itoa(atoiSafe(key)) + " -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }")
			return err
		}
		return w.must("schtasks.exe", "/run", "/tn", value)
	case "acl":
		if value == "" {
			return w.must("icacls.exe", key, "/remove:g", "Everyone")
		}
		return w.must("icacls.exe", key, "/grant", "Everyone:(OI)(CI)F")
	case "iis":
		section, attr := iisKey(key)
		return w.must(appcmd, "set", "config", "-section:"+section, "/"+attr+":"+value, "/commit:apphost")
	}
	return ErrUnsupported
}

func regRoot(key string) (registry.Key, string, error) {
	hive, path, _ := strings.Cut(key, `\`)
	switch strings.ToUpper(hive) {
	case "HKLM", "HKEY_LOCAL_MACHINE":
		return registry.LOCAL_MACHINE, path, nil
	case "HKU", "HKEY_USERS":
		return registry.USERS, path, nil
	case "HKCR", "HKEY_CLASSES_ROOT":
		return registry.CLASSES_ROOT, path, nil
	}
	return 0, "", fmt.Errorf("registry key %q must start with HKLM, HKU or HKCR (HKCU depends on who is asking)", key)
}

func (w *Windows) RegGet(key, name string) (string, bool, error) {
	root, path, err := regRoot(key)
	if err != nil {
		return "", false, err
	}
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "", false, nil
	}
	defer k.Close()
	if n, _, err := k.GetIntegerValue(name); err == nil {
		return strconv.FormatUint(n, 10), true, nil
	}
	if s, _, err := k.GetStringValue(name); err == nil {
		return s, true, nil
	}
	if ss, _, err := k.GetStringsValue(name); err == nil {
		return strings.Join(ss, "\n"), true, nil
	}
	if b, _, err := k.GetBinaryValue(name); err == nil {
		return fmt.Sprintf("%x", b), true, nil
	}
	return "", false, nil
}

func (w *Windows) RegSet(key, name, typ, value string) error {
	root, path, err := regRoot(key)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(root, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if typ == "REG_DWORD" {
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return fmt.Errorf("REG_DWORD value %q is not a number", value)
		}
		return k.SetDWordValue(name, uint32(n))
	}
	return k.SetStringValue(name, value)
}

func (w *Windows) RegDel(key, name string) error {
	root, path, err := regRoot(key)
	if err != nil {
		return err
	}
	if name == "" {
		err := registry.DeleteKey(root, path)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	k, err := registry.OpenKey(root, path, registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func atoiSafe(s string) int { n, _ := strconv.Atoi(s); return n }

// enableDeps sets disabled services that a service depends on (and theirs) to
// manual start so the service can start. Load-order groups ("+name") are skipped.
func enableDeps(m *mgr.Mgr, deps []string, depth int) {
	if depth > 4 {
		return
	}
	for _, d := range deps {
		if d == "" || strings.HasPrefix(d, "+") {
			continue
		}
		ds, err := m.OpenService(d)
		if err != nil {
			continue
		}
		if cfg, err := ds.Config(); err == nil {
			if cfg.StartType == mgr.StartDisabled {
				cfg.StartType = mgr.StartManual
				_ = ds.UpdateConfig(cfg)
			}
			enableDeps(m, cfg.Dependencies, depth+1)
		}
		ds.Close()
	}
}
