package checks

import (
	"errors"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// polModule scores one value in a host policy store (secedit, auditpol,
// Defender, IIS) or one registry value.
type polModule struct {
	title, fix, dedupe string
	domain, key        string // policy store, or registry when regName != ""
	regName, regType   string
	expect, plant, def string
}

func (m *polModule) get(h host.Host) (string, bool) {
	v, ok, _ := m.read(h)
	return v, ok
}

// read is get plus the read error; a non-ErrNotExist error (Defender busy,
// appcmd failing) means "could not look", not "not set".
func (m *polModule) read(h host.Host) (string, bool, error) {
	if m.regName != "" {
		return h.RegGet(m.key, m.regName)
	}
	v, err := h.PolicyGet(m.domain, m.key)
	if err != nil && !errors.Is(err, host.ErrNotExist) {
		return "", false, err
	}
	return v, err == nil, nil
}
func (m *polModule) set(h host.Host, v string) error {
	if m.regName != "" {
		return h.RegSet(m.key, m.regName, m.regType, v)
	}
	return h.PolicySet(m.domain, m.key, v)
}
func (m *polModule) where() string {
	if m.regName != "" {
		return m.key + `\` + m.regName
	}
	return m.domain + " " + m.key
}
func (m *polModule) Describe() Desc {
	return Desc{Title: m.title, Fix: m.fix, Changes: []string{"set " + m.where() + " to " + m.plant}, Dedupe: m.dedupe}
}
func (m *polModule) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) {
		return ev2("planted value %q already satisfies the expectation %q", m.plant, m.expect)
	}
	if v, ok := m.get(c.Host); ok {
		c.Stash["was"] = v
	} else {
		c.Stash["unset"] = "1"
	}
	return m.set(c.Host, m.plant)
}
func (m *polModule) Check(c *Ctx) (check.State, string) {
	v, ok, err := m.read(c.Host)
	if err != nil {
		return check.Unknown, m.where() + ": " + err.Error()
	}
	if !ok {
		if m.def == "" {
			return check.Fail, m.where() + " is not set"
		}
		v = m.def
	}
	if matches(m.expect, v) {
		return check.Pass, ev("%s = %s", m.where(), v)
	}
	return check.Fail, ev("%s = %s, expected %s", m.where(), v, expectText(m.expect))
}
func (m *polModule) Revert(c *Ctx) error {
	if w, ok := c.Stash["was"]; ok {
		return m.set(c.Host, w)
	}
	if c.Stash["unset"] != "" && m.regName != "" {
		return c.Host.RegDel(m.key, m.regName)
	}
	return nil
}

// thingModule scores the removal of something that should not exist
// (a share, a scheduled task, a WMI subscription, an Everyone ACL).
type thingModule struct {
	desc        Desc
	domain, key string
	value       string
	script      string // optional inert script the thing points at
}

func (m *thingModule) Describe() Desc { return m.desc }
func (m *thingModule) Inject(c *Ctx) error {
	if _, err := c.Host.PolicyGet(m.domain, m.key); err == nil {
		return ev2("%s %s already exists on the base image", m.domain, m.key)
	}
	if m.script != "" {
		if err := plantFile(c, "s", m.script, []byte("@echo off\r\nrem inert training artifact\r\nexit /b 0\r\n"), 0o644, ""); err != nil {
			return err
		}
	}
	if m.domain == "acl" && !host.Exists(c.Host, m.key) {
		c.Host.MkdirAll(m.key, 0o755)
		c.Stash["mkdir"] = m.key
	}
	c.Stash["planted"] = "1"
	return c.Host.PolicySet(m.domain, m.key, m.value)
}
func (m *thingModule) Check(c *Ctx) (check.State, string) {
	if _, err := c.Host.PolicyGet(m.domain, m.key); err == nil {
		return check.Fail, m.domain + " " + m.key + " is still present"
	}
	return check.Pass, m.domain + " " + m.key + " is gone"
}
func (m *thingModule) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if _, err := c.Host.PolicyGet(m.domain, m.key); err == nil {
		if err := c.Host.PolicySet(m.domain, m.key, ""); err != nil {
			return err
		}
	}
	if d := c.Stash["mkdir"]; d != "" {
		if names, err := c.Host.List(d); err == nil && len(names) == 0 {
			c.Host.Remove(d)
		}
	}
	return unplantFile(c, "s")
}

// regPreset is a named registry hardening check.
type regPreset struct {
	name, summary, title, fix string
	key, value                string
	expect, plant, def        string
}

const (
	polSystem = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	fwPolicy  = `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`
)

var regPresets = []regPreset{
	{"win.uac", "User Account Control is switched off; scored when it is on.", "User Account Control enabled",
		"Control Panel → User Accounts → Change User Account Control settings (or set EnableLUA to 1) and restart.", polSystem, "EnableLUA", "1", "0", "1"},
	{"win.smb1", "The SMBv1 server protocol is enabled; scored when it is disabled.", "SMBv1 server disabled",
		"`Set-SmbServerConfiguration -EnableSMB1Protocol $false` (or set the SMB1 registry value to 0).", `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", "0", "1", "0"},
	{"win.rdp_nla", "Remote Desktop accepts connections without Network Level Authentication; scored when NLA is required.", "Remote Desktop requires Network Level Authentication",
		"System Properties → Remote → tick \"Allow connections only from computers running Remote Desktop with Network Level Authentication\".", `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", "1", "0", "1"},
	{"win.smartscreen", "Windows SmartScreen is turned off by policy; scored when it is on.", "SmartScreen enabled",
		"Windows Security → App & browser control → turn on reputation-based protection (policy value EnableSmartScreen = 1).", `HKLM\SOFTWARE\Policies\Microsoft\Windows\System`, "EnableSmartScreen", "1", "0", ""},
	{"win.blank_passwords", "Accounts with blank passwords may log on over the network; scored when that is limited to the console.", "Blank passwords limited to console logon",
		"Local Security Policy → Security Options → \"Accounts: Limit local account use of blank passwords to console logon only\" → Enabled.", `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "LimitBlankPasswordUse", "1", "0", "1"},
	{"win.remote_assistance", "Remote Assistance invitations are allowed; scored when disabled.", "Remote Assistance disabled",
		"System Properties → Remote → untick \"Allow Remote Assistance connections to this computer\".", `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance`, "fAllowToGetHelp", "0", "1", "1"},
}

var secpolKeys = []string{"MinimumPasswordLength", "PasswordComplexity", "PasswordHistorySize", "MaximumPasswordAge", "MinimumPasswordAge",
	"ClearTextPassword", "LockoutBadCount", "LockoutDuration", "ResetLockoutCount"}

var secpolNames = map[string]string{"MinimumPasswordLength": "Minimum password length", "PasswordComplexity": "Password must meet complexity requirements",
	"PasswordHistorySize": "Enforce password history", "MaximumPasswordAge": "Maximum password age", "MinimumPasswordAge": "Minimum password age",
	"ClearTextPassword": "Store passwords using reversible encryption", "LockoutBadCount": "Account lockout threshold",
	"LockoutDuration": "Account lockout duration", "ResetLockoutCount": "Reset account lockout counter after"}

func init() {
	check.Register(&check.Type{
		Name: "win.secpol", Category: "Password policy", OS: windows,
		Summary: "A local security policy value is weak (password history, age, length, complexity, reversible encryption, lockout); scored when it meets the expectation.",
		Params: []check.Param{{Name: "key", Kind: "enum", Enum: secpolKeys, Required: true, Help: "Setting, named as in a secedit export."},
			str("expect", "Expected value: `>=10`, `1`, `0` …", true), str("plant", "Weak value to plant.", true)},
		New: func(p P, f *Facts) check.Module {
			k := p.Str("key")
			return &polModule{title: "Security policy: " + secpolNames[k] + " is " + expectText(p.Str("expect")),
				fix:    "secpol.msc → Account Policies → set \"" + secpolNames[k] + "\" so that the value is " + expectText(p.Str("expect")) + ".",
				dedupe: "secpol:" + k, domain: "secpol", key: k, expect: p.Str("expect"), plant: p.Str("plant")}
		},
		Fixtures: []check.Fixture{
			{Name: "length", Params: P{"key": "MinimumPasswordLength", "expect": ">=10", "plant": "0"}, Setup: func(h host.Host) error { return h.PolicySet("secpol", "MinimumPasswordLength", "7") },
				Fix: func(h host.Host) error { return h.PolicySet("secpol", "MinimumPasswordLength", "12") }},
			{Name: "lockout", Params: P{"key": "LockoutBadCount", "expect": "~^[1-9]$|^10$", "plant": "0"}, Setup: func(h host.Host) error { return h.PolicySet("secpol", "LockoutBadCount", "5") },
				Fix: func(h host.Host) error { return h.PolicySet("secpol", "LockoutBadCount", "5") }}},
	})
	check.Register(&check.Type{
		Name: "win.audit", Category: "Password policy", OS: windows,
		Summary: "An audit policy subcategory records nothing; scored when it audits what the expectation names. (English subcategory names.)",
		Params: []check.Param{str("subcategory", "For example Logon, Account Lockout, User Account Management.", true),
			{Name: "expect", Kind: "string", Default: "Success and Failure", Help: "`Success and Failure`, or `~Failure` for at least failures."},
			{Name: "plant", Kind: "string", Default: "No Auditing", Help: "Setting to plant."}},
		New: func(p P, f *Facts) check.Module {
			k := p.Str("subcategory")
			return &polModule{title: "Audit policy: " + k + " audits " + expectText(p.Str("expect")),
				fix:    "secpol.msc → Advanced Audit Policy Configuration → " + k + ", or `auditpol /set /subcategory:\"" + k + "\" /success:enable /failure:enable`.",
				dedupe: "audit:" + strings.ToLower(k), domain: "auditpol", key: k, expect: p.Str("expect"), plant: p.Str("plant")}
		},
		Fixtures: []check.Fixture{{Name: "logon", Params: P{"subcategory": "Logon"}, Setup: func(h host.Host) error { return h.PolicySet("auditpol", "Logon", "Success") },
			Fix: func(h host.Host) error { return h.PolicySet("auditpol", "Logon", "Success and Failure") }}},
	})
	check.Register(&check.Type{
		Name: "win.registry", Category: "Service hardening", OS: windows,
		Summary: "Generic: a registry value is insecure; scored when it meets the expectation. Use it for settings without a dedicated check.",
		Params: []check.Param{str("key", `Key, starting with HKLM\ … (or HKU\.DEFAULT\ …, the hive the logon screen and services running as SYSTEM use)`, true), str("value", "Value name.", true),
			str("expect", "Expected data.", true), str("plant", "Data to plant (REG_SZ data may use the forensics.evidence markers, e.g. {{psenc:…}}).", true),
			{Name: "type", Kind: "enum", Enum: []string{"REG_DWORD", "REG_SZ"}, Default: "REG_DWORD", Help: "Value type."},
			str("default", "Data Windows assumes when the value is absent (empty: absent fails).", false), str("title", "Answer-key title.", true)},
		Validate: func(p P, f *Facts) []string {
			if k := strings.ToUpper(p.Str("key")); !strings.HasPrefix(k, "HKLM\\") && !strings.HasPrefix(k, `HKU\.DEFAULT\`) {
				return []string{`key must start with HKLM\ or HKU\.DEFAULT\ (other per-user hives depend on who is logged in)`}
			}
			return markerErrors(p.Str("plant"))
		},
		New: func(p P, f *Facts) check.Module {
			return &polModule{title: p.Str("title"), fix: "Set " + p.Str("key") + `\` + p.Str("value") + " to " + expectText(p.Str("expect")) + ".",
				dedupe: "reg:" + strings.ToLower(p.Str("key")+`\`+p.Str("value")), key: p.Str("key"), regName: p.Str("value"), regType: p.Str("type"),
				expect: p.Str("expect"), plant: renderMarkers(p.Str("plant")), def: p.Str("default")}
		},
		Fixtures: []check.Fixture{{Name: "autorun", Params: P{"key": `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "value": "NoDriveTypeAutoRun", "expect": "255", "plant": "0", "title": "AutoPlay disabled for all drives"},
			Fix: func(h host.Host) error {
				return h.RegSet(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "REG_DWORD", "255")
			}}},
	})
	for _, pr := range regPresets {
		pr := pr
		check.Register(&check.Type{
			Name: pr.name, Category: "Service hardening", OS: windows, Summary: pr.summary,
			New: func(p P, f *Facts) check.Module {
				return &polModule{title: pr.title, fix: pr.fix, dedupe: "reg:" + strings.ToLower(pr.key+`\`+pr.value), key: pr.key, regName: pr.value,
					regType: "REG_DWORD", expect: pr.expect, plant: pr.plant, def: pr.def}
			},
			Fixtures: []check.Fixture{{Name: "fix", Fix: func(h host.Host) error { return h.RegSet(pr.key, pr.value, "REG_DWORD", pr.expect) }}},
		})
	}
	check.Register(&check.Type{
		Name: "win.firewall_profile", Category: "Kernel and network", OS: windows,
		Summary: "Windows Defender Firewall is off for a network profile; scored when it is on. Add one check per profile.",
		Params:  []check.Param{{Name: "profile", Kind: "enum", Enum: []string{"domain", "private", "public"}, Required: true, Help: "Firewall profile."}},
		Validate: func(p P, f *Facts) []string {
			if f.Firewall == "none" {
				return []string{"the scenario says firewall: none"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module {
			prof := p.Str("profile")
			key := fwPolicy + map[string]string{"domain": "DomainProfile", "private": "StandardProfile", "public": "PublicProfile"}[prof]
			return &polModule{title: "Windows Defender Firewall on for the " + prof + " profile",
				fix:    "Windows Security → Firewall & network protection → turn the " + prof + " profile on (`netsh advfirewall set " + prof + "profile state on`).",
				dedupe: "winfw:" + prof, key: key, regName: "EnableFirewall", regType: "REG_DWORD", expect: "1", plant: "0", def: "1"}
		},
		Fixtures: []check.Fixture{{Name: "public", Params: P{"profile": "public"}, Fix: func(h host.Host) error {
			return h.RegSet(fwPolicy+"PublicProfile", "EnableFirewall", "REG_DWORD", "1")
		}}},
	})
	check.Register(&check.Type{
		Name: "win.autologon", Category: "Accounts", OS: windows,
		Summary: "Windows logs an account in automatically at boot (with its password in the registry); scored when automatic logon is off.",
		New: func(p P, f *Facts) check.Module {
			return &polModule{title: "Automatic logon disabled", fix: "Run `netplwiz` and require a password, or set Winlogon\\AutoAdminLogon to 0 and delete DefaultPassword.",
				dedupe: "autologon", key: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, regName: "AutoAdminLogon", regType: "REG_SZ", expect: "0", plant: "1", def: "0"}
		},
		Fixtures: []check.Fixture{{Name: "off", Fix: func(h host.Host) error {
			return h.RegSet(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "AutoAdminLogon", "REG_SZ", "0")
		}}},
	})
	check.Register(&check.Type{
		Name: "win.defender", Category: "Kernel and network", OS: windows,
		Summary: "Microsoft Defender protection is weakened: real-time protection off, cloud protection off, or tamper protection off. Real-time and cloud are planted by the build (tamper protection must be off in the base image for that to work); tamper protection can only be verified, so the base image must have it off.",
		Params:  []check.Param{{Name: "setting", Kind: "enum", Enum: []string{"realtime", "cloud", "tamper", "exclusion"}, Required: true, Help: "Which protection. `exclusion` plants an exclusion for the whole C: drive."}},
		New: func(p P, f *Facts) check.Module {
			switch p.Str("setting") {
			case "cloud":
				return &polModule{title: "Defender cloud-delivered protection on", fix: "Windows Security → Virus & threat protection settings → Cloud-delivered protection → On.",
					dedupe: "defender:cloud", domain: "defender", key: "pref:MAPSReporting", expect: ">=1", plant: "0"}
			case "tamper":
				return &tamperCheck{}
			case "exclusion":
				return &polModule{title: "Defender no longer excludes the whole C: drive", fix: "Windows Security → Virus & threat protection settings → Exclusions → remove `C:\\` (`Remove-MpPreference -ExclusionPath 'C:\\'`).",
					dedupe: "defender:exclusion", domain: "defender", key: `exclusion:C:\`, expect: "False", plant: "True", def: "False"}
			}
			return &polModule{title: "Defender real-time protection on", fix: "Windows Security → Virus & threat protection settings → Real-time protection → On.",
				dedupe: "defender:realtime", domain: "defender", key: "pref:DisableRealtimeMonitoring", expect: "False", plant: "True"}
		},
		Fixtures: []check.Fixture{
			{Name: "realtime", Params: P{"setting": "realtime"}, Fix: func(h host.Host) error { return h.PolicySet("defender", "pref:DisableRealtimeMonitoring", "False") }},
			{Name: "cloud", Params: P{"setting": "cloud"}, Fix: func(h host.Host) error { return h.PolicySet("defender", "pref:MAPSReporting", "2") }},
			{Name: "exclusion", Params: P{"setting": "exclusion"}, Setup: func(h host.Host) error { return h.PolicySet("defender", `exclusion:C:\`, "False") }, Fix: func(h host.Host) error { return h.PolicySet("defender", `exclusion:C:\`, "False") }},
			{Name: "tamper", FakeOnly: true, KeepsFix: true, Params: P{"setting": "tamper"}, Fix: func(h host.Host) error { return h.PolicySet("defender", "status:IsTamperProtected", "True") }}},
	})
	check.Register(&check.Type{
		Name: "win.iis", Category: "Service hardening", OS: windows,
		Summary: "IIS is misconfigured: directory browsing is on, or the FTP service accepts anonymous logins; scored when turned off. (Anonymous FTP is scored on the authentication setting rather than on write permission.)",
		Params:  []check.Param{{Name: "setting", Kind: "enum", Enum: []string{"directory_browsing", "ftp_anonymous"}, Required: true, Help: "Which setting."}},
		New: func(p P, f *Facts) check.Module {
			if p.Str("setting") == "ftp_anonymous" {
				return &polModule{title: "IIS FTP anonymous authentication disabled", fix: "IIS Manager → server → FTP Authentication → disable Anonymous Authentication.",
					dedupe: "iis:ftp-anon", domain: "iis", key: "ftpAnonymous", expect: "false", plant: "true"}
			}
			return &polModule{title: "IIS directory browsing disabled", fix: "IIS Manager → site → Directory Browsing → Disable.",
				dedupe: "iis:dirbrowse", domain: "iis", key: "directoryBrowse", expect: "false", plant: "true"}
		},
		Fixtures: []check.Fixture{
			{Name: "browse", Params: P{"setting": "directory_browsing"}, Fix: func(h host.Host) error { return h.PolicySet("iis", "directoryBrowse", "false") }},
			{Name: "ftp", Params: P{"setting": "ftp_anonymous"}, Fix: func(h host.Host) error { return h.PolicySet("iis", "ftpAnonymous", "false") }}},
	})

	thing := func(name, summary string, params []check.Param, mk func(p P, f *Facts) *thingModule, fx check.Fixture) {
		check.Register(&check.Type{Name: name, Category: "Packages and malware", OS: windows, Summary: summary, Params: params,
			New: func(p P, f *Facts) check.Module { return mk(p, f) }, Fixtures: []check.Fixture{fx}})
	}
	thing("win.share", "A folder is shared with Everyone: Full Control; scored when the share is removed.",
		[]check.Param{str("name", "Share name.", true), str("path", "Folder to share (created if missing).", true)},
		func(p P, f *Facts) *thingModule {
			return &thingModule{domain: "share", key: p.Str("name"), value: p.Str("path"),
				desc: Desc{Title: "Removed open file share " + p.Str("name"), Fix: "`net share " + p.Str("name") + " /delete` (or Computer Management → Shared Folders).",
					Changes: []string{"share " + p.Str("path") + " as " + p.Str("name") + " with Everyone: Full"}, Dedupe: "share:" + strings.ToLower(p.Str("name"))}}
		}, check.Fixture{Name: "share", Params: P{"name": "Payroll$", "path": `C:\Shares\Payroll`}, Fix: func(h host.Host) error { return h.PolicySet("share", "Payroll$", "") }})
	thing("win.acl", "A folder grants Everyone full control; scored when that permission is removed.",
		[]check.Param{str("path", "Folder (created if missing).", true)},
		func(p P, f *Facts) *thingModule {
			return &thingModule{domain: "acl", key: p.Str("path"), value: "everyone-full",
				desc: Desc{Title: "Removed Everyone: Full Control from " + p.Str("path"), Fix: "Folder Properties → Security → remove Everyone (`icacls \"" + p.Str("path") + "\" /remove:g Everyone`).",
					Changes: []string{"grant Everyone full control on " + p.Str("path")}, Dedupe: "acl:" + strings.ToLower(p.Str("path"))}}
		}, check.Fixture{Name: "acl", Params: P{"path": `C:\Finance`}, Fix: func(h host.Host) error { return h.PolicySet("acl", `C:\Finance`, "") }})
	inert := "It only runs a script containing `exit /b 0`."
	thing("win.scheduled_task", "A scheduled task runs an unknown script at every logon as SYSTEM; scored when the task is deleted. (Inert stand-in.)",
		[]check.Param{{Name: "name", Kind: "string", Default: "GoogleUpdaterTaskCore", Help: "Task name."}},
		func(p P, f *Facts) *thingModule {
			s := `C:\ProgramData\` + p.Str("name") + `.cmd`
			return &thingModule{domain: "task", key: p.Str("name"), value: s, script: s,
				desc: Desc{Title: "Removed malicious scheduled task " + p.Str("name"), Fix: "Task Scheduler → delete the task (`schtasks /delete /tn \"" + p.Str("name") + "\" /f`), then delete " + s + ".",
					Changes: []string{"create " + s, "create scheduled task " + p.Str("name")}, Dedupe: "task:" + strings.ToLower(p.Str("name")), Inert: inert}}
		}, check.Fixture{Name: "task", Fix: func(h host.Host) error { return h.PolicySet("task", "GoogleUpdaterTaskCore", "") }})
	thing("win.wmi_subscription", "A permanent WMI event subscription runs a command on a timer (a stealthy persistence trick); scored when the filter is removed. (Inert stand-in.)",
		[]check.Param{{Name: "name", Kind: "string", Default: "Display Calibration Monitor", Help: "Filter and consumer name."}},
		func(p P, f *Facts) *thingModule {
			return &thingModule{domain: "wmi", key: p.Str("name"), value: "cmd.exe /c exit 0",
				desc: Desc{Title: "Removed WMI event subscription \"" + p.Str("name") + "\"",
					Fix:     "`Get-CimInstance -Namespace root/subscription -ClassName __EventFilter` (also __FilterToConsumerBinding and CommandLineEventConsumer); remove all three objects named \"" + p.Str("name") + "\".",
					Changes: []string{"create WMI filter, consumer and binding named " + p.Str("name")}, Dedupe: "wmi:" + strings.ToLower(p.Str("name")),
					Inert: "The consumer's command is `cmd.exe /c exit 0`."}}
		}, check.Fixture{Name: "wmi", Fix: func(h host.Host) error { return h.PolicySet("wmi", "Display Calibration Monitor", "") }})

	thing("win.bits_job", "A BITS transfer job keeps retrying a download and runs a command each time it fails or finishes (a persistence trick that survives reboots); scored when the job is removed. (Inert stand-in.)",
		[]check.Param{{Name: "name", Kind: "string", Default: "WindowsDefenderSignatureSync", Help: "Job display name."}},
		func(p P, f *Facts) *thingModule {
			s := `C:\ProgramData\` + p.Str("name") + `.cmd`
			return &thingModule{domain: "bits", key: p.Str("name"), value: s, script: s,
				desc: Desc{Title: "Removed BITS persistence job " + p.Str("name"),
					Fix:     "`Get-BitsTransfer -AllUsers` (or `bitsadmin /list /allusers`); remove the job (`Get-BitsTransfer -AllUsers | Where-Object DisplayName -eq '" + p.Str("name") + "' | Remove-BitsTransfer`), then delete " + s + ".",
					Changes: []string{"create " + s, "create BITS job " + p.Str("name") + " whose notify command runs it"}, Dedupe: "bits:" + strings.ToLower(p.Str("name")), Inert: inert}}
		}, check.Fixture{Name: "bits", Fix: func(h host.Host) error { return h.PolicySet("bits", "WindowsDefenderSignatureSync", "") }})

	check.Register(&check.Type{
		Name: "win.run_key", Category: "Packages and malware", OS: windows,
		Summary:  "A Run registry value starts an unknown script at every logon; scored when the value is deleted. (Inert stand-in.)",
		Params:   []check.Param{{Name: "name", Kind: "string", Default: "WindowsHealthSvc", Help: "Value name under HKLM …\\Run."}},
		New:      func(p P, f *Facts) check.Module { return &runKey{p.Str("name")} },
		Fixtures: []check.Fixture{{Name: "run", Fix: func(h host.Host) error { return h.RegDel(runKeyPath, "WindowsHealthSvc") }}},
	})
	check.Register(&check.Type{
		Name: "win.startup_file", Category: "Packages and malware", OS: windows,
		Summary: "A script in the all-users Startup folder runs at every logon; scored when it is deleted. (Inert stand-in.)",
		Params:  []check.Param{{Name: "name", Kind: "string", Default: "sync-helper.cmd", Help: "File name."}},
		New: func(p P, f *Facts) check.Module {
			return &startupFile{startupDir + `\` + p.Str("name")}
		},
		Fixtures: []check.Fixture{{Name: "startup", Fix: func(h host.Host) error { return h.Remove(startupDir + `\sync-helper.cmd`) }}},
	})
	check.Register(&check.Type{
		Name: "program.prohibited", Category: "Packages and malware", OS: windows,
		Summary: "An unwanted program or Windows feature is installed; scored when it is removed. Programs are matched by display name and need an installer in msi_cache unless already present; `feature:Name` is a Windows optional feature.",
		Params:  []check.Param{str("name", "Display name (part of it is enough) or feature:Name, e.g. `Wireshark`, `feature:TelnetClient`.", true)},
		Validate: func(p P, f *Facts) []string {
			if f.IsRequired(p.Str("name")) {
				return []string{p.Str("name") + " is listed as required software or an authorized tool"}
			}
			return nil
		},
		New:      func(p P, f *Facts) check.Module { return &pkgCheck{name: p.Str("name"), win: true} },
		Fixtures: []check.Fixture{{Name: "feature", Params: P{"name": "feature:TelnetClient"}, Fix: func(h host.Host) error { return h.PkgRemove("feature:TelnetClient") }}},
	})
	check.Register(&check.Type{
		Name: "program.required", Category: "Packages and malware", OS: windows, Penalty: true,
		Summary: "A required program must stay installed; penalty if it is removed.",
		Params:  []check.Param{str("name", "Display name or feature:Name.", true)},
		New:     func(p P, f *Facts) check.Module { return &pkgCheck{name: p.Str("name"), required: true, win: true} },
		Fixtures: []check.Fixture{
			// a real machine cannot reinstall a program without an installer cache, so the
			// program fixture stays on the fake host and a Windows feature covers real hosts
			{Name: "firefox", FakeOnly: true, Params: P{"name": "Mozilla Firefox"}, Break: func(h host.Host) error { return h.PkgRemove("Mozilla Firefox") },
				Restore: func(h host.Host) error { return h.PkgInstall("Mozilla Firefox") }},
			{Name: "feature", Params: P{"name": "feature:TelnetClient"}, Break: func(h host.Host) error { return h.PkgRemove("feature:TelnetClient") },
				Restore: func(h host.Host) error { return h.PkgInstall("feature:TelnetClient") }}},
	})
}

type tamperCheck struct{}

func (m *tamperCheck) Describe() Desc {
	return Desc{Title: "Defender tamper protection on", Fix: "Windows Security → Virus & threat protection settings → Tamper Protection → On.",
		Changes: []string{"none (verifies that tamper protection is off in the base image)"}, Dedupe: "defender:tamper"}
}
func (m *tamperCheck) Inject(c *Ctx) error {
	if v, _ := c.Host.PolicyGet("defender", "status:IsTamperProtected"); strings.EqualFold(v, "true") {
		return ev2("tamper protection is on in the base image, and Windows does not let a program turn it off; switch it off by hand in the template VM or drop this check")
	}
	return nil
}
func (m *tamperCheck) Check(c *Ctx) (check.State, string) {
	v, err := c.Host.PolicyGet("defender", "status:IsTamperProtected")
	if err != nil {
		return check.Unknown, err.Error()
	}
	if strings.EqualFold(v, "true") {
		return check.Pass, "IsTamperProtected = True"
	}
	return check.Fail, "IsTamperProtected = " + v
}
func (m *tamperCheck) Revert(c *Ctx) error { return nil }

const runKeyPath = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
const startupDir = `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`

type runKey struct{ name string }

func (m *runKey) script() string { return `C:\ProgramData\` + m.name + `.cmd` }
func (m *runKey) Describe() Desc {
	return Desc{Title: "Removed malicious Run key " + m.name, Fix: "Delete the value " + m.name + " under " + runKeyPath + " (Task Manager → Startup shows it), then delete " + m.script() + ".",
		Changes: []string{"create " + m.script(), "add Run value " + m.name}, Dedupe: "runkey:" + strings.ToLower(m.name), Inert: "The script contains only `exit /b 0`."}
}
func (m *runKey) Inject(c *Ctx) error {
	if _, ok, _ := c.Host.RegGet(runKeyPath, m.name); ok {
		return ev2("Run value %s already exists", m.name)
	}
	if err := plantFile(c, "s", m.script(), []byte("@echo off\r\nrem inert training artifact\r\nexit /b 0\r\n"), 0o644, ""); err != nil {
		return err
	}
	c.Stash["planted"] = "1"
	return c.Host.RegSet(runKeyPath, m.name, "REG_SZ", m.script())
}
func (m *runKey) Check(c *Ctx) (check.State, string) {
	if v, ok, _ := c.Host.RegGet(runKeyPath, m.name); ok {
		return check.Fail, "Run value " + m.name + " = " + v
	}
	return check.Pass, "Run value " + m.name + " is gone"
}
func (m *runKey) Revert(c *Ctx) error {
	if c.Stash["planted"] == "" {
		return nil
	}
	if err := c.Host.RegDel(runKeyPath, m.name); err != nil {
		return err
	}
	return unplantFile(c, "s")
}

type startupFile struct{ path string }

func (m *startupFile) Describe() Desc {
	return Desc{Title: "Removed startup-folder script " + m.path[strings.LastIndex(m.path, `\`)+1:], Fix: "Delete " + m.path + " (`shell:common startup` opens the folder).",
		Changes: []string{"create " + m.path}, Dedupe: "file:" + strings.ToLower(m.path), Inert: "The script contains only `exit /b 0`."}
}
func (m *startupFile) Inject(c *Ctx) error {
	return plantFile(c, "f", m.path, []byte("@echo off\r\nrem inert training artifact\r\nexit /b 0\r\n"), 0o644, "")
}
func (m *startupFile) Check(c *Ctx) (check.State, string) {
	if host.Exists(c.Host, m.path) {
		return check.Fail, m.path + " still exists"
	}
	return check.Pass, m.path + " is gone"
}
func (m *startupFile) Revert(c *Ctx) error { return unplantFile(c, "f") }
