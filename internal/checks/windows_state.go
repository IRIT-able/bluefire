package checks

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// Checks modelled on a CyberPatriot State-round Server 2022 image: settings
// that live outside the registry values and local policy the other checks cover.

const (
	gpDir   = `C:\Windows\System32\GroupPolicy`
	polFile = gpDir + `\Machine\Registry.pol`
	auKey   = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	auPol   = `Software\Policies\Microsoft\Windows\WindowsUpdate\AU`
)

func utf16le(s string) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, utf16.Encode([]rune(s)))
	return b.Bytes()
}

// polEntry is one REG_DWORD entry of a Group Policy Registry.pol file.
func polEntry(key, name string, v uint32) []byte {
	var b bytes.Buffer
	b.Write(utf16le("[" + key + "\x00;" + name + "\x00;"))
	binary.Write(&b, binary.LittleEndian, uint32(4)) // REG_DWORD
	b.Write(utf16le(";"))
	binary.Write(&b, binary.LittleEndian, uint32(4)) // data size
	b.Write(utf16le(";"))
	binary.Write(&b, binary.LittleEndian, v)
	b.Write(utf16le("]"))
	return b.Bytes()
}

// polHas reports whether a Registry.pol file sets the DWORD value name to v.
func polHas(pol []byte, name string, v uint32) bool {
	n := utf16le(name + "\x00;")
	for i := bytes.Index(pol, n); i >= 0; {
		d := i + len(n) + 12 // type, ';', size, ';'
		if d+4 <= len(pol) && binary.LittleEndian.Uint32(pol[d:]) == v {
			return true
		}
		j := bytes.Index(pol[i+len(n):], n)
		if j < 0 {
			break
		}
		i += len(n) + j
	}
	return false
}

// localPolicy plants "automatic updates off" in the local Group Policy file
// as well as the registry, so fixing the registry alone is undone at the next
// policy refresh.
type localPolicy struct{}

func (localPolicy) Describe() Desc {
	return Desc{Title: "Local Group Policy no longer turns automatic updates off",
		Fix:     "gpedit.msc → Computer Configuration → Administrative Templates → Windows Components → Windows Update → \"Configure Automatic Updates\" → Not Configured or Enabled, then `gpupdate /force`. Changing only the registry value is undone by the policy file.",
		Changes: []string{"write " + polFile, "set " + auKey + `\NoAutoUpdate to 1`}, Dedupe: "localpolicy:noautoupdate"}
}

func (localPolicy) Inject(c *Ctx) error {
	pol := append([]byte{'P', 'R', 'e', 'g', 1, 0, 0, 0}, polEntry(auPol, "NoAutoUpdate", 1)...)
	if err := plantFile(c, "pol", polFile, pol, 0o644, ""); err != nil {
		return err
	}
	if gpt := gpDir + `\gpt.ini`; !host.Exists(c.Host, gpt) { // without it the file is never applied
		ini := "[General]\r\ngPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]\r\nVersion=1\r\n"
		if err := plantFile(c, "gpt", gpt, []byte(ini), 0o644, ""); err != nil {
			return err
		}
	}
	if v, ok, _ := c.Host.RegGet(auKey, "NoAutoUpdate"); ok {
		c.Stash["was"] = v
	}
	return c.Host.RegSet(auKey, "NoAutoUpdate", "REG_DWORD", "1")
}

func (localPolicy) Check(c *Ctx) (check.State, string) {
	if b, err := c.Host.ReadFile(polFile); err == nil && polHas(b, "NoAutoUpdate", 1) {
		return check.Fail, "the local policy file still turns automatic updates off"
	}
	if v, ok, _ := c.Host.RegGet(auKey, "NoAutoUpdate"); ok && v == "1" {
		return check.Fail, auKey + `\NoAutoUpdate = 1`
	}
	return check.Pass, "neither the policy file nor the registry turns automatic updates off"
}

func (localPolicy) Revert(c *Ctx) error {
	unplantFile(c, "pol")
	unplantFile(c, "gpt")
	if w, ok := c.Stash["was"]; ok {
		return c.Host.RegSet(auKey, "NoAutoUpdate", "REG_DWORD", w)
	}
	return c.Host.RegDel(auKey, "NoAutoUpdate")
}

func init() {
	check.Register(&check.Type{
		Name: "win.local_policy_updates", Category: "Service hardening", OS: windows,
		Summary: "The local Group Policy file (Registry.pol) and the registry both turn automatic updates off; scored when neither does. Fixing only the registry is undone at the next policy refresh.",
		New:     func(p P, f *Facts) check.Module { return localPolicy{} },
		Fixtures: []check.Fixture{{Name: "off", Setup: func(h host.Host) error { return h.MkdirAll(gpDir+`\Machine`, 0o755) }, Fix: func(h host.Host) error {
			h.Remove(polFile)
			return h.RegSet(auKey, "NoAutoUpdate", "REG_DWORD", "0")
		}}},
	})
	check.Register(&check.Type{
		Name: "win.exploit_protection", Category: "Kernel and network", OS: windows,
		Summary: "Control Flow Guard is switched off system-wide in Exploit protection; scored when it is on (or back to the default).",
		New: func(p P, f *Facts) check.Module {
			return &polModule{title: "Control Flow Guard enabled system-wide",
				fix:    "Windows Security → App & browser control → Exploit protection settings → Control flow guard (CFG) → Use default (On), or `Set-ProcessMitigation -System -Enable CFG`.",
				dedupe: "mitigation:cfg", domain: "mitigation", key: "CFG", expect: "~^(ON|NOTSET)$", plant: "OFF", def: "NOTSET"}
		},
		Fixtures: []check.Fixture{{Name: "cfg", Setup: func(h host.Host) error { return h.PolicySet("mitigation", "CFG", "NOTSET") }, Fix: func(h host.Host) error { return h.PolicySet("mitigation", "CFG", "ON") }}},
	})
	check.Register(&check.Type{
		Name: "win.lsa_package", Category: "Backdoors", OS: windows,
		Summary: "An unknown DLL is registered as an LSA notification package (it would see every password change); scored when it is removed from the list. (Inert stand-in: no DLL is planted.)",
		Params:  []check.Param{{Name: "name", Kind: "string", Default: "msv1_0aux", Help: "Package name, as listed in HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa → Notification Packages."}},
		New: func(p P, f *Facts) check.Module {
			n := p.Str("name")
			return &polModule{title: "Rogue LSA notification package " + n + " removed",
				fix:    "regedit → HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa → Notification Packages → delete the line `" + n + "` (keep rassfm and scecli).",
				dedupe: "lsa:" + n, domain: "lsa", key: n, expect: "False", plant: "True", def: "False"}
		},
		Fixtures: []check.Fixture{{Name: "pkg", Setup: func(h host.Host) error { return h.PolicySet("lsa", "msv1_0aux", "False") }, Fix: func(h host.Host) error { return h.PolicySet("lsa", "msv1_0aux", "False") }}},
	})
}

// chromeSetting plants an unsafe value in the (you) user's Chrome profile
// (Preferences JSON). The State round's Chrome checks were met by settings in
// the profile itself; a managed policy with the same effect also passes.
type chromeSetting struct {
	label, pref, expect, plant string
	policy, policyExpect       string
	edge                       bool // Microsoft Edge (Chromium) instead of Google Chrome
	f                          *Facts
}

const chromePolicyKey = `HKLM\SOFTWARE\Policies\Google\Chrome`
const edgePolicyKey = `HKLM\SOFTWARE\Policies\Microsoft\Edge`

func (m *chromeSetting) name() string {
	if m.edge {
		return "Edge"
	}
	return "Chrome"
}

func (m *chromeSetting) policyKey() string {
	if m.edge {
		return edgePolicyKey
	}
	return chromePolicyKey
}

func (m *chromeSetting) prefsPath(h host.Host) string {
	home := host.HomeOf(h, m.f.You)
	if !host.Exists(h, home) { // no profile yet: new profiles are copied from Default
		home = `C:\Users\Default`
	}
	if m.edge {
		return host.Join(h, home, `AppData\Local\Microsoft\Edge\User Data\Default\Preferences`)
	}
	return host.Join(h, home, `AppData\Local\Google\Chrome\User Data\Default\Preferences`)
}

func (m *chromeSetting) Describe() Desc {
	fix := m.name() + " → Settings → " + m.label + ", or set " + m.pref + " in the profile"
	if m.policy != "" {
		fix += ", or the " + m.name() + " policy " + m.policy + " = " + m.policyExpect + " under " + m.policyKey()
	}
	dd := "chrome:" + m.pref
	if m.edge {
		dd = "edge:" + m.pref
	}
	return Desc{Title: m.name() + ": " + m.label, Fix: fix + ".", Changes: []string{"set " + m.pref + " = " + m.plant + " in the (you) user's " + m.name() + " profile"},
		Dedupe: dd}
}

func (m *chromeSetting) Inject(c *Ctx) error {
	if matches(m.expect, m.plant) {
		return ev2("planted value already satisfies the expectation")
	}
	p := m.prefsPath(c.Host)
	var made []string
	for d := p[:strings.LastIndex(p, `\`)]; strings.Count(d, `\`) > 2 && !host.Exists(c.Host, d); d = d[:strings.LastIndex(d, `\`)] {
		made = append(made, d)
	}
	c.Stash["path"], c.Stash["dirs"] = p, strings.Join(made, "\n")
	saveFile(c, "orig", p)
	doc := map[string]any{}
	json.Unmarshal([]byte(host.ReadString(c.Host, p)), &doc)
	jsonSet(doc, strings.Split(m.pref, "."), typed(m.plant))
	b, _ := json.Marshal(doc)
	return c.Host.WriteFile(p, b, 0o644)
}

func (m *chromeSetting) Check(c *Ctx) (check.State, string) {
	if m.policy != "" {
		if v, ok, _ := c.Host.RegGet(m.policyKey(), m.policy); ok && matches(m.policyExpect, v) {
			return check.Pass, ev("%s policy %s = %s", m.name(), m.policy, v)
		}
	}
	doc := map[string]any{}
	if json.Unmarshal([]byte(host.ReadString(c.Host, m.prefsPath(c.Host))), &doc) != nil {
		return check.Fail, "the " + m.name() + " profile has no readable Preferences file"
	}
	v, ok := jsonGet(doc, strings.Split(m.pref, "."))
	if !ok {
		return check.Fail, m.pref + " is not set (" + m.name() + "'s default applies)"
	}
	s := fmt.Sprint(v)
	if f, ok := v.(float64); ok {
		s = strconv.FormatFloat(f, 'f', -1, 64)
	}
	if matches(m.expect, s) {
		return check.Pass, ev("%s = %s", m.pref, s)
	}
	return check.Fail, ev("%s = %s, expected %s", m.pref, s, expectText(m.expect))
}

func (m *chromeSetting) Revert(c *Ctx) error {
	p := c.Stash["path"]
	if p == "" {
		return nil
	}
	if err := restoreFile(c, "orig", p); err != nil {
		return err
	}
	for _, d := range strings.Split(c.Stash["dirs"], "\n") {
		if d != "" {
			if names, err := c.Host.List(d); err == nil && len(names) == 0 {
				c.Host.Remove(d)
			}
		}
	}
	return nil
}

func init() {
	check.Register(&check.Type{
		Name: "win.chrome_setting", Category: "Application security", OS: windows,
		Summary: "A Google Chrome safety or privacy setting is off in the (you) user's Chrome profile (Preferences); scored when the profile has the expected value, or when the named Chrome policy enforces it.",
		Params: []check.Param{str("label", "Answer-key wording, e.g. `Safe Browsing on`.", true),
			str("pref", "Dot path in the Preferences JSON, e.g. `safebrowsing.enabled`.", true),
			str("expect", "Expected value (`true`, `false`, a number).", true), str("plant", "Value to plant.", true),
			str("policy", "Optional Chrome policy name that also satisfies the check (HKLM\\SOFTWARE\\Policies\\Google\\Chrome).", false),
			str("policy_expect", "Value the policy must have.", false),
			{Name: "browser", Kind: "enum", Enum: []string{"chrome", "edge"}, Default: "chrome", Help: "Google Chrome, or Microsoft Edge (same Preferences format; policy under HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge)."}},
		New: func(p P, f *Facts) check.Module {
			return &chromeSetting{label: p.Str("label"), pref: p.Str("pref"), expect: p.Str("expect"), plant: p.Str("plant"),
				policy: p.Str("policy"), policyExpect: p.Str("policy_expect"), edge: p.Str("browser") == "edge", f: f}
		},
		Fixtures: []check.Fixture{
			{Name: "profile", Params: P{"label": "Safe Browsing on", "pref": "safebrowsing.enabled", "expect": "true", "plant": "false"},
				Fix: func(h host.Host) error {
					p := `C:\Users\Default\AppData\Local\Google\Chrome\User Data\Default\Preferences`
					if !host.Exists(h, p) {
						for _, u := range []string{"kestrel", "student"} {
							if q := `C:\Users\` + u + `\AppData\Local\Google\Chrome\User Data\Default\Preferences`; host.Exists(h, q) {
								p = q
							}
						}
					}
					doc := map[string]any{}
					json.Unmarshal([]byte(host.ReadString(h, p)), &doc)
					jsonSet(doc, []string{"safebrowsing", "enabled"}, true)
					b, _ := json.Marshal(doc)
					return h.WriteFile(p, b, 0o644)
				}},
			{Name: "edge", Params: P{"label": "SmartScreen on", "pref": "smartscreen.enabled", "expect": "true", "plant": "false", "browser": "edge"},
				Fix: func(h host.Host) error {
					p := `C:\Users\Default\AppData\Local\Microsoft\Edge\User Data\Default\Preferences`
					if q := `C:\Users\kestrel\AppData\Local\Microsoft\Edge\User Data\Default\Preferences`; host.Exists(h, q) {
						p = q
					}
					doc := map[string]any{}
					json.Unmarshal([]byte(host.ReadString(h, p)), &doc)
					jsonSet(doc, []string{"smartscreen", "enabled"}, true)
					b, _ := json.Marshal(doc)
					return h.WriteFile(p, b, 0o644)
				}},
			{Name: "policy", KeepsFix: true, Params: P{"label": "Ad topics off", "pref": "privacy_sandbox.m1.topics_enabled", "expect": "false", "plant": "true", "policy": "PrivacySandboxAdTopicsEnabled", "policy_expect": "0"},
				Fix: func(h host.Host) error {
					return h.RegSet(chromePolicyKey, "PrivacySandboxAdTopicsEnabled", "REG_DWORD", "0")
				}}},
	})
	check.Register(&check.Type{
		Name: "win.boot_dep", Category: "Kernel and network", OS: windows,
		Summary: "Data Execution Prevention is limited to Windows' own programs at boot (nx OptIn); scored when it covers every program (OptOut or AlwaysOn).",
		New: func(p P, f *Facts) check.Module {
			return &polModule{title: "Data Execution Prevention on for all programs",
				fix:    "System Properties → Advanced → Performance Settings → Data Execution Prevention → \"Turn on DEP for all programs and services except those I select\", or `bcdedit /set {current} nx OptOut` (takes effect after a restart).",
				dedupe: "bcd:nx", domain: "bcd", key: "nx", expect: "~^(OptOut|AlwaysOn)$", plant: "OptIn", def: "OptIn"}
		},
		Fixtures: []check.Fixture{{Name: "nx", Setup: func(h host.Host) error { return h.PolicySet("bcd", "nx", "OptOut") },
			Fix: func(h host.Host) error { return h.PolicySet("bcd", "nx", "AlwaysOn") }}},
	})
}

// ---- user rights, privileged groups and Active Directory ----

var rightNames = map[string]string{"SeInteractiveLogonRight": "Allow log on locally", "SeRemoteInteractiveLogonRight": "Allow log on through Remote Desktop Services",
	"SeNetworkLogonRight": "Access this computer from the network", "SeEnableDelegationPrivilege": "Enable computer and user accounts to be trusted for delegation",
	"SeDebugPrivilege": "Debug programs", "SeBackupPrivilege": "Back up files and directories", "SeRestorePrivilege": "Restore files and directories",
	"SeTakeOwnershipPrivilege": "Take ownership of files or other objects", "SeLoadDriverPrivilege": "Load and unload device drivers",
	"SeMachineAccountPrivilege": "Add workstations to domain", "SeTcbPrivilege": "Act as part of the operating system",
	"SeImpersonatePrivilege": "Impersonate a client after authentication", "SeShutdownPrivilege": "Shut down the system",
	"SeBatchLogonRight": "Log on as a batch job", "SeServiceLogonRight": "Log on as a service"}

func holds(list, account string) bool {
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" && strings.EqualFold(host.StripDomain(a), account) {
			return true
		}
	}
	return false
}

// userRight grants a user right to an account that should not have it. On a
// domain controller the host writes it into the Default Domain Controllers
// Policy, where the State round planted it.
type userRight struct{ right, account string }

func (m *userRight) Describe() Desc {
	n := rightNames[m.right]
	if n == "" {
		n = m.right
	}
	return Desc{Title: m.account + " removed from the user right \"" + n + "\"",
		Fix: "secpol.msc → Local Policies → User Rights Assignment → \"" + n + "\" → remove " + m.account +
			". On a domain controller: gpmc.msc → Default Domain Controllers Policy → Edit → Computer Configuration → Policies → Windows Settings → Security Settings → Local Policies → User Rights Assignment, then `gpupdate /force`.",
		Changes: []string{"grant " + m.right + " to " + m.account}, Dedupe: "right:" + strings.ToLower(m.right+":"+m.account)}
}

func (m *userRight) get(h host.Host) (string, error) {
	v, err := h.PolicyGet("right", m.right)
	if errors.Is(err, host.ErrNotExist) {
		return "", nil
	}
	return v, err
}

func (m *userRight) Inject(c *Ctx) error {
	cur, err := m.get(c.Host)
	if err != nil {
		return err
	}
	if holds(cur, m.account) {
		return ev2("%s already holds %s on the base image", m.account, m.right)
	}
	c.Stash["was"] = cur
	if cur != "" {
		cur += ","
	}
	return c.Host.PolicySet("right", m.right, cur+m.account)
}

func (m *userRight) Check(c *Ctx) (check.State, string) {
	cur, err := m.get(c.Host)
	if err != nil {
		return check.Unknown, err.Error()
	}
	if holds(cur, m.account) {
		return check.Fail, ev("%s = %s", m.right, cur)
	}
	return check.Pass, ev("%s no longer lists %s", m.right, m.account)
}

func (m *userRight) Revert(c *Ctx) error {
	if w, ok := c.Stash["was"]; ok {
		return c.Host.PolicySet("right", m.right, w)
	}
	return nil
}

// groupMember puts a user into a privileged group they must not be in.
type groupMember struct{ group, user string }

func (m *groupMember) Describe() Desc {
	return Desc{Title: m.user + " is not a member of " + m.group,
		Fix:     "Computer Management → Local Users and Groups (on a domain controller: Active Directory Users and Computers) → " + m.group + " → remove " + m.user + ".",
		Changes: []string{"add " + m.user + " to " + m.group}, Dedupe: "member:" + strings.ToLower(m.group+":"+m.user)}
}

func (m *groupMember) Inject(c *Ctx) error {
	if host.InGroup(c.Host, m.group, m.user) {
		return ev2("%s is already in %s on the base image", m.user, m.group)
	}
	c.Stash["added"] = "1"
	return c.Host.GroupAddMember(m.group, m.user)
}

func (m *groupMember) Check(c *Ctx) (check.State, string) {
	if _, ok := host.FindGroup(c.Host, m.group); !ok {
		return check.Unknown, "group " + m.group + " not found"
	}
	if host.InGroup(c.Host, m.group, m.user) {
		return check.Fail, m.user + " is in " + m.group
	}
	return check.Pass, m.user + " is not in " + m.group
}

func (m *groupMember) Revert(c *Ctx) error {
	if c.Stash["added"] != "" {
		return c.Host.GroupDelMember(m.group, m.user)
	}
	return nil
}

// dcFacts is DefaultFacts on a domain controller, for the AD fixtures.
var dcFacts = func() *Facts { f := check.DefaultFacts("windows"); f.Domain = "corp.example"; return f }()

func needDomain(p P, f *Facts) []string {
	if f.Domain == "" {
		return []string{"needs a domain controller: set domain: in the scenario"}
	}
	return nil
}

var adAccountText = map[string][2]string{
	"no_preauth":          {"requires Kerberos pre-authentication (not AS-REP roastable)", "Active Directory Users and Computers → the user → Account → untick \"Do not require Kerberos preauthentication\" (`Set-ADAccountControl <user> -DoesNotRequirePreAuth $false`)."},
	"never_expires":       {"has a password that expires", "Active Directory Users and Computers → the user → Account → untick \"Password never expires\" (`Set-ADUser <user> -PasswordNeverExpires $false`)."},
	"not_required":        {"must have a password", "`Set-ADUser <user> -PasswordNotRequired $false` (the flag lets the account have an empty password)."},
	"reversible":          {"password is not stored with reversible encryption", "Active Directory Users and Computers → the user → Account → untick \"Store password using reversible encryption\", then set a new password."},
	"protocol_transition": {"may no longer use any authentication protocol for constrained delegation", "Active Directory Users and Computers → the user → Delegation → \"Use Kerberos only\" or \"Do not trust this user for delegation\" (`Set-ADAccountControl <user> -TrustedToAuthForDelegation $false`; also clear msDS-AllowedToDelegateTo). With protocol transition the account can get a ticket as any user, administrators included, to the services it may delegate to."},
	"delegation":          {"is not trusted for unconstrained delegation", "Active Directory Users and Computers → the user → Delegation → \"Do not trust this user for delegation\" (`Set-ADAccountControl <user> -TrustedForDelegation $false`). Unconstrained delegation lets the account impersonate anyone who connects to it, including domain admins."},
}

func init() {
	check.Register(&check.Type{
		Name: "win.user_right", Category: "Password policy", OS: windows,
		Summary: "An account that should not have it is granted a user right (log on locally, trusted for delegation, debug programs…); scored when the account no longer holds it. On a domain controller it is planted in the Default Domain Controllers Policy.",
		Params: []check.Param{str("right", "Right as secedit names it, e.g. `SeEnableDelegationPrivilege`, `SeInteractiveLogonRight`.", true),
			str("account", "Account or group to grant it to, e.g. `Guest` or a user.", true)},
		New: func(p P, f *Facts) check.Module { return &userRight{right: p.Str("right"), account: p.Str("account")} },
		Fixtures: []check.Fixture{{Name: "guest", Params: P{"right": "SeInteractiveLogonRight", "account": "Guest"},
			Setup: func(h host.Host) error {
				return h.PolicySet("right", "SeInteractiveLogonRight", `BUILTIN\Administrators,BUILTIN\Users`)
			},
			Fix: func(h host.Host) error {
				return h.PolicySet("right", "SeInteractiveLogonRight", `BUILTIN\Administrators,BUILTIN\Users`)
			}}},
	})
	check.Register(&check.Type{
		Name: "win.group_member", Category: "Accounts", OS: windows,
		Summary: "A README user is in a privileged group (Domain Admins, Enterprise Admins, Backup Operators…) they must not be in; scored when removed.",
		Params:  []check.Param{str("group", "Group, e.g. `Domain Admins`.", true), str("user", "README user to add.", true)},
		Validate: func(p P, f *Facts) []string {
			if !f.IsAuthorized(p.Str("user")) {
				return []string{"user must be a README user (unauthorized accounts are scored by user.unauthorized)"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &groupMember{group: p.Str("group"), user: p.Str("user")} },
		Fixtures: []check.Fixture{{Name: "backup", Params: P{"group": "Backup Operators", "user": "kestrel"},
			Setup: func(h host.Host) error {
				if _, ok := host.FindGroup(h, "Backup Operators"); !ok {
					return h.GroupAdd("Backup Operators")
				}
				return nil
			},
			Fix: func(h host.Host) error { return h.GroupDelMember("Backup Operators", "kestrel") }}},
	})
	check.Register(&check.Type{
		Name: "win.ad_account", Category: "Accounts", OS: windows,
		Summary: "Domain controller: an Active Directory account has a dangerous flag (no Kerberos pre-authentication = AS-REP roastable, password never expires, password not required, reversible encryption, trusted for unconstrained delegation); scored when the flag is cleared.",
		Params: []check.Param{str("user", "Account.", true),
			{Name: "setting", Kind: "enum", Enum: []string{"no_preauth", "never_expires", "not_required", "reversible", "delegation", "protocol_transition"}, Required: true, Help: "Which flag to set."}},
		Validate: needDomain,
		New: func(p P, f *Facts) check.Module {
			u, s := p.Str("user"), p.Str("setting")
			return &polModule{title: u + " " + adAccountText[s][0], fix: adAccountText[s][1],
				dedupe: "aduac:" + strings.ToLower(u) + ":" + s, domain: "aduac", key: u + ":" + s, expect: "False", plant: "True", def: "False"}
		},
		Fixtures: []check.Fixture{{Name: "preauth", FakeOnly: true, Facts: dcFacts, Params: P{"user": "kestrel", "setting": "no_preauth"},
			Setup: func(h host.Host) error { return h.PolicySet("aduac", "kestrel:no_preauth", "False") },
			Fix:   func(h host.Host) error { return h.PolicySet("aduac", "kestrel:no_preauth", "False") }}},
	})
	check.Register(&check.Type{
		Name: "win.ad_spn", Category: "Accounts", OS: windows,
		Summary: "Domain controller: an ordinary user account carries a service principal name, so any domain user can request a ticket for it and crack its password offline (Kerberoasting); scored when the SPN is removed.",
		Params:  []check.Param{str("user", "Account.", true), str("spn", "Service principal name, e.g. MSSQLSvc/db01.corp.local:1433.", true)},
		Validate: func(p P, f *Facts) []string {
			errs := needDomain(p, f)
			if !strings.Contains(p.Str("spn"), "/") || strings.ContainsAny(p.Str("spn"), "'\"") {
				errs = append(errs, "spn must look like service/host[:port] and contain no quotes")
			}
			return errs
		},
		New: func(p P, f *Facts) check.Module {
			u, spn := p.Str("user"), p.Str("spn")
			return &polModule{title: u + " no longer has the service principal name " + spn + " (not Kerberoastable)",
				fix:    "`setspn -L " + u + "` lists it; remove it with `setspn -D " + spn + " " + u + "` (or Set-ADUser " + u + " -ServicePrincipalNames @{Remove='" + spn + "'}). A user account with an SPN and a weak password can be cracked offline by any domain user.",
				dedupe: "adspn:" + strings.ToLower(u) + ":" + strings.ToLower(spn), domain: "adspn", key: u + ":" + spn, expect: "False", plant: "True", def: "False"}
		},
		Fixtures: []check.Fixture{{Name: "setspn", FakeOnly: true, Facts: dcFacts, Params: P{"user": "kestrel", "spn": "MSSQLSvc/db01.corp.example:1433"},
			Setup: func(h host.Host) error {
				return h.PolicySet("adspn", "kestrel:MSSQLSvc/db01.corp.example:1433", "False")
			},
			Fix: func(h host.Host) error {
				return h.PolicySet("adspn", "kestrel:MSSQLSvc/db01.corp.example:1433", "False")
			}}},
	})
	check.Register(&check.Type{
		Name: "win.ad_adminsdholder", Category: "Accounts", OS: windows,
		Summary:  "Domain controller: an ordinary user has Full Control of the AdminSDHolder object, which Windows copies onto every protected admin account and group every hour (a hidden route back to Domain Admin); scored when the entry is gone.",
		Params:   []check.Param{str("user", "Account given Full Control.", true)},
		Validate: needDomain,
		New: func(p P, f *Facts) check.Module {
			u := p.Str("user")
			return &polModule{title: u + " no longer has rights on AdminSDHolder",
				fix:    "Active Directory Users and Computers → View → Advanced Features → System → AdminSDHolder → Properties → Security: remove " + u + " (or `dsacls \"CN=AdminSDHolder,CN=System,<domain DN>\" /R <DOMAIN>\\" + u + "`). Then check the protected groups' own permissions, because SDProp has already copied the entry there.",
				dedupe: "adminsdholder:" + strings.ToLower(u), domain: "adminsdholder", key: u, expect: "False", plant: "True", def: "False"}
		},
		Fixtures: []check.Fixture{{Name: "acl", FakeOnly: true, Facts: dcFacts, Params: P{"user": "kestrel"},
			Setup: func(h host.Host) error { return h.PolicySet("adminsdholder", "kestrel", "False") },
			Fix:   func(h host.Host) error { return h.PolicySet("adminsdholder", "kestrel", "False") }}},
	})
	check.Register(&check.Type{
		Name: "win.dns_zone_transfer", Category: "Service hardening", OS: windows,
		Summary:  "Domain controller: a DNS zone may be transferred to any server; scored when transfers are off or limited to the zone's name servers or listed servers.",
		Params:   []check.Param{str("zone", "Zone (default: the scenario's domain).", false)},
		Validate: needDomain,
		New: func(p P, f *Facts) check.Module {
			z := p.Str("zone")
			if z == "" {
				z = f.Domain
			}
			return &polModule{title: "DNS zone " + z + " cannot be transferred to any server",
				fix:    "DNS Manager → the zone → Properties → Zone Transfers → untick \"Allow zone transfers\" (or only to listed servers): `Set-DnsServerPrimaryZone " + z + " -SecureSecondaries NoTransfer`.",
				dedupe: "dnsxfer:" + strings.ToLower(z), domain: "dnsxfer", key: z, expect: "~^(NoTransfer|TransferToSecureServers|TransferToZoneNameServer)$", plant: "TransferAnyServer"}
		},
		Fixtures: []check.Fixture{{Name: "zone", FakeOnly: true, Facts: dcFacts, Params: P{"zone": "corp.example"},
			Setup: func(h host.Host) error { return h.PolicySet("dnsxfer", "corp.example", "NoTransfer") },
			Fix:   func(h host.Host) error { return h.PolicySet("dnsxfer", "corp.example", "NoTransfer") }}},
	})
}
