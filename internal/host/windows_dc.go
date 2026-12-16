//go:build windows

package host

import (
	"strconv"
	"strings"
)

// Domain controller support. On a DC there are no local users or groups (the
// local account database is the domain), and the Default Domain Policy and the
// Default Domain Controllers Policy override local security policy at every
// refresh, so settings are planted in those policies as well.

const (
	domainPolicy = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	dcPolicy     = "{6AC1786C-016F-11D2-945F-00C04fB984F9}"
	auditCSE     = "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
)

// isDC reports whether the machine is a domain controller (DomainRole 4 or 5).
func (w *Windows) isDC() bool {
	w.mu.Lock()
	if w.dc != nil {
		v := *w.dc
		w.mu.Unlock()
		return v
	}
	w.mu.Unlock()
	out, err := w.runPS("(Get-CimInstance Win32_ComputerSystem).DomainRole")
	if err != nil {
		return false
	}
	v := strings.TrimSpace(out) == "4" || strings.TrimSpace(out) == "5"
	w.mu.Lock()
	w.dc = &v
	w.mu.Unlock()
	return v
}

func (w *Windows) dcUsers() ([]User, error) {
	out, err := w.ps(`@(Get-ADUser -Filter * -Properties Description,pwdLastSet | ForEach-Object { [pscustomobject]@{Name=$_.SamAccountName;Enabled=[bool]$_.Enabled;SID=$_.SID.Value;Desc=[string]$_.Description;Expired=[int]($_.pwdLastSet -eq 0)} }) | ConvertTo-Json -Compress`)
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

func (w *Windows) dcGroups() ([]Group, error) {
	out, err := w.ps(`@(Get-ADGroup -Filter * -Properties member | ForEach-Object { [pscustomobject]@{Name=$_.Name;SID=$_.SID.Value;Members=@($_.member | ForEach-Object { (Get-ADObject $_ -Properties sAMAccountName).sAMAccountName } | Where-Object { $_ })} }) | ConvertTo-Json -Compress -Depth 4`)
	if err != nil {
		return nil, err
	}
	type rec struct {
		Name, SID string
		Members   []string
	}
	var gs []Group
	for _, r := range jsonList[rec](out) {
		gs = append(gs, Group{Name: r.Name, GID: rid(r.SID), Members: r.Members})
	}
	return gs, nil
}

func (w *Windows) dcUserAdd(s UserSpec) error {
	_, err := w.ps("New-ADUser -Name " + psq(s.Name) + " -SamAccountName " + psq(s.Name) + " -Description " + psq(s.Comment) +
		" -AccountPassword (ConvertTo-SecureString ('Bf#' + [guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force) -Enabled $true")
	return err
}

// dcSetPassword relaxes the domain password policy only if the password is
// refused, and always puts it back.
func (w *Windows) dcSetPassword(name, plain string) error {
	n, p := psq(name), psq(plain)
	_, err := w.ps(`$s = if (` + p + `) { ConvertTo-SecureString ` + p + ` -AsPlainText -Force } else { New-Object Security.SecureString }
if (-not ` + p + `) { Set-ADUser ` + n + ` -PasswordNotRequired $true }
try { Set-ADAccountPassword ` + n + ` -Reset -NewPassword $s } catch {
  $pol = Get-ADDefaultDomainPasswordPolicy
  Set-ADDefaultDomainPasswordPolicy -Identity $pol.DistinguishedName -ComplexityEnabled $false -MinPasswordLength 0 -PasswordHistoryCount 0 -MinPasswordAge 0
  try { Set-ADAccountPassword ` + n + ` -Reset -NewPassword $s }
  finally { Set-ADDefaultDomainPasswordPolicy -Identity $pol.DistinguishedName -ComplexityEnabled $pol.ComplexityEnabled -MinPasswordLength $pol.MinPasswordLength -PasswordHistoryCount $pol.PasswordHistoryCount -MinPasswordAge $pol.MinPasswordAge }
}`)
	return err
}

func (w *Windows) dcGroupMember(group, user string, add bool) error {
	verb := "Remove-ADGroupMember -Confirm:$false"
	if add {
		verb = "Add-ADGroupMember"
	}
	_, err := w.ps(verb + " -Identity " + psq(group) + " -Members " + psq(user))
	return err
}

// gpoEdit sets (or, with value "", removes) one key of one section of a
// domain policy's security template, then bumps the policy version so it is
// applied. Rights values are account names, written as SIDs.
func (w *Windows) gpoEdit(guid, section, key, value string, rights bool) error {
	conv := ""
	if rights {
		conv = `$v = @($v -split ',' | Where-Object { $_.Trim() } | ForEach-Object { '*' + ([Security.Principal.NTAccount]$_.Trim()).Translate([Security.Principal.SecurityIdentifier]).Value }) -join ','
`
	}
	_, err := w.ps(`$g=` + psq(guid) + `; $sec=` + psq("["+section+"]") + `; $k=` + psq(key) + `; $v=` + psq(value) + `
` + conv + `$root = "$env:windir\SYSVOL\domain\Policies\$g"
$inf = "$root\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
New-Item -ItemType Directory -Force (Split-Path $inf) | Out-Null
$lines = if (Test-Path $inf) { @(Get-Content $inf) } else { @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') }
$out = New-Object Collections.Generic.List[string]; $in = $false; $done = $false
foreach ($l in $lines) {
  if ($l -match '^\s*\[') { if ($in -and -not $done) { if ($v -ne '') { $out.Add("$k = $v") }; $done = $true }; $in = ($l.Trim() -eq $sec) }
  elseif ($in -and $l -match ('^\s*' + [regex]::Escape($k) + '\s*=')) { continue }
  $out.Add($l)
}
if (-not $done -and $v -ne '') { if (-not $in) { $out.Add($sec) }; $out.Add("$k = $v") }
Set-Content $inf $out -Encoding Unicode
` + gpoBump)
	return err
}

// gpoBump raises the version in GPT.INI and in the directory, which is what
// makes Group Policy apply a changed policy. $g and $root must be set.
const gpoBump = `$ini = "$root\GPT.INI"; $t = Get-Content $ini -Raw
$n = [int]([regex]::Match($t, '(?im)^Version=(\d+)').Groups[1].Value) + 1
Set-Content $ini ([regex]::Replace($t, '(?im)^Version=\d+', "Version=$n")) -Encoding ASCII -NoNewline
Set-ADObject "CN=$g,CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)" -Replace @{versionNumber = $n}
gpupdate.exe /force /target:computer | Out-Null`

// gpoAudit writes one subcategory into the DC policy's audit.csv (advanced
// audit policy), registering the audit extension on the policy if needed.
func (w *Windows) gpoAudit(sub, value string) error {
	s, f := AuditFlags(value)
	n := 0
	if s == "enable" {
		n |= 1
	}
	if f == "enable" {
		n |= 2
	}
	incl := map[int]string{0: "No Auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}[n]
	_, err := w.ps(`$g=` + psq(dcPolicy) + `; $sub=` + psq(sub) + `; $incl=` + psq(incl) + `; $val=` + strconv.Itoa(n) + `
$guid = $null; foreach ($l in auditpol.exe /list /subcategory:* /v) { if ($l -match ('^\s*' + [regex]::Escape($sub) + '\s+(\{[0-9A-Fa-f-]+\})\s*$')) { $guid = $Matches[1] } }
if (-not $guid) { throw "unknown audit subcategory $sub" }
$root = "$env:windir\SYSVOL\domain\Policies\$g"
$csv = "$root\MACHINE\Microsoft\Windows NT\Audit\audit.csv"
New-Item -ItemType Directory -Force (Split-Path $csv) | Out-Null
$rows = if (Test-Path $csv) { @(Get-Content $csv | Select-Object -Skip 1 | Where-Object { $_ -and $_ -notmatch [regex]::Escape($guid) }) } else { @() }
@('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value') + $rows + ",System,Audit $sub,$guid,$incl,,$val" | Set-Content $csv -Encoding ASCII
$dn = "CN=$g,CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)"
$ext = [string](Get-ADObject $dn -Properties gPCMachineExtensionNames).gPCMachineExtensionNames
if ($ext -notlike '*F3CCC681-B74C-4060-9F26-CD84525DCA2A*') {
  $ext = -join (@([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object Value) + ` + psq(auditCSE) + ` | Sort-Object)
  Set-ADObject $dn -Replace @{gPCMachineExtensionNames = $ext}
}
` + gpoBump)
	return err
}

// rightGet returns the accounts that hold a user right, as names.
func (w *Windows) rightGet(key string) (string, error) {
	return w.ps(`$t = Join-Path $env:TEMP ('bf-ur-' + $PID + '.inf'); secedit.exe /export /cfg $t /areas USER_RIGHTS /quiet | Out-Null
$l = Get-Content $t | Where-Object { $_ -match ('^' + [regex]::Escape(` + psq(key) + `) + '\s*=') } | Select-Object -First 1; Remove-Item $t
if ($l) { (($l -split '=', 2)[1] -split ',' | Where-Object { $_.Trim() } | ForEach-Object { $x = $_.Trim(); if ($x -like '[*]S-*') { try { ([Security.Principal.SecurityIdentifier]$x.Substring(1)).Translate([Security.Principal.NTAccount]).Value } catch { $x } } else { $x } }) -join ',' }`)
}

// rightSet makes value (account names, comma-separated) the holders of a user
// right: in the Default Domain Controllers Policy on a DC, locally elsewhere.
func (w *Windows) rightSet(key, value string) error {
	if w.isDC() {
		return w.gpoEdit(dcPolicy, "Privilege Rights", key, value, true)
	}
	inf := "[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\n" + strings.Map(alnum, key) + " = __SIDS__\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"
	_, err := w.ps(`$v=` + psq(value) + `
$v = @($v -split ',' | Where-Object { $_.Trim() } | ForEach-Object { '*' + ([Security.Principal.NTAccount]$_.Trim()).Translate([Security.Principal.SecurityIdentifier]).Value }) -join ','
$t = Join-Path $env:TEMP ('bf-ur-' + $PID)
(` + psq(inf) + `).Replace('__SIDS__', $v) | Set-Content "$t.inf" -Encoding Unicode -NoNewline
secedit.exe /configure /db "$t.sdb" /cfg "$t.inf" /areas USER_RIGHTS /quiet | Out-Null; Remove-Item "$t.inf", "$t.sdb" -ErrorAction SilentlyContinue`)
	return err
}

var adFlags = map[string]string{"no_preauth": "DoesNotRequirePreAuth", "never_expires": "PasswordNeverExpires",
	"not_required": "PasswordNotRequired", "reversible": "AllowReversiblePasswordEncryption", "delegation": "TrustedForDelegation",
	"protocol_transition": "TrustedToAuthForDelegation"}

// adObjPS sets $o to the AD object named by obj (a sAMAccountName, or
// "domain" for the domain object) with attribute attr loaded.
func adObjPS(obj, attr string) string {
	sel := "Get-ADObject -Filter \"sAMAccountName -eq '" + strings.ReplaceAll(obj, "'", "''") + "'\""
	if strings.EqualFold(obj, "domain") {
		sel = "Get-ADObject (Get-ADDomain).DistinguishedName"
	}
	return "Import-Module ActiveDirectory; $o = " + sel + " -Properties " + psq(attr) + "; if (-not $o) { throw 'no such object: " + strings.ReplaceAll(obj, "'", "") + "' }; "
}

// adAttrGet returns the attribute's values joined with ";" ("" when cleared).
func (w *Windows) adAttrGet(key string) (string, error) {
	obj, attr, _ := strings.Cut(key, "|")
	out, err := w.ps(adObjPS(obj, attr) + "[string]::Join(';', @($o." + psq(attr) + " | Where-Object { $_ -ne $null }))")
	return strings.TrimSpace(out), err
}

// adAttrSet replaces the attribute's values (";"-separated); "" clears it.
func (w *Windows) adAttrSet(key, value string) error {
	obj, attr, _ := strings.Cut(key, "|")
	if value == "" {
		_, err := w.ps(adObjPS(obj, attr) + "Set-ADObject -Identity $o -Clear " + psq(attr))
		return err
	}
	var vals []string
	for _, v := range strings.Split(value, ";") {
		if _, err := strconv.Atoi(v); err == nil {
			vals = append(vals, v)
		} else {
			vals = append(vals, psq(v))
		}
	}
	rhs := vals[0]
	if len(vals) > 1 {
		rhs = "@(" + strings.Join(vals, ",") + ")"
	}
	_, err := w.ps(adObjPS(obj, attr) + "Set-ADObject -Identity $o -Replace @{" + psq(attr) + "=" + rhs + "}")
	return err
}

// adminSDHolderPS sets $d (the AdminSDHolder object's AD: path) and $n (DOMAIN\user) for user u.
func adminSDHolderPS(u string) string {
	return "Import-Module ActiveDirectory; $dom = Get-ADDomain; $d = 'AD:\\CN=AdminSDHolder,CN=System,' + $dom.DistinguishedName; " +
		"$n = $dom.NetBIOSName + '\\' + " + psq(u) + "; "
}

// dcsyncPS sets $d (the domain root's AD: path), $n (DOMAIN\user) and $g (the
// two directory-replication extended rights a DCSync attack needs).
func dcsyncPS(u string) string {
	return "Import-Module ActiveDirectory; $dom = Get-ADDomain; $d = 'AD:\\' + $dom.DistinguishedName; $n = $dom.NetBIOSName + '\\' + " + psq(u) + "; " +
		"$g = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'); "
}

func (w *Windows) dcsyncGet(u string) (string, error) {
	out, err := w.ps(dcsyncPS(u) + "[string]([bool]@((Get-Acl $d).Access | Where-Object { $_.IdentityReference.Value -eq $n -and $_.AccessControlType -eq 'Allow' -and $g -contains $_.ObjectType.ToString() }).Count)")
	return strings.TrimSpace(out), err
}

func (w *Windows) dcsyncSet(u, value string) error {
	script := dcsyncPS(u) + "$acl = Get-Acl $d; "
	if strings.EqualFold(value, "true") {
		script += "$sid = (Get-ADUser " + psq(u) + ").SID; foreach ($x in $g) { $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, 'ExtendedRight', 'Allow', [guid]$x))) }; "
	} else {
		script += "@($acl.Access | Where-Object { $_.IdentityReference.Value -eq $n -and $g -contains $_.ObjectType.ToString() }) | ForEach-Object { [void]$acl.RemoveAccessRule($_) }; "
	}
	_, err := w.ps(script + "Set-Acl -Path $d -AclObject $acl")
	return err
}

// gpoRegBump makes a domain policy apply a changed Machine\Registry.pol:
// registers the registry extension on the policy if needed and bumps its version.
func (w *Windows) gpoRegBump(guid string) error {
	_, err := w.ps(`$g=` + psq(guid) + `
$root = "$env:windir\SYSVOL\domain\Policies\$g"
$dn = "CN=$g,CN=Policies,CN=System,$((Get-ADDomain).DistinguishedName)"
$ext = [string](Get-ADObject $dn -Properties gPCMachineExtensionNames).gPCMachineExtensionNames
if ($ext -notlike '*35378EAC-683F-11D2-A89A-00C04FBBCFA2*') {
  $ext = -join (@([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object Value) + '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]' | Sort-Object)
  Set-ADObject $dn -Replace @{gPCMachineExtensionNames = $ext}
}
` + gpoBump)
	return err
}
