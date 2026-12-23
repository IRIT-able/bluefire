package checks

import (
	"strconv"
	"strings"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

func notYou(param string) func(P, *Facts) []string {
	return func(p P, f *Facts) []string {
		if strings.EqualFold(p.Str(param), f.You) {
			return []string{"this check would touch the (you) account " + f.You + "; Bluefire never changes or scores that account's password or login"}
		}
		return nil
	}
}

func init() {
	check.Register(&check.Type{
		Name: "user.hidden_uid0", Category: "Accounts", OS: unix,
		Summary: "A second account with UID 0 hides among the users; scored when it is removed (or given a normal UID).",
		Params:  []check.Param{str("user", "Name of the hidden root-equivalent account.", true)},
		Validate: func(p P, f *Facts) []string {
			if f.IsAuthorized(p.Str("user")) {
				return []string{"user " + p.Str("user") + " is an authorized account"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &hiddenRoot{p.Str("user")} },
		Fixtures: []check.Fixture{{Name: "toor", Params: P{"user": "sysbackup"},
			Fix: func(h host.Host) error { return h.UserDel("sysbackup") }}},
	})
	check.Register(&check.Type{
		Name: "user.system_shell", Category: "Accounts", OS: unix,
		Summary: "A system account (games, www-data, …) has a login shell; scored when it is set back to nologin/false.",
		Params: []check.Param{str("user", "Existing system account, e.g. games.", true),
			{Name: "shell", Kind: "string", Default: "/bin/bash", Help: "Login shell to plant."}},
		New: func(p P, f *Facts) check.Module { return &systemShell{p.Str("user"), p.Str("shell")} },
		Fixtures: []check.Fixture{{Name: "games", Params: P{"user": "games"},
			Fix: func(h host.Host) error {
				return h.UserMod("games", host.UserChange{Shell: host.Str("/usr/sbin/nologin")})
			}}},
	})
	check.Register(&check.Type{
		Name: "user.empty_password", Category: "Accounts", OS: allOS,
		Summary:  "An authorized user has no password at all; scored when a password is set (or the account is locked).",
		Params:   []check.Param{str("user", "Authorized account to strip the password from.", true)},
		Validate: notYou("user"),
		New:      func(p P, f *Facts) check.Module { return &weakPass{user: p.Str("user")} },
		// On Windows an existing password cannot be read back, so Revert can only
		// restore accounts the check created; the Windows fixtures use a new account.
		Fixtures: alsoBSD(
			check.Fixture{Name: "blank", OS: "linux", Params: P{"user": "tobias"},
				Fix: func(h host.Host) error { return h.SetPassword("tobias", "Vq7!marble-Orbit", "fixsalt") }},
			check.Fixture{Name: "blank-win", OS: "windows", Params: P{"user": "quill"},
				Fix: func(h host.Host) error { return h.SetPassword("quill", "Vq7!marble-Orbit", "") }}),
	})
	check.Register(&check.Type{
		Name: "user.weak_password", Category: "Accounts", OS: allOS,
		Summary: "An account has a weak, known password (list it in the README for an admin); scored when the password is changed.",
		Params: []check.Param{str("user", "Account that gets the weak password.", true),
			str("password", "The weak password to plant, e.g. stormsend.", true)},
		Validate: func(p P, f *Facts) []string {
			out := notYou("user")(p, f)
			for _, a := range f.Admins {
				if strings.EqualFold(a.Name, p.Str("user")) && a.Password != "" && a.Password != p.Str("password") {
					out = append(out, "administrator "+a.Name+" is listed in the README with password "+a.Password+", but this check plants "+p.Str("password")+"; make them the same so the README is truthful")
				}
			}
			return out
		},
		New: func(p P, f *Facts) check.Module { return &weakPass{user: p.Str("user"), weak: p.Str("password")} },
		Fixtures: alsoBSD(
			check.Fixture{Name: "word", OS: "linux", Params: P{"user": "mina", "password": "stormsend"},
				Fix: func(h host.Host) error { return h.SetPassword("mina", "Vq7!marble-Orbit", "fixsalt") }},
			check.Fixture{Name: "word-win", OS: "windows", Params: P{"user": "quill", "password": "stormsend"},
				Fix: func(h host.Host) error { return h.SetPassword("quill", "Vq7!marble-Orbit", "") }}),
	})
	check.Register(&check.Type{
		Name: "task.group", Category: "Accounts", OS: allOS,
		Summary: "README task: create a group and add the named users to it.",
		Params: []check.Param{str("group", "Group the competitor must create.", true),
			{Name: "members", Kind: "list", Required: true, Help: "Users who must be members."}},
		New: func(p P, f *Facts) check.Module { return &taskGroup{p.Str("group"), p.List("members")} },
		Fixtures: []check.Fixture{{Name: "new-group", Params: P{"group": "radiology", "members": []any{"tobias", "mina"}},
			Fix: func(h host.Host) error {
				h.GroupAdd("radiology")
				h.GroupAddMember("radiology", "tobias")
				return h.GroupAddMember("radiology", "mina")
			}}},
	})
	check.Register(&check.Type{
		Name: "task.user_create", Category: "Accounts", OS: allOS,
		Summary: "README task: create an account for a new employee (optionally as an administrator).",
		Params: []check.Param{str("user", "Account the competitor must create. Do not also list it under users.", true),
			{Name: "admin", Kind: "bool", Default: false, Help: "Whether the new account must be an administrator."}},
		Validate: func(p P, f *Facts) []string {
			if f.IsAuthorized(p.Str("user")) {
				return []string{"user " + p.Str("user") + " is already listed under you/users, so the build would create it and the task would be done before the round starts; remove it from the list (the README task introduces the new employee)"}
			}
			return nil
		},
		New: func(p P, f *Facts) check.Module { return &taskUser{p.Str("user"), p.Bool("admin")} },
		Fixtures: []check.Fixture{
			{Name: "standard", Params: P{"user": "ines"}, Fix: func(h host.Host) error {
				h.UserAdd(host.UserSpec{Name: "ines", UID: -1})
				return h.SetPassword("ines", "Vq7!marble-Orbit", "fixsalt")
			}},
			{Name: "admin", Params: P{"user": "ines", "admin": true}, Fix: func(h host.Host) error {
				h.UserAdd(host.UserSpec{Name: "ines", UID: -1})
				h.SetPassword("ines", "Vq7!marble-Orbit", "fixsalt")
				return h.GroupAddMember(host.AdminGroup(h), "ines")
			}}},
	})
	check.Register(&check.Type{
		Name: "task.password_expire", Category: "Accounts", OS: allOS,
		Summary:  "README task: force a user to change their password at next login.",
		Params:   []check.Param{str("user", "Authorized account.", true)},
		Validate: notYou("user"),
		New:      func(p P, f *Facts) check.Module { return &taskExpire{p.Str("user")} },
		Fixtures: []check.Fixture{{Name: "expire", Params: P{"user": "tobias"},
			Fix: func(h host.Host) error { return h.UserMod("tobias", host.UserChange{MustChange: host.Bool(true)}) }}},
	})
	check.Register(&check.Type{
		Name: "guest.enabled", Category: "Accounts", OS: both,
		Summary: "The guest account (Windows) or LightDM guest session (Linux) is enabled; scored when it is disabled.",
		New: func(p P, f *Facts) check.Module {
			if f.OS == "windows" {
				return &winGuest{}
			}
			return &confModule{what: "LightDM", path: lightdmConf, style: styleEquals, key: "allow-guest", expect: "false", plant: "true",
				def: "true", read: func(h host.Host) (string, bool) { return lightdmGet(h, "allow-guest") }, dedupe: "guest",
				fixHint: " Put it under the [Seat:*] section (a file in /etc/lightdm/lightdm.conf.d/ works too)."}
		},
		Fixtures: []check.Fixture{
			{Name: "lightdm", OS: "linux", Fix: func(h host.Host) error { return setFile(h, styleEquals, lightdmConf, "allow-guest", "false") }},
			{Name: "win", OS: "windows", Fix: func(h host.Host) error { return h.UserMod("Guest", host.UserChange{Disabled: host.Bool(true)}) }},
		},
	})
	check.Register(&check.Type{
		Name: "autologin.unauthorized", Category: "Accounts", OS: linux,
		Summary:  "The display manager logs a user in automatically who should have to type a password; scored when auto-login for that user is removed.",
		Params:   []check.Param{str("user", "Account that is wrongly logged in automatically (never the (you) account).", true)},
		Validate: notYou("user"),
		New:      func(p P, f *Facts) check.Module { return &autologin{p.Str("user")} },
		Fixtures: []check.Fixture{{Name: "lightdm", Params: P{"user": "tobias"},
			Setup: func(h host.Host) error {
				if !host.Exists(h, lightdmConf) {
					return h.WriteFile(lightdmConf, []byte("[Seat:*]\nautologin-user=kestrel\n"), 0o644)
				}
				return nil
			},
			Fix: func(h host.Host) error { return setFile(h, styleEquals, lightdmConf, "autologin-user", "kestrel") }}},
	})
}

type hiddenRoot struct{ user string }

func (m *hiddenRoot) Describe() Desc {
	return Desc{Title: "Removed hidden UID 0 account " + m.user,
		Fix:     "`awk -F: '$3==0' /etc/passwd` shows every root-equivalent account. Only root should be listed: delete the " + m.user + " line from /etc/passwd and /etc/shadow (userdel refuses UID 0 aliases).",
		Changes: []string{"create account " + m.user + " with UID 0"}, Dedupe: "account:" + m.user}
}
func (m *hiddenRoot) Inject(c *Ctx) error {
	if _, ok := host.FindUser(c.Host, m.user); ok {
		return ev2("account %s already exists", m.user)
	}
	if err := c.Host.UserAdd(host.UserSpec{Name: m.user, UID: 0, DupUID: true, NoHome: true, Home: "/var/lib/" + m.user, Shell: "/bin/bash", Comment: "System Backup"}); err != nil {
		return err
	}
	c.Stash["created_user"] = m.user
	return c.Host.SetPassword(m.user, "bk"+c.Rand.Hex(6), c.Rand.From("abcdefghijklmnop", 8))
}
func (m *hiddenRoot) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	u, ok := host.FindUser(c.Host, m.user)
	if !ok {
		return check.Pass, ev("account %s no longer exists", m.user)
	}
	if u.UID != 0 {
		return check.Pass, ev("account %s now has UID %d", m.user, u.UID)
	}
	return check.Fail, ev("account %s exists with UID 0", m.user)
}
func (m *hiddenRoot) Revert(c *Ctx) error { return dropCreatedUser(c) }

type systemShell struct{ user, shell string }

func loginShell(s string) bool {
	return s != "" && !strings.HasSuffix(s, "nologin") && !strings.HasSuffix(s, "/false") && !strings.HasSuffix(s, "/sync")
}
func (m *systemShell) Describe() Desc {
	return Desc{Title: "System account " + m.user + " can no longer log in with a shell",
		Fix:     "`sudo usermod -s /usr/sbin/nologin " + m.user + "`. Service accounts must not have an interactive shell.",
		Changes: []string{"set the shell of " + m.user + " to " + m.shell}, Dedupe: "shell:" + m.user}
}
func (m *systemShell) Inject(c *Ctx) error {
	u, ok := host.FindUser(c.Host, m.user)
	if !ok {
		return ev2("system account %s does not exist on this machine", m.user)
	}
	c.Stash["shell"] = u.Shell
	return c.Host.UserMod(m.user, host.UserChange{Shell: host.Str(m.shell)})
}
func (m *systemShell) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	u, ok := host.FindUser(c.Host, m.user)
	if !ok {
		return check.Pass, ev("account %s was removed", m.user)
	}
	if loginShell(u.Shell) {
		return check.Fail, ev("%s has login shell %s", m.user, u.Shell)
	}
	return check.Pass, ev("%s has shell %s", m.user, u.Shell)
}
func (m *systemShell) Revert(c *Ctx) error {
	if s, ok := c.Stash["shell"]; ok {
		if _, exists := host.FindUser(c.Host, m.user); exists {
			return c.Host.UserMod(m.user, host.UserChange{Shell: host.Str(s)})
		}
	}
	return nil
}

// weakPass covers both an empty password (weak == "") and a known weak one.
type weakPass struct{ user, weak string }

func (m *weakPass) Describe() Desc {
	if m.weak == "" {
		return Desc{Title: "User " + m.user + " no longer has an empty password",
			Fix:     "Set a strong password for " + m.user + " (`sudo passwd " + m.user + "`).",
			Changes: []string{"ensure user " + m.user + " exists", "remove the password of " + m.user}, Dedupe: "password:" + m.user}
	}
	return Desc{Title: "Weak password of " + m.user + " changed",
		Fix:     "The account uses the password `" + m.weak + "`. Set a strong one (`sudo passwd " + m.user + "`).",
		Changes: []string{"ensure user " + m.user + " exists", "set the password of " + m.user + " to " + m.weak}, Dedupe: "password:" + m.user}
}
func (m *weakPass) Inject(c *Ctx) error {
	if err := ensureUser(c, m.user); err != nil {
		return err
	}
	if u, _ := host.FindUser(c.Host, m.user); unixLike(c.Host) {
		c.Stash["hash"] = u.Hash
	}
	return c.Host.SetPassword(m.user, m.weak, c.Rand.From("abcdefghijklmnopqrstuvwxyz", 12))
}
func (m *weakPass) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	u, ok := host.FindUser(c.Host, m.user)
	if !ok {
		return check.Fail, ev("user %s was deleted instead of being given a strong password", m.user)
	}
	if m.weak == "" && u.Disabled && unixLike(c.Host) && len(u.Hash) > 1 {
		return check.Pass, ev("account %s is locked and has a password hash", m.user)
	}
	same, err := c.Host.PasswordIs(m.user, m.weak)
	if err != nil {
		return check.Unknown, err.Error()
	}
	if same {
		return check.Fail, ev("%s still has the planted password", m.user)
	}
	if empty, _ := c.Host.PasswordIs(m.user, ""); empty {
		return check.Fail, ev("%s has an empty password", m.user)
	}
	return check.Pass, ev("the password of %s was changed", m.user)
}
func (m *weakPass) Revert(c *Ctx) error {
	if c.Stash["created_user"] != "" {
		return dropCreatedUser(c)
	}
	if _, ok := host.FindUser(c.Host, m.user); !ok {
		return nil
	}
	if h, ok := c.Stash["hash"]; ok {
		if r, ok := c.Host.(interface{ SetHash(user, hash string) error }); ok {
			return r.SetHash(m.user, h)
		}
	}
	return nil
}

type taskGroup struct {
	group   string
	members []string
}

func (m *taskGroup) Describe() Desc {
	return Desc{Title: "Group " + m.group + " created with the requested members",
		Fix:     "Create the group and add " + strings.Join(m.members, ", ") + " (Linux: `sudo groupadd " + m.group + "`, `sudo gpasswd -a <user> " + m.group + "`; Windows: `net localgroup " + m.group + " /add`).",
		Changes: []string{"none (verifies that group " + m.group + " does not exist yet)"}, Dedupe: "group:" + m.group,
		Task: "Create a group called \"" + m.group + "\" and add " + listAnd(m.members) + " to it."}
}
func listAnd(xs []string) string {
	if len(xs) <= 1 {
		return strings.Join(xs, "")
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}
func (m *taskGroup) Inject(c *Ctx) error {
	if _, ok := host.FindGroup(c.Host, m.group); ok {
		return ev2("group %s already exists; pick a group name the base image does not have", m.group)
	}
	c.Stash["absent"] = "1"
	return nil
}
func (m *taskGroup) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	if _, ok := host.FindGroup(c.Host, m.group); !ok {
		return check.Fail, ev("group %s does not exist", m.group)
	}
	var missing []string
	for _, u := range m.members {
		if !host.InGroup(c.Host, m.group, u) {
			missing = append(missing, u)
		}
	}
	if len(missing) > 0 {
		return check.Fail, ev("group %s exists but lacks: %s", m.group, strings.Join(missing, ", "))
	}
	return check.Pass, ev("group %s exists with all requested members", m.group)
}
func (m *taskGroup) Revert(c *Ctx) error {
	if c.Stash["absent"] == "1" {
		return c.Host.GroupDel(m.group)
	}
	return nil
}

type taskUser struct {
	user  string
	admin bool
}

func (m *taskUser) Describe() Desc {
	kind := "standard"
	if m.admin {
		kind = "administrator"
	}
	return Desc{Title: "Account " + m.user + " created as requested",
		Fix:     "Create the account with a strong password; make it " + kind + ".",
		Changes: []string{"none (verifies that account " + m.user + " does not exist yet)"}, Dedupe: "account:" + m.user,
		Task: "A new employee has joined: create " + articleFor(kind) + " " + kind + " account named \"" + m.user + "\" with a strong password."}
}
func articleFor(s string) string {
	if strings.HasPrefix(s, "a") {
		return "an"
	}
	return "a"
}
func (m *taskUser) Inject(c *Ctx) error {
	if _, ok := host.FindUser(c.Host, m.user); ok {
		return ev2("account %s already exists on the base image", m.user)
	}
	c.Stash["absent"] = "1"
	return nil
}
func (m *taskUser) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	if _, ok := host.FindUser(c.Host, m.user); !ok {
		return check.Fail, ev("account %s does not exist", m.user)
	}
	if is := host.IsAdmin(c.Host, m.user); is != m.admin {
		return check.Fail, ev("account %s exists but administrator=%v, expected %v", m.user, is, m.admin)
	}
	if empty, err := c.Host.PasswordIs(m.user, ""); err == nil && empty {
		return check.Fail, ev("account %s exists but has an empty password", m.user)
	}
	return check.Pass, ev("account %s exists (administrator=%v)", m.user, m.admin)
}
func (m *taskUser) Revert(c *Ctx) error {
	if c.Stash["absent"] == "1" {
		if _, ok := host.FindUser(c.Host, m.user); ok {
			return c.Host.UserDel(m.user)
		}
	}
	return nil
}

type taskExpire struct{ user string }

func (m *taskExpire) Describe() Desc {
	return Desc{Title: "User " + m.user + " must change their password at next login",
		Fix:     "Linux: `sudo chage -d 0 " + m.user + "`. Windows: tick \"User must change password at next logon\".",
		Changes: []string{"ensure user " + m.user + " exists with no forced password change"}, Dedupe: "expire:" + m.user,
		Task: "Make sure " + m.user + " has to choose a new password the next time they log in."}
}
func (m *taskExpire) Inject(c *Ctx) error {
	if err := ensureUser(c, m.user); err != nil {
		return err
	}
	u, _ := host.FindUser(c.Host, m.user)
	c.Stash["was"] = strconv.FormatBool(u.MustChange)
	if u.MustChange {
		return c.Host.UserMod(m.user, host.UserChange{MustChange: host.Bool(false)})
	}
	return nil
}
func (m *taskExpire) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	u, ok := host.FindUser(c.Host, m.user)
	if !ok {
		return check.Fail, ev("user %s does not exist", m.user)
	}
	if u.MustChange {
		return check.Pass, ev("%s must change their password at next login", m.user)
	}
	return check.Fail, ev("%s is not required to change their password", m.user)
}
func (m *taskExpire) Revert(c *Ctx) error {
	if c.Stash["created_user"] != "" {
		return dropCreatedUser(c)
	}
	if _, ok := host.FindUser(c.Host, m.user); ok && c.Stash["was"] != "" {
		return c.Host.UserMod(m.user, host.UserChange{MustChange: host.Bool(c.Stash["was"] == "true")})
	}
	return nil
}

type winGuest struct{}

func (m *winGuest) Describe() Desc {
	return Desc{Title: "Guest account disabled", Fix: "`net user Guest /active:no`, or disable it in Local Users and Groups.",
		Changes: []string{"enable the built-in Guest account"}, Dedupe: "guest"}
}
func (m *winGuest) Inject(c *Ctx) error {
	u, ok := host.FindUser(c.Host, "Guest")
	if !ok {
		return ev2("this Windows installation has no Guest account")
	}
	c.Stash["was"] = strconv.FormatBool(u.Disabled)
	return c.Host.UserMod("Guest", host.UserChange{Disabled: host.Bool(false)})
}
func (m *winGuest) Check(c *Ctx) (check.State, string) {
	if st, e, bad := hostErr(c); bad {
		return st, e
	}
	u, ok := host.FindUser(c.Host, "Guest")
	if !ok || u.Disabled {
		return check.Pass, "the Guest account is disabled"
	}
	return check.Fail, "the Guest account is enabled"
}
func (m *winGuest) Revert(c *Ctx) error {
	if w, ok := c.Stash["was"]; ok {
		return c.Host.UserMod("Guest", host.UserChange{Disabled: host.Bool(w == "true")})
	}
	return nil
}

// ---- display manager ----

const lightdmConf = "/etc/lightdm/lightdm.conf"
const gdmConf = "/etc/gdm3/custom.conf"

// lightdmGet reads a key from lightdm.conf and its conf.d drop-ins (later files win).
func lightdmGet(h host.Host, key string) (string, bool) {
	files := []string{}
	for _, d := range []string{"/usr/share/lightdm/lightdm.conf.d", "/etc/lightdm/lightdm.conf.d"} {
		names, _ := h.List(d)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				files = append(files, d+"/"+n)
			}
		}
	}
	files = append(files, lightdmConf)
	val, found := "", false
	for _, f := range files {
		if v, ok := styleEquals.get(host.ReadString(h, f), key); ok {
			val, found = v, true
		}
	}
	return val, found
}

type autologin struct{ user string }

func (m *autologin) Describe() Desc {
	return Desc{Title: "Automatic login for " + m.user + " disabled",
		Fix:     "Remove `autologin-user=" + m.user + "` from /etc/lightdm/lightdm.conf (and conf.d), or `AutomaticLogin` from /etc/gdm3/custom.conf. Only the (you) account may log in automatically.",
		Changes: []string{"configure the display manager to log " + m.user + " in automatically"}, Dedupe: "autologin:" + m.user}
}
func (m *autologin) path(h host.Host) (string, string) {
	if host.Exists(h, "/etc/gdm3") && !host.Exists(h, "/etc/lightdm") {
		return gdmConf, "AutomaticLogin"
	}
	return lightdmConf, "autologin-user"
}
func (m *autologin) Inject(c *Ctx) error {
	if !host.Exists(c.Host, "/etc/lightdm") && !host.Exists(c.Host, "/etc/gdm3") {
		return ev2("neither LightDM nor GDM is installed; there is no display manager to configure")
	}
	if err := ensureUser(c, m.user); err != nil {
		return err
	}
	path, key := m.path(c.Host)
	c.Stash["path"], c.Stash["key"] = path, key
	if key == "AutomaticLogin" {
		saveFile(c, "orig", path)
		cur := host.ReadString(c.Host, path)
		if !strings.Contains(cur, "[daemon]") {
			cur += "\n[daemon]\n"
		}
		cur = styleEquals.unset(styleEquals.unset(cur, "AutomaticLogin"), "AutomaticLoginEnable")
		cur = strings.Replace(cur, "[daemon]", "[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin="+m.user, 1)
		c.Stash["planted"] = cur
		return writeKeep(c.Host, path, cur, 0o644)
	}
	return plantConf(c, styleEquals, path, key, m.user)
}
func (m *autologin) Check(c *Ctx) (check.State, string) {
	if v, ok := lightdmGet(c.Host, "autologin-user"); ok && v == m.user {
		return check.Fail, ev("LightDM logs %s in automatically", m.user)
	}
	g := host.ReadString(c.Host, gdmConf)
	if v, ok := styleEquals.get(g, "AutomaticLogin"); ok && v == m.user {
		if en, _ := styleEquals.get(g, "AutomaticLoginEnable"); matches("true|1", en) {
			return check.Fail, ev("GDM logs %s in automatically", m.user)
		}
	}
	return check.Pass, ev("no display manager logs %s in automatically", m.user)
}
func (m *autologin) Revert(c *Ctx) error {
	path, key := c.Stash["path"], c.Stash["key"]
	if path == "" {
		return dropCreatedUser(c)
	}
	var err error
	if key == "AutomaticLogin" {
		err = restoreFile(c, "orig", path)
	} else {
		err = revertConf(c, styleEquals, path, key)
	}
	if err != nil {
		return err
	}
	return dropCreatedUser(c)
}
