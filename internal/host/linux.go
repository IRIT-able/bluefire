//go:build linux

package host

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Linux drives a Debian-family system.
type Linux struct {
	DebCache   string        // when set, packages install only from .deb files in this directory
	CmdTimeout time.Duration // per command; 0 means the build default (20 min)
}

// SetCmdTimeout limits how long any single command may run (see Windows.SetCmdTimeout).
func (l *Linux) SetCmdTimeout(d time.Duration) { l.CmdTimeout = d }

// Local returns the Host for the machine we are running on.
func Local() Host { return &Linux{} }

func (l *Linux) OS() string { return "linux" }

func (l *Linux) Distro() Distro {
	d := Distro{}
	for _, line := range strings.Split(ReadString(l, "/etc/os-release"), "\n") {
		k, v, _ := strings.Cut(line, "=")
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			d.ID = v
		case "VERSION_ID":
			d.Version = v
		}
	}
	return d
}

func (l *Linux) ReadFile(p string) ([]byte, error) { return uxReadFile(p) }
func (l *Linux) WriteFile(p string, data []byte, mode uint32) error {
	return uxWriteFile(p, data, mode)
}
func (l *Linux) Remove(p string) error                { return uxRemove(p) }
func (l *Linux) RemoveAll(p string) error             { return os.RemoveAll(p) }
func (l *Linux) MkdirAll(p string, mode uint32) error { return uxMkdirAll(p, mode) }
func (l *Linux) Stat(p string) (FileInfo, error)      { return uxStat(l, p) }
func (l *Linux) Chmod(p string, mode uint32) error    { return uxChmod(p, mode) }
func (l *Linux) Chown(p, user, group string) error    { return uxChown(l, p, user, group) }
func (l *Linux) List(dir string) ([]string, error)    { return uxList(dir) }

var skipWalk = map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true, "/snap": true}

func (l *Linux) Walk(root string, fn func(string, FileInfo) error) error {
	return uxWalk(root, skipWalk, fn)
}

func (l *Linux) Users() ([]User, error) {
	pw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	shadow := map[string][]string{}
	if sh, err := os.ReadFile("/etc/shadow"); err == nil {
		for _, line := range strings.Split(string(sh), "\n") {
			f := strings.Split(line, ":")
			if len(f) >= 3 {
				shadow[f[0]] = f
			}
		}
	}
	var out []User
	for _, line := range strings.Split(string(pw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || strings.HasPrefix(line, "#") {
			continue
		}
		u := User{Name: f[0], Comment: f[4], Home: f[5], Shell: f[6]}
		u.UID, _ = strconv.Atoi(f[2])
		u.GID, _ = strconv.Atoi(f[3])
		if s, ok := shadow[f[0]]; ok {
			u.Hash = s[1]
			u.Disabled = strings.HasPrefix(s[1], "!") || strings.HasPrefix(s[1], "*")
			u.MustChange = s[2] == "0"
		} else {
			u.Hash = f[1]
		}
		out = append(out, u)
	}
	return out, nil
}

func (l *Linux) Groups() ([]Group, error) {
	b, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		g := Group{Name: f[0]}
		g.GID, _ = strconv.Atoi(f[2])
		for _, m := range strings.Split(f[3], ",") {
			if m != "" {
				g.Members = append(g.Members, m)
			}
		}
		out = append(out, g)
	}
	return out, nil
}

func (l *Linux) must(name string, args ...string) error {
	out, code, err := l.Run(name, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s %s: exit %d: %s", name, strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return nil
}

func (l *Linux) UserAdd(s UserSpec) error {
	var a []string
	if s.System {
		a = append(a, "-r")
	}
	if s.NoHome || s.System {
		a = append(a, "-M")
	} else {
		a = append(a, "-m")
	}
	if s.UID >= 0 {
		a = append(a, "-u", strconv.Itoa(s.UID))
		if s.DupUID {
			a = append(a, "-o")
		}
		if s.UID == 0 {
			a = append(a, "-g", "0", "-N")
		}
	}
	// useradd exits 9 when it tries to create a group that the OS already has
	// (a desktop image ships groups such as scanner). Use that group instead.
	if s.UID != 0 {
		if out, code, _ := l.Run("getent", "group", s.Name); code == 0 && strings.TrimSpace(out) != "" {
			a = append(a, "-g", s.Name, "-N")
		}
	}
	if s.Home != "" {
		a = append(a, "-d", s.Home)
	}
	shell := s.Shell
	if shell == "" {
		shell = "/bin/bash"
		if s.System {
			shell = "/usr/sbin/nologin"
		}
	}
	a = append(a, "-s", shell)
	if s.Comment != "" {
		a = append(a, "-c", s.Comment)
	}
	return l.must("useradd", append(a, s.Name)...)
}

func (l *Linux) UserDel(name string) error {
	u, ok := FindUser(l, name)
	if !ok {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if u.UID == 0 {
		// userdel refuses UID-0 aliases (it sees root's processes); edit the databases directly.
		for _, f := range []string{"/etc/passwd", "/etc/shadow"} {
			var keep []string
			for _, line := range strings.Split(ReadString(l, f), "\n") {
				if !strings.HasPrefix(line, name+":") {
					keep = append(keep, line)
				}
			}
			fi, _ := l.Stat(f)
			if err := l.WriteFile(f, []byte(strings.Join(keep, "\n")), fi.Mode); err != nil {
				return err
			}
		}
		if u.Home != "" && u.Home != "/" && u.Home != "/root" {
			os.RemoveAll(u.Home)
		}
		return nil
	}
	l.Run("pkill", "-KILL", "-u", name)
	return l.must("userdel", "-r", "-f", name)
}

func (l *Linux) UserMod(name string, c UserChange) error {
	if c.Shell != nil {
		if err := l.must("usermod", "-s", *c.Shell, name); err != nil {
			return err
		}
	}
	if c.Disabled != nil {
		flag := "-U"
		if *c.Disabled {
			flag = "-L"
		}
		if err := l.must("usermod", flag, name); err != nil {
			return err
		}
	}
	if c.MustChange != nil {
		d := strconv.Itoa(int(time.Now().Unix() / 86400))
		if *c.MustChange {
			d = "0"
		}
		if err := l.must("chage", "-d", d, name); err != nil {
			return err
		}
	}
	return nil
}

func (l *Linux) SetPassword(name, plain, salt string) error {
	hash := ""
	if plain != "" {
		hash = SHA512Crypt(plain, salt)
	}
	return l.must("usermod", "-p", hash, name)
}

func (l *Linux) PasswordIs(name, plain string) (bool, error) {
	u, ok := FindUser(l, name)
	if !ok {
		return false, fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	return CryptMatches(u.Hash, plain), nil
}

func (l *Linux) GroupAdd(name string) error { return l.must("groupadd", name) }
func (l *Linux) GroupDel(name string) error {
	if _, ok := FindGroup(l, name); !ok {
		return nil
	}
	return l.must("groupdel", name)
}
func (l *Linux) GroupAddMember(group, user string) error {
	return l.must("gpasswd", "-a", user, group)
}
func (l *Linux) GroupDelMember(group, user string) error {
	g, ok := FindGroup(l, group)
	if !ok {
		return nil
	}
	for _, m := range g.Members {
		if m == user {
			return l.must("gpasswd", "-d", user, group)
		}
	}
	return nil
}

func systemdRunning() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func unitFileExists(unit string) bool {
	for _, d := range []string{"/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/system"} {
		if _, err := os.Lstat(filepath.Join(d, unit)); err == nil {
			return true
		}
	}
	return false
}

func (l *Linux) units(name string) []string {
	if strings.Contains(name, ".") {
		return []string{name}
	}
	var u []string
	for _, suf := range []string{".service", ".socket"} {
		if unitFileExists(name + suf) {
			u = append(u, name+suf)
		}
	}
	return u
}

func (l *Linux) Service(name string) (Service, error) {
	var s Service
	units := l.units(name)
	initScript := !strings.Contains(name, ".") && fileExists("/etc/init.d/"+name)
	if len(units) == 0 && !initScript {
		return s, nil
	}
	s.Exists, s.Startup = true, Disabled
	for _, u := range units {
		out, _, _ := l.Run("systemctl", "is-enabled", u)
		switch strings.TrimSpace(out) {
		case "enabled", "enabled-runtime", "alias", "generated":
			s.Startup = Auto
		case "static", "indirect":
			if s.Startup == Disabled {
				s.Startup = Manual
			}
		}
		if systemdRunning() {
			if out, _, _ := l.Run("systemctl", "is-active", u); strings.TrimSpace(out) == "active" {
				s.Active = true
			}
		}
	}
	if len(units) == 0 {
		if m, _ := filepath.Glob("/etc/rc2.d/S*" + name); len(m) > 0 {
			s.Startup = Auto
		}
		// An init script without a unit file: systemd runs it through a unit it generates
		// under /run/systemd/generator.late.
		if systemdRunning() {
			out, _, _ := l.Run("systemctl", "is-active", name+".service")
			s.Active = strings.TrimSpace(out) == "active"
		}
	}
	if !systemdRunning() && initScript {
		if _, code, err := l.Run("service", name, "status"); err == nil && code == 0 {
			s.Active = true
		}
	}
	return s, nil
}

func (l *Linux) ServiceSet(name, startup string, active *bool) error {
	units := l.units(name)
	if len(units) == 0 && !fileExists("/etc/init.d/"+name) {
		return fmt.Errorf("service %s: %w", name, ErrNotExist)
	}
	// Order matters: enable before start, stop before disable.
	if startup == Auto {
		l.Run("systemctl", "unmask", name)
		if err := l.must("systemctl", "enable", name); err != nil {
			return err
		}
	}
	if active != nil {
		verb := "stop"
		if *active {
			verb = "start"
		}
		if systemdRunning() {
			targets := units
			if *active || len(units) == 0 {
				targets = []string{name}
			}
			for _, u := range targets {
				if *active {
					// several config changes in a row must not trip systemd's start-rate limit
					l.Run("systemctl", "reset-failed", u)
				}
				if err := l.must("systemctl", verb, u); err != nil {
					return err
				}
			}
		} else if fileExists("/etc/init.d/" + name) {
			if out, code, err := l.Run("service", name, verb); err != nil || (code != 0 && *active) {
				return fmt.Errorf("service %s %s: %v %s", name, verb, err, out)
			}
		}
	}
	if startup == Disabled || startup == Manual {
		for _, u := range units {
			l.Run("systemctl", "disable", u)
		}
		if len(units) == 0 {
			l.Run("update-rc.d", name, "disable")
		}
	}
	return nil
}

func (l *Linux) Package(name string) (bool, string, error) {
	out, code, err := l.Run("dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", name)
	if err != nil {
		return false, "", err
	}
	if code != 0 {
		return false, "", nil
	}
	st, ver, _ := strings.Cut(strings.TrimSpace(out), "|")
	return strings.HasPrefix(st, "ii"), ver, nil
}

func (l *Linux) apt(args ...string) error {
	base := []string{"-y", "-q", "-o", "Acquire::Retries=4", "-o", "Dpkg::Lock::Timeout=120", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	if l.DebCache != "" {
		list, err := l.cacheRepo()
		if err != nil {
			return err
		}
		base = append(base, "-o", "Dir::Etc::sourcelist="+list, "-o", "Dir::Etc::sourceparts=-",
			"-o", "APT::Get::List-Cleanup=0", "-o", "Acquire::AllowInsecureRepositories=true", "--allow-unauthenticated")
		if err := l.must("apt-get", append(append([]string{}, base...), "update")...); err != nil {
			return err
		}
	}
	return l.must("apt-get", append(base, args...)...)
}

// cacheRepo turns DebCache into a flat apt repository (writes a Packages
// index next to the .deb files) and returns a sources.list pointing at it.
func (l *Linux) cacheRepo() (string, error) {
	debs, _ := filepath.Glob(filepath.Join(l.DebCache, "*.deb"))
	if len(debs) == 0 {
		return "", fmt.Errorf("deb cache %s contains no .deb files", l.DebCache)
	}
	sort.Strings(debs)
	var idx bytes.Buffer
	for _, d := range debs {
		ctl, code, err := l.Run("dpkg-deb", "-f", d)
		if err != nil || code != 0 {
			return "", fmt.Errorf("dpkg-deb -f %s: %v %s", d, err, ctl)
		}
		data, err := os.ReadFile(d)
		if err != nil {
			return "", err
		}
		m, s := md5.Sum(data), sha256.Sum256(data)
		fmt.Fprintf(&idx, "%s\nFilename: ./%s\nSize: %d\nMD5sum: %s\nSHA256: %s\n\n", strings.TrimSpace(ctl),
			filepath.Base(d), len(data), hex.EncodeToString(m[:]), hex.EncodeToString(s[:]))
	}
	if err := os.WriteFile(filepath.Join(l.DebCache, "Packages"), idx.Bytes(), 0o644); err != nil {
		return "", err
	}
	list := filepath.Join(l.DebCache, "bluefire-offline.list")
	return list, os.WriteFile(list, []byte("deb [trusted=yes] file:"+l.DebCache+" ./\n"), 0o644)
}

func (l *Linux) PkgInstall(names ...string) error {
	return l.apt(append([]string{"install", "--no-install-recommends"}, names...)...)
}

func (l *Linux) PkgRemove(names ...string) error {
	var have []string
	for _, n := range names {
		if _, code, _ := l.Run("dpkg-query", "-W", n); code == 0 {
			have = append(have, n)
		}
	}
	if len(have) == 0 {
		return nil
	}
	return l.must("apt-get", append([]string{"-y", "-q", "purge"}, have...)...)
}

func sysctlPath(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

// dconf runs the dconf tool as a desktop user. Reading works straight from the
// user's database; writing needs a (temporary) session bus.
func (l *Linux) dconf(user string, args ...string) (string, error) {
	u, ok := FindUser(l, user)
	if !ok {
		return "", fmt.Errorf("user %s: %w", user, ErrNotExist)
	}
	// Run as the user directly, with only these variables: never the caller's own session (root's XDG_RUNTIME_DIR
	// over SSH), and no helper binary in between that the scenario may have made set-uid (see uxRunAs).
	run := strconv.Itoa(u.UID)
	env := []string{"LC_ALL=C", "HOME=" + u.Home, "USER=" + user, "LOGNAME=" + user,
		"PATH=/usr/local/bin:/usr/bin:/bin"}
	if fileExists("/run/user/" + run) {
		env = append(env, "XDG_RUNTIME_DIR=/run/user/"+run)
	}
	name, cargs := "/usr/bin/dconf", args
	if args[0] != "read" {
		if fileExists("/run/user/" + run + "/bus") {
			env = append(env, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+run+"/bus")
		} else {
			name, cargs = "/usr/bin/dbus-run-session", append([]string{"--", "/usr/bin/dconf"}, args...)
		}
	}
	out, code, err := uxRunAs(l.CmdTimeout, u.UID, u.GID, env, name, cargs...)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("dconf %s: %s", strings.Join(args, " "), strings.TrimSpace(out))
	}
	// keep only the value: GLib warnings share the output stream
	val := ""
	for _, line := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.Contains(t, "dconf-") && !strings.HasPrefix(t, "(") && !strings.Contains(t, "will not work properly") {
			val = t
		}
	}
	return val, nil
}

func (l *Linux) PolicyGet(domain, key string) (string, error) {
	if user, ok := strings.CutPrefix(domain, "dconf:"); ok {
		v, err := l.dconf(user, "read", key)
		if err == nil && v == "" {
			return "", fmt.Errorf("%s: %w", key, ErrNotExist)
		}
		return v, err
	}
	if domain != "sysctl" {
		return "", ErrUnsupported
	}
	b, err := os.ReadFile(sysctlPath(key))
	if err != nil {
		return "", wrap(key, err)
	}
	return strings.Join(strings.Fields(string(b)), " "), nil
}

func (l *Linux) PolicySet(domain, key, value string) error {
	if user, ok := strings.CutPrefix(domain, "dconf:"); ok {
		if value == "" {
			_, err := l.dconf(user, "reset", key)
			return err
		}
		_, err := l.dconf(user, "write", key, value)
		return err
	}
	if domain != "sysctl" {
		return ErrUnsupported
	}
	return os.WriteFile(sysctlPath(key), []byte(value+"\n"), 0o644)
}

func (l *Linux) RegGet(string, string) (string, bool, error) { return "", false, ErrUnsupported }
func (l *Linux) RegSet(string, string, string, string) error { return ErrUnsupported }
func (l *Linux) RegDel(string, string) error                 { return ErrUnsupported }

func (l *Linux) Run(name string, args ...string) (string, int, error) {
	return uxRun(l.CmdTimeout, []string{"LC_ALL=C", "DEBIAN_FRONTEND=noninteractive",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, "", name, args...)
}

// SetPkgCache makes package installs use only the given directory of .deb files.
func (l *Linux) SetPkgCache(dir string) { l.DebCache = dir }

// SetHash writes a raw shadow hash (used to restore a password on revert).
func (l *Linux) SetHash(user, hash string) error { return l.must("usermod", "-p", hash, user) }
