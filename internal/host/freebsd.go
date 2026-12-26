//go:build freebsd

package host

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// FreeBSD drives a FreeBSD 15 system: accounts with pw(8), services with
// rc.conf (sysrc) and service(8), packages with pkg(8).
type FreeBSD struct {
	PkgCache   string        // when set, packages install only from .pkg files in this directory
	CmdTimeout time.Duration // per command; 0 means the build default (20 min)
}

// Local returns the Host for the machine we are running on.
func Local() Host { return &FreeBSD{} }

// SetCmdTimeout limits how long any single command may run.
func (b *FreeBSD) SetCmdTimeout(d time.Duration) { b.CmdTimeout = d }

// SetPkgCache makes package installs use only the given directory of .pkg files.
func (b *FreeBSD) SetPkgCache(dir string) { b.PkgCache = dir }

func (b *FreeBSD) OS() string { return "freebsd" }

// Distro reports the userland version from freebsd-version -u ("15.0-RELEASE-p2" → "15.0").
func (b *FreeBSD) Distro() Distro {
	d := Distro{ID: "freebsd"}
	out, code, err := b.Run("freebsd-version", "-u")
	if err == nil && code == 0 {
		v := strings.TrimSpace(out)
		if i := strings.Index(v, "-"); i > 0 {
			v = v[:i]
		}
		d.Version = v
	}
	return d
}

func (b *FreeBSD) ReadFile(p string) ([]byte, error) { return uxReadFile(p) }
func (b *FreeBSD) WriteFile(p string, data []byte, mode uint32) error {
	return bsdUnflagged(p, func() error { return uxWriteFile(p, data, mode) })
}
func (b *FreeBSD) Remove(p string) error {
	return bsdUnflagged(p, func() error { return uxRemove(p) })
}
func (b *FreeBSD) RemoveAll(p string) error             { return os.RemoveAll(p) }
func (b *FreeBSD) MkdirAll(p string, mode uint32) error { return uxMkdirAll(p, mode) }
func (b *FreeBSD) Stat(p string) (FileInfo, error)      { return uxStat(b, p) }
func (b *FreeBSD) Chmod(p string, mode uint32) error {
	return bsdUnflagged(p, func() error { return uxChmod(p, mode) })
}
func (b *FreeBSD) Chown(p, user, group string) error {
	return bsdUnflagged(p, func() error { return uxChown(b, p, user, group) })
}
func (b *FreeBSD) List(dir string) ([]string, error) { return uxList(dir) }

// bsdImmutable are the chflags(2) flags that stop even root from changing a
// file: uchg, uappnd, uunlnk, schg, sappnd, sunlnk.
const bsdImmutable = 0x2 | 0x4 | 0x10 | 0x20000 | 0x40000 | 0x100000

// bsdUnflagged runs change on p. A stock system ships login, su, passwd and a
// few more with the schg flag, and changing such a file fails with EPERM: then
// the flags come off, change runs again, and the file gets the same flags back.
func bsdUnflagged(p string, change func() error) error {
	err := change()
	if !errors.Is(err, syscall.EPERM) {
		return err
	}
	if st, lerr := os.Lstat(p); lerr == nil && st.Mode()&os.ModeSymlink != 0 {
		if target, terr := filepath.EvalSymlinks(p); terr == nil {
			p = target
		}
	}
	var st syscall.Stat_t
	if syscall.Lstat(p, &st) != nil || st.Flags&bsdImmutable == 0 {
		return err
	}
	if cerr := syscall.Chflags(p, int(st.Flags&^bsdImmutable)); cerr != nil {
		return fmt.Errorf("%w (and its flags cannot be cleared: %v)", err, cerr)
	}
	err = change()
	var now syscall.Stat_t
	if syscall.Lstat(p, &now) == nil {
		if cerr := syscall.Chflags(p, int(now.Flags|st.Flags&bsdImmutable)); err == nil {
			err = cerr
		}
	}
	return err
}

var bsdSkipWalk = map[string]bool{"/proc": true, "/dev": true, "/var/run": true}

func (b *FreeBSD) Walk(root string, fn func(string, FileInfo) error) error {
	return uxWalk(root, bsdSkipWalk, fn)
}

// Users reads /etc/master.passwd.
func (b *FreeBSD) Users() ([]User, error) {
	data, err := os.ReadFile("/etc/master.passwd")
	if err != nil {
		return nil, err
	}
	return parseMasterPasswd(string(data), time.Now().Unix()), nil
}

func (b *FreeBSD) Groups() ([]Group, error) {
	data, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || strings.HasPrefix(line, "#") {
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

func (b *FreeBSD) must(name string, args ...string) error {
	return b.mustIn("", name, args...)
}

func (b *FreeBSD) mustIn(stdin, name string, args ...string) error {
	out, code, err := b.run(stdin, name, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("%s %s: exit %d: %s", name, strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return nil
}

func (b *FreeBSD) UserAdd(s UserSpec) error {
	a := []string{"useradd", "-n", s.Name}
	if !s.NoHome && !s.System {
		a = append(a, "-m")
	}
	if s.UID >= 0 {
		a = append(a, "-u", strconv.Itoa(s.UID))
		if s.DupUID {
			a = append(a, "-o")
		}
		if s.UID == 0 {
			a = append(a, "-g", "wheel")
		}
	}
	home := s.Home
	if home == "" {
		home = "/home/" + s.Name
		if s.System {
			home = "/nonexistent"
		}
	}
	a = append(a, "-d", home)
	shell := s.Shell
	if shell == "" {
		shell = "/bin/sh"
		if s.System {
			shell = "/usr/sbin/nologin"
		}
	}
	a = append(a, "-s", shell)
	if s.Comment != "" {
		a = append(a, "-c", s.Comment)
	}
	return b.must("pw", a...)
}

func (b *FreeBSD) UserDel(name string) error {
	u, ok := FindUser(b, name)
	if !ok {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if u.UID == 0 {
		// A UID-0 alias: take its line out of master.passwd and rebuild the
		// databases, so that nothing of root's (processes, crontab, at jobs) is touched.
		var keep []string
		for _, line := range strings.Split(ReadString(b, "/etc/master.passwd"), "\n") {
			if !strings.HasPrefix(line, name+":") {
				keep = append(keep, line)
			}
		}
		tmp := "/etc/bf-master.passwd"
		if err := os.WriteFile(tmp, []byte(strings.Join(keep, "\n")), 0o600); err != nil {
			return err
		}
		if err := b.must("pwd_mkdb", "-p", tmp); err != nil {
			os.Remove(tmp)
			return err
		}
		if u.Home != "" && u.Home != "/" && u.Home != "/root" && u.Home != "/nonexistent" {
			os.RemoveAll(u.Home)
		}
		return nil
	}
	b.Run("pkill", "-KILL", "-U", name)
	return b.must("pw", "userdel", "-n", name, "-r")
}

func (b *FreeBSD) UserMod(name string, c UserChange) error {
	u, ok := FindUser(b, name)
	if !ok {
		return fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	if c.Shell != nil {
		if err := b.must("pw", "usermod", "-n", name, "-s", *c.Shell); err != nil {
			return err
		}
	}
	if c.Disabled != nil {
		locked := strings.HasPrefix(u.Hash, "*LOCKED*")
		switch {
		case *c.Disabled && !locked:
			if err := b.must("pw", "lock", name); err != nil {
				return err
			}
		case !*c.Disabled && locked:
			if err := b.must("pw", "unlock", name); err != nil {
				return err
			}
		}
	}
	if c.MustChange != nil {
		// -p sets the password change time (seconds since the epoch): 1 is long
		// past, so the next login must change the password; 0 turns it off.
		when := "0"
		if *c.MustChange {
			when = "1"
		}
		if err := b.must("pw", "usermod", "-n", name, "-p", when); err != nil {
			return err
		}
	}
	return nil
}

func (b *FreeBSD) SetPassword(name, plain, salt string) error {
	if plain == "" {
		return b.must("pw", "usermod", "-n", name, "-w", "none")
	}
	return b.SetHash(name, SHA512Crypt(plain, salt))
}

// SetHash writes a raw master.passwd hash (used to restore a password on revert).
func (b *FreeBSD) SetHash(user, hash string) error {
	if hash == "" {
		return b.must("pw", "usermod", "-n", user, "-w", "none")
	}
	return b.mustIn(hash+"\n", "pw", "usermod", "-n", user, "-H", "0")
}

func (b *FreeBSD) PasswordIs(name, plain string) (bool, error) {
	u, ok := FindUser(b, name)
	if !ok {
		return false, fmt.Errorf("user %s: %w", name, ErrNotExist)
	}
	return CryptMatches(u.Hash, plain), nil
}

func (b *FreeBSD) GroupAdd(name string) error { return b.must("pw", "groupadd", "-n", name) }
func (b *FreeBSD) GroupDel(name string) error {
	if _, ok := FindGroup(b, name); !ok {
		return nil
	}
	return b.must("pw", "groupdel", "-n", name)
}
func (b *FreeBSD) GroupAddMember(group, user string) error {
	return b.must("pw", "groupmod", "-n", group, "-m", user)
}
func (b *FreeBSD) GroupDelMember(group, user string) error {
	g, ok := FindGroup(b, group)
	if !ok {
		return nil
	}
	for _, m := range g.Members {
		if m == user {
			return b.must("pw", "groupmod", "-n", group, "-d", user)
		}
	}
	return nil
}

// rcScript returns the rc.d script of a service, or "".
func rcScript(name string) string {
	if strings.ContainsAny(name, "/ ") {
		return ""
	}
	for _, d := range []string{"/etc/rc.d/", "/usr/local/etc/rc.d/"} {
		if fileExists(d + name) {
			return d + name
		}
	}
	return ""
}

// rcvar is the rc.conf variable that enables a service (sshd → sshd_enable).
func (b *FreeBSD) rcvar(name string) string {
	if out, code, err := b.Run("service", name, "rcvar"); err == nil && code == 0 {
		if v := parseRcvar(out); v != "" {
			return v
		}
	}
	return strings.ReplaceAll(name, "-", "_") + "_enable"
}

func (b *FreeBSD) Service(name string) (Service, error) {
	var s Service
	if rcScript(name) == "" {
		return s, nil
	}
	s.Exists, s.Startup = true, Disabled
	if _, code, err := b.Run("service", name, "enabled"); err == nil && code == 0 {
		s.Startup = Auto
	}
	s.Active = b.running(name, s.Startup == Auto)
	return s, nil
}

// running: "onestatus" also asks after the daemons of a script that are switched off (samba_server's winbindd) and then
// says no although the wanted ones run. For an enabled service the plain "status" decides, which leaves those out.
func (b *FreeBSD) running(name string, enabled bool) bool {
	if _, code, err := b.Run("service", name, "onestatus"); err == nil && code == 0 {
		return true
	}
	if !enabled {
		return false // "status" of a disabled service can end with 0
	}
	_, code, err := b.Run("service", name, "status")
	return err == nil && code == 0
}

func (b *FreeBSD) ServiceSet(name, startup string, active *bool) error {
	if rcScript(name) == "" {
		return fmt.Errorf("service %s: %w", name, ErrNotExist)
	}
	// Order matters: enable before start, stop before disable.
	if startup == Auto {
		if err := b.must("sysrc", b.rcvar(name)+"=YES"); err != nil {
			return err
		}
	}
	if active != nil {
		_, code, err := b.Run("service", name, "enabled")
		running := b.running(name, err == nil && code == 0)
		if *active && !running {
			if err := b.must("service", name, "onestart"); err != nil {
				return err
			}
		}
		if !*active && running {
			if out, code, err := b.Run("service", name, "onestop"); err != nil || code != 0 {
				return fmt.Errorf("service %s onestop: %v %s", name, err, strings.TrimSpace(out))
			}
		}
	}
	if startup == Disabled || startup == Manual {
		if err := b.must("sysrc", b.rcvar(name)+"=NO"); err != nil {
			return err
		}
	}
	return nil
}

func (b *FreeBSD) Package(name string) (bool, string, error) {
	_, code, err := b.Run("pkg", "info", "-e", name)
	if err != nil {
		return false, "", err
	}
	if code != 0 {
		return false, "", nil
	}
	ver, _, _ := b.Run("pkg", "query", "%v", name)
	return true, strings.TrimSpace(ver), nil
}

// pkg runs pkg(8) non-interactively; with PkgCache set it sees only a
// repository built from that directory.
func (b *FreeBSD) pkg(args ...string) error {
	if b.PkgCache != "" {
		conf, err := b.cacheRepo()
		if err != nil {
			return err
		}
		args = append([]string{"-R", conf}, args...)
	}
	return b.must("pkg", args...)
}

// cacheRepo turns PkgCache into a local pkg repository (pkg repo writes its
// catalogue next to the .pkg files) and returns a repository configuration
// directory that names only it.
func (b *FreeBSD) cacheRepo() (string, error) {
	pkgs, _ := filepath.Glob(filepath.Join(b.PkgCache, "*.pkg"))
	if len(pkgs) == 0 {
		return "", fmt.Errorf("pkg cache %s contains no .pkg files", b.PkgCache)
	}
	sort.Strings(pkgs)
	if err := b.must("pkg", "repo", b.PkgCache); err != nil {
		return "", err
	}
	dir := filepath.Join(b.PkgCache, "bluefire-repos")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	conf := "bluefire_offline: {\n  url: \"file://" + b.PkgCache + "\",\n  signature_type: \"none\",\n  enabled: yes\n}\n"
	return dir, os.WriteFile(filepath.Join(dir, "bluefire-offline.conf"), []byte(conf), 0o644)
}

// stockRepos is where FreeBSD keeps its own repository configuration; local
// and added ones live in /usr/local/etc/pkg/repos.
const stockRepos = "/etc/pkg"

// PkgInstall installs packages. pkg gives up when any enabled repository
// cannot be reached, so a failed install is tried once more with the system's
// own repositories only: a scenario may already have added one that does not
// answer.
func (b *FreeBSD) PkgInstall(names ...string) error {
	args := append([]string{"install", "-y"}, names...)
	err := b.pkg(args...)
	if err == nil || b.PkgCache != "" {
		return err
	}
	if b.must("pkg", append([]string{"-R", stockRepos}, args...)...) == nil {
		return nil
	}
	return err
}

func (b *FreeBSD) PkgRemove(names ...string) error {
	var have []string
	for _, n := range names {
		if ok, _, _ := b.Package(n); ok {
			have = append(have, n)
		}
	}
	if len(have) == 0 {
		return nil
	}
	return b.must("pkg", append([]string{"delete", "-y"}, have...)...)
}

// PolicyGet reads a key/value store:
//
//	sysctl  the running kernel's value (sysctl -n)
//	kld     "1" if the kernel module file is loaded, "0" if not
//	flags   a file's flags as `stat -f %Sf` prints them ("schg,uarch", "" for none)
func (b *FreeBSD) PolicyGet(domain, key string) (string, error) {
	switch domain {
	case "sysctl":
		out, code, err := b.Run("sysctl", "-n", key)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("%s: %w", key, ErrNotExist)
		}
		return strings.Join(strings.Fields(out), " "), nil
	case "kld":
		_, code, err := b.Run("kldstat", "-q", "-n", key)
		if err != nil {
			return "", err
		}
		if code == 0 {
			return "1", nil
		}
		return "0", nil
	case "flags":
		out, code, err := b.Run("stat", "-f", "%Sf", key)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("%s: %w", key, ErrNotExist)
		}
		if v := strings.TrimSpace(out); v != "-" {
			return v, nil
		}
		return "", nil
	}
	return "", ErrUnsupported
}

// PolicySet writes a key/value store: sysctl sets the running value (the
// configuration files are the caller's business); kld "1"/"0" loads or unloads
// a module; flags passes the value to chflags (so "schg" adds, "noschg" clears).
func (b *FreeBSD) PolicySet(domain, key, value string) error {
	switch domain {
	case "sysctl":
		return b.must("sysctl", key+"="+value)
	case "kld":
		if value == "1" {
			return b.must("kldload", "-n", key)
		}
		if v, _ := b.PolicyGet("kld", key); v == "1" {
			return b.must("kldunload", key)
		}
		return nil
	case "flags":
		if value == "" {
			return nil
		}
		return b.must("chflags", value, key)
	}
	return ErrUnsupported
}

func (b *FreeBSD) RegGet(string, string) (string, bool, error) { return "", false, ErrUnsupported }
func (b *FreeBSD) RegSet(string, string, string, string) error { return ErrUnsupported }
func (b *FreeBSD) RegDel(string, string) error                 { return ErrUnsupported }

func (b *FreeBSD) run(stdin, name string, args ...string) (string, int, error) {
	return uxRun(b.CmdTimeout, []string{"LC_ALL=C", "ASSUME_ALWAYS_YES=yes",
		"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"}, stdin, name, args...)
}

func (b *FreeBSD) Run(name string, args ...string) (string, int, error) {
	return b.run("", name, args...)
}
