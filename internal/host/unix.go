//go:build linux || freebsd

package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// File and process helpers shared by the Linux and FreeBSD hosts. h is the
// host itself, used to turn uids and gids into names.

func wrap(path string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", path, ErrNotExist)
	}
	return err
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func unixMode(m os.FileMode) uint32 {
	u := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		u |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		u |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		u |= 0o1000
	}
	return u
}

func goMode(u uint32) os.FileMode {
	m := os.FileMode(u & 0o777)
	if u&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if u&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if u&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

func uxReadFile(p string) ([]byte, error) {
	b, err := os.ReadFile(p)
	return b, wrap(p, err)
}

func uxWriteFile(p string, data []byte, mode uint32) error {
	// Write through symlinks (conf-enabled/x → conf-available/x) instead of
	// replacing the link with a regular file.
	if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink != 0 {
		if target, err := filepath.EvalSymlinks(p); err == nil {
			p = target
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".bftmp"
	if err := os.WriteFile(tmp, data, os.FileMode(mode&0o777)); err != nil {
		return err
	}
	// Keep ownership of an existing file.
	if st, err := os.Stat(p); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(tmp, int(s.Uid), int(s.Gid))
		}
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return uxChmod(p, mode)
}

func uxRemove(p string) error {
	err := os.Remove(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func uxMkdirAll(p string, mode uint32) error { return os.MkdirAll(p, os.FileMode(mode&0o777)) }

func uxInfo(h Host, st os.FileInfo) FileInfo {
	fi := FileInfo{Mode: unixMode(st.Mode()), Size: st.Size(), IsDir: st.IsDir()}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		fi.Owner, fi.Group = strconv.Itoa(int(s.Uid)), strconv.Itoa(int(s.Gid))
		us, _ := h.Users()
		for _, u := range us {
			if u.UID == int(s.Uid) {
				fi.Owner = u.Name
				break
			}
		}
		gs, _ := h.Groups()
		for _, g := range gs {
			if g.GID == int(s.Gid) {
				fi.Group = g.Name
				break
			}
		}
	}
	return fi
}

func uxStat(h Host, p string) (FileInfo, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return FileInfo{}, wrap(p, err)
	}
	return uxInfo(h, st), nil
}

func uxChmod(p string, mode uint32) error { return wrap(p, os.Chmod(p, goMode(mode))) }

func uxChown(h Host, p, user, group string) error {
	uid, gid := -1, -1
	if user != "" {
		u, ok := FindUser(h, user)
		if !ok {
			return fmt.Errorf("chown: user %s: %w", user, ErrNotExist)
		}
		uid = u.UID
	}
	if group != "" {
		g, ok := FindGroup(h, group)
		if !ok {
			return fmt.Errorf("chown: group %s: %w", group, ErrNotExist)
		}
		gid = g.GID
	}
	return wrap(p, os.Lchown(p, uid, gid))
}

func uxList(dir string) ([]string, error) {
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

func uxWalk(root string, skip map[string]bool, fn func(string, FileInfo) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && skip[p] {
			return filepath.SkipDir
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		fi := FileInfo{Mode: unixMode(st.Mode()), Size: st.Size(), IsDir: st.IsDir()}
		return fn(p, fi)
	})
}

// uxRun runs a command with a time limit (0 = 20 minutes), extra environment
// and optional standard input, and returns its combined output and exit code.
// uxRunAs runs a program directly as uid/gid (no runuser, su or env in between) with exactly the given
// environment. A scenario can leave a set-uid bit on a helper such as env or runuser; a program started through it
// would run with real uid != effective uid, glibc's secure mode, where GLib refuses a session bus ("Cannot spawn
// a message bus when AT_SECURE is set").
func uxRunAs(limit time.Duration, uid, gid int, env []string, name string, args ...string) (string, int, error) {
	if limit <= 0 {
		limit = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}}
	cmd.Dir = "/"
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

func uxRun(limit time.Duration, env []string, stdin string, name string, args ...string) (string, int, error) {
	if limit <= 0 {
		limit = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.WaitDelay = 10 * time.Second // don't block on a pipe held open by a grandchild after the kill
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

// xattrGet and xattrSet implement the "xattr" policy store on Linux and
// FreeBSD: key is "<path>\x00<name>" for the extended attribute user.<name>.
// An empty value removes the attribute.
func xattrGet(key string) (string, error) {
	path, name, _ := strings.Cut(key, "\x00")
	buf := make([]byte, 64*1024)
	n, err := unix.Getxattr(path, "user."+name, buf)
	if err != nil {
		if errors.Is(err, errNoAttr) || errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%s: %w", key, ErrNotExist)
		}
		return "", err
	}
	return string(buf[:n]), nil
}

func xattrSet(key, value string) error {
	path, name, _ := strings.Cut(key, "\x00")
	if value == "" {
		err := unix.Removexattr(path, "user."+name)
		if err != nil && (errors.Is(err, errNoAttr) || errors.Is(err, os.ErrNotExist)) {
			return nil
		}
		return err
	}
	return unix.Setxattr(path, "user."+name, []byte(value), 0)
}
