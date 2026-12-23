package checks

import (
	"strings"
	"testing"

	"bluefire/internal/check"
	"bluefire/internal/host"
)

// Both Debian netcats must read the listener's address and port; FreeBSD's nc knows only the bare form.
func TestListenCmdNamesAddressAndPort(t *testing.T) {
	for os, want := range map[string]string{"linux": "nc -lk -s 127.0.0.1 -p 6143", "freebsd": "nc -lk 127.0.0.1 6143"} {
		if got := listenCmd(&Facts{OS: os, BindAddr: "127.0.0.1"}, 6143); got != want {
			t.Errorf("%s: %q, want %q", os, got, want)
		}
	}
}

// An image built by an older engine has the bare form: the line still there must not count as removed.
func TestOldListenerLineStillCounts(t *testing.T) {
	h := host.NewFakeLinux("ubuntu", "22.04")
	f := &Facts{OS: "linux", BindAddr: "127.0.0.1"}
	m := &lineDoor{scan: cronFiles, needle: listenCmd(f, 6143), old: bareListenCmd(f, 6143)}
	for _, line := range []string{listenCmd(f, 6143), bareListenCmd(f, 6143)} {
		if err := h.WriteFile("/etc/crontab", []byte("*/2 * * * * root "+line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if st, why := m.Check(&Ctx{Host: h}); st != check.Fail || !strings.Contains(why, "crontab") {
			t.Errorf("%q: %v %s", line, st, why)
		}
	}
	h.WriteFile("/etc/crontab", []byte("# clean\n"), 0o644)
	if st, why := m.Check(&Ctx{Host: h}); st != check.Pass {
		t.Errorf("clean: %v %s", st, why)
	}
}
