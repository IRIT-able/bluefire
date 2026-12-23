//go:build linux

package host

import (
	"os"
	"os/exec"
	"testing"
)

// A service with only an init script runs under systemd through a generated unit. This one installs a service, so it runs
// only where it is asked for: a throwaway systemd container (tests/run-tests.sh) with BLUEFIRE_SYSTEMD_TEST=1.
func TestLinuxInitScriptServiceUnderSystemd(t *testing.T) {
	if os.Getenv("BLUEFIRE_SYSTEMD_TEST") != "1" {
		t.Skip("set BLUEFIRE_SYSTEMD_TEST=1 in a throwaway systemd container")
	}
	if !systemdRunning() {
		t.Fatal("systemd is not running here")
	}
	const name, script = "bf-inittest", `#!/bin/sh
### BEGIN INIT INFO
# Provides:          bf-inittest
# Required-Start:    $remote_fs
# Required-Stop:     $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: made-up service for a test
### END INIT INFO
case "$1" in
  start) start-stop-daemon --start --background --make-pidfile --pidfile /run/bf-inittest.pid --exec /bin/sleep -- 600;;
  stop) start-stop-daemon --stop --pidfile /run/bf-inittest.pid; rm -f /run/bf-inittest.pid;;
esac
`
	if err := os.WriteFile("/etc/init.d/"+name, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][]string{{"update-rc.d", name, "defaults"}, {"systemctl", "daemon-reload"}, {"systemctl", "start", name}} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", c, err, out)
		}
	}
	l := &Linux{}
	want := func(when string, active bool, startup string) {
		t.Helper()
		s, err := l.Service(name)
		if err != nil || !s.Exists || s.Active != active || s.Startup != startup {
			t.Errorf("%s: got %+v, %v; want active=%v startup=%s", when, s, err, active, startup)
		}
	}
	want("started", true, Auto)
	off, on := false, true
	if err := l.ServiceSet(name, Disabled, &off); err != nil {
		t.Fatal(err)
	}
	want("stopped and disabled", false, Disabled)
	if err := l.ServiceSet(name, Auto, &on); err != nil {
		t.Fatal(err)
	}
	want("started again", true, Auto)
}
