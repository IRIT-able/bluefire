//go:build windows

package host

import (
	"strings"
	"testing"
)

// The retry outlasts a service that is away for a while, starts it, and gives up on any other error at once.
func TestDefenderRetry(t *testing.T) {
	w := &Windows{}
	mock := func(fails, msg string) string {
		return "$script:n = 0; $script:started = 0; $script:slept = 0; function Start-Service { $script:started++ }; function Start-Sleep($s) { $script:slept += $s }; " +
			"function Get-MpPreference { [CmdletBinding()]param() $script:n++; if ($script:n -le " + fails + ") { $m, $id = '" + msg + "' -split '[|]'; if ($id) { Write-Error $m -ErrorId $id -ErrorAction Stop } else { throw $m } }; 'prefs' }; " +
			"try { $null = . { " + mpRetry("Get-MpPreference") + " }; $r = 'ok' } catch { $r = 'gave up' }; \"$r tries=$script:n started=$script:started slept=$script:slept\""
	}
	for _, c := range [][3]string{
		{"0", "x", "ok tries=1 started=0 slept=0"},
		{"12", "Operation failed with the following error: 0x800106ba", "ok tries=13 started=12 slept=180"},
		{"99", "Operation failed with the following error: 0x800106ba", "gave up tries=17 started=16 slept=240"},
		{"2", "Provider load failure|HRESULT 0x80041013,Get-MpPreference", "ok tries=3 started=2 slept=30"},
		{"99", "Access is denied", "gave up tries=1 started=0 slept=0"},
	} {
		got, err := w.runPS(mock(c[0], c[1]))
		if err != nil && strings.Contains(err.Error(), "executable file not found") {
			t.Skip("no Windows PowerShell here")
		}
		if err != nil || got != c[2] {
			t.Errorf("fails=%s %q: got %q (%v), want %q", c[0], c[1], got, err, c[2])
		}
	}
}
