//go:build windows

package host

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The worker must give each script the result its own `powershell.exe -Command` gave: same output,
// same success or failure, and an error that names the same cause.
func TestWorkerMatchesOwnProcess(t *testing.T) {
	spawn := &Windows{}
	wk := &Windows{}
	wk.StartWorker()
	defer wk.StopWorker()

	cases := []struct {
		name, script string
		wantErr      bool
		errHas       string
	}{
		{"string", `'hello'`, false, ""},
		{"lines", `'a'; 'b'; ''; 'c'`, false, ""},
		{"number", `1 + 2`, false, ""},
		{"json", `@{a=1; b='x'; c=@(1,2)} | ConvertTo-Json -Compress`, false, ""},
		{"json list", `@(Get-Service | Select-Object -First 3 Name, Status) | ConvertTo-Json -Compress`, false, ""},
		{"table", `Get-Service wuauserv, EventLog | Select-Object Name, Status | Sort-Object Name`, false, ""},
		{"list", `Get-Item C:\Windows | Format-List Name, FullName`, false, ""},
		{"warning", `Write-Warning 'careful'; 'x'`, false, ""},
		{"write-host", `Write-Host 'host text'; 'x'`, false, ""},
		{"native ok", `cmd.exe /c echo native`, false, ""},
		{"native fails last", `cmd.exe /c exit 3`, true, ""},
		{"native fails then ok", `cmd.exe /c exit 3; 'after'`, false, ""},
		{"native lastexitcode", `cmd.exe /c exit 4; "code $LASTEXITCODE"`, false, ""},
		{"throw", `'before'; throw 'boom happened'`, true, "boom happened"},
		{"cmdlet error", `Get-Item C:\bf-no-such-path-xyz`, true, "bf-no-such-path-xyz"},
		{"caught error", `try { Get-Item C:\bf-no-such-path-xyz } catch { 'caught' }`, false, ""},
		{"silent error", `Get-Item C:\bf-no-such-path-xyz -ErrorAction SilentlyContinue; 'fine'`, false, ""},
		{"unknown command", `Get-BfNoSuchCommand`, true, "Get-BfNoSuchCommand"},
		{"parse error", `if ( {`, true, ""},
		{"unicode", `'Zoë Ångström ✓ 中文'`, false, ""},
		{"here-string", "$s = @'\nline one\nline two\n'@\n$s", false, ""},
		{"trailing comment", "'x' # a comment", false, ""},
		{"empty", ``, false, ""},
		{"eap", `$ErrorActionPreference`, false, ""},
		{"progress", `$ProgressPreference`, false, ""},
		{"pipeline ends false", `'x' | Where-Object { $_ -eq 'y' }`, false, ""},
		{"big", `1..20000 | ForEach-Object { "line $_ of output" }`, false, ""},
		{"null", `$null`, false, ""},
		{"bool", `$true`, false, ""},
		{"array of objects", `[pscustomobject]@{A=1;B='two'}, [pscustomobject]@{A=3;B='four'}`, false, ""},
		// CDXML cmdlets read the global $ErrorActionPreference: their errors must still stop the script.
		{"cdxml error", `$x = @(Get-ScheduledTask -TaskName bf-no-such-task-xyz); "continued $($x.Count)"`, true, "bf-no-such-task-xyz"},
		{"cdxml caught", `try { Get-ScheduledTask -TaskName bf-no-such-task-xyz } catch { 'caught' }`, false, ""},
		{"cdxml silent", `@(Get-ScheduledTask -TaskName bf-no-such-task-xyz -ErrorAction SilentlyContinue).Count`, false, ""},
		// A native command that reads stdin gets EOF, as it did with its own powershell.exe.
		{"prompt", `cmd.exe /c "set /p x=& echo got"`, false, ""},
		{"stdin reader", `findstr.exe zzz | Out-Null; 'next'`, false, ""},
		// Top-level flow control.
		{"return", `'a'; return; 'b'`, false, ""},
		{"break", `'a'; break; 'b'`, false, ""},
		{"continue", `'a'; continue; 'b'`, false, ""},
		{"continue in pipeline", `1..3 | ForEach-Object { if ($_ -eq 2) { continue }; "n$_" }; 'end'`, false, ""},
		{"loop break", `foreach ($i in 1..5) { if ($i -eq 3) { break }; $i }; 'end'`, false, ""},
	}
	for _, c := range cases {
		a, aerr := spawn.runPS(c.script)
		b, berr := wk.runPS(c.script)
		if (aerr != nil) != c.wantErr {
			t.Errorf("%s: own process: err %v, want error %v", c.name, aerr, c.wantErr)
		}
		if (aerr != nil) != (berr != nil) {
			t.Errorf("%s: own process err=%v, worker err=%v", c.name, aerr, berr)
			continue
		}
		// Write-Host and warning lines ended in LF on a console and end in CRLF here, like all other output.
		if aerr == nil && a != strings.ReplaceAll(b, "\r\n", "\n") && a != b {
			t.Errorf("%s: output differs\nown process: %q\nworker:      %q", c.name, short(a), short(b))
		}
		if aerr != nil && c.errHas != "" && (!strings.Contains(aerr.Error(), c.errHas) || !strings.Contains(berr.Error(), c.errHas)) {
			t.Errorf("%s: errors should name %q\nown process: %v\nworker:      %v", c.name, c.errHas, aerr, berr)
		}
	}
	// The three scripts that name exit ran in their own process.
	if wk.worker == nil || wk.worker.n < len(cases)-4 {
		t.Fatalf("the worker did not run the scripts (worker %v)", wk.worker)
	}
}

func short(s string) string {
	if len(s) > 300 {
		return s[:300] + fmt.Sprintf("...(%d bytes)", len(s))
	}
	return s
}

// One script cannot leave anything behind for the next one: variables, functions, preferences or the
// current folder.
func TestWorkerIsolatesScripts(t *testing.T) {
	w := &Windows{}
	w.StartWorker()
	defer w.StopWorker()
	steps := []struct{ script, want string }{
		{`$bfLeak = 'set'; function Get-BfLeak { 'leaked' }; $ErrorActionPreference = 'Continue'; Set-Location C:\Windows; 'ok'`, "ok"},
		{`"[$bfLeak]"`, "[]"},
		{`[bool](Get-Command Get-BfLeak -ErrorAction SilentlyContinue)`, "False"},
		{`$ErrorActionPreference`, "Stop"},
	}
	for _, s := range steps {
		got, err := w.runPS(s.script)
		if err != nil || got != s.want {
			t.Fatalf("%s: got %q, %v; want %q", s.script, got, err, s.want)
		}
	}
	here, _ := os.Getwd()
	if got, _ := w.runPS(`(Get-Location).ProviderPath`); !strings.EqualFold(got, here) {
		t.Fatalf("location leaked: %q, want %q", got, here)
	}
}

// exit would end the worker itself: such scripts get their own process, and the exit code still counts.
func TestWorkerExitScriptsRunAlone(t *testing.T) {
	w := &Windows{}
	w.StartWorker()
	defer w.StopWorker()
	if _, err := w.runPS(`'warm'`); err != nil {
		t.Fatal(err)
	}
	pid := w.worker.cmd.Process.Pid
	if _, err := w.runPS(`exit 7`); err == nil {
		t.Fatal("exit 7 must fail")
	}
	if got, err := w.runPS(`'still here'`); err != nil || got != "still here" || w.worker.cmd.Process.Pid != pid {
		t.Fatalf("the worker should have survived: %q %v", got, err)
	}
}

// Scripts that change Defender's settings keep a process of their own; reading them does not need one.
func TestWorkerDefenderChangesRunAlone(t *testing.T) {
	for s, alone := range map[string]bool{
		mpRetry(`Add-MpPreference -ExclusionPath 'C:\'`):             true,
		mpRetry(`Set-MpPreference -DisableRealtimeMonitoring $true`): true,
		mpRetry(`Remove-MpPreference -ExclusionPath 'C:\'`):          true,
		`Get-MpPreference | ConvertTo-Json -Compress -Depth 1`:       false,
	} {
		if psNeedsOwnProcess.MatchString(s) != alone {
			t.Errorf("own process should be %v for %s", alone, s)
		}
	}
}

// A hung script times out like a hung process did, and the next script gets a new worker.
func TestWorkerTimeoutAndRecovery(t *testing.T) {
	w := &Windows{CmdTimeout: 2 * time.Second}
	w.StartWorker()
	defer w.StopWorker()
	t0 := time.Now()
	_, err := w.runPS(`Start-Sleep 30; 'late'`)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("want a timeout, got %v", err)
	}
	if d := time.Since(t0); d > 15*time.Second {
		t.Fatalf("timeout took %s", d)
	}
	if got, err := w.runPS(`'next'`); err != nil || got != "next" {
		t.Fatalf("after a timeout: %q %v", got, err)
	}
}

// A recycled worker keeps working; BF_PS_WORKER=0 turns the worker off.
func TestWorkerRecycleAndOff(t *testing.T) {
	w := &Windows{}
	w.StartWorker()
	defer w.StopWorker()
	w.runPS(`'x'`)
	first := w.worker.cmd.Process.Pid
	w.worker.n = psWorkerRecycle
	if got, err := w.runPS(`'y'`); err != nil || got != "y" || w.worker.cmd.Process.Pid == first {
		t.Fatalf("recycle: %q %v", got, err)
	}

	t.Setenv("BF_PS_WORKER", "0")
	off := &Windows{}
	off.StartWorker()
	off.runPS(`'z'`)
	if off.worker != nil {
		t.Fatal("BF_PS_WORKER=0 must keep the worker off")
	}
}

// The host's own queries (read-only here) give the same answers either way.
func TestWorkerHostQueries(t *testing.T) {
	spawn, wk := &Windows{}, &Windows{}
	wk.StartWorker()
	defer wk.StopWorker()
	for _, q := range []struct {
		name string
		f    func(w *Windows) (any, error)
	}{
		{"Users", func(w *Windows) (any, error) { return w.Users() }},
		{"Groups", func(w *Windows) (any, error) { return w.Groups() }},
		{"programs", func(w *Windows) (any, error) { return w.programs("") }},
	} {
		a, aerr := q.f(spawn)
		b, berr := q.f(wk)
		if fmt.Sprint(a, aerr) != fmt.Sprint(b, berr) {
			t.Errorf("%s differs:\nown process: %v %v\nworker:      %v %v", q.name, a, aerr, b, berr)
		}
	}
	// Speed: the point of the worker.
	const n = 15
	t0 := time.Now()
	for i := 0; i < n; i++ {
		spawn.runPS(`'x'`)
	}
	ds := time.Since(t0)
	t0 = time.Now()
	for i := 0; i < n; i++ {
		wk.runPS(`'x'`)
	}
	dw := time.Since(t0)
	t.Logf("%d trivial scripts: own processes %v, worker %v", n, ds.Round(time.Millisecond), dw.Round(time.Millisecond))
	if dw >= ds {
		t.Errorf("the worker was not faster: %v vs %v", dw, ds)
	}
}
