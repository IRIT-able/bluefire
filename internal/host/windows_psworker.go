//go:build windows

package host

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// A build runs a few hundred PowerShell scripts (every policy, account and service change, and the read
// before it that keeps the old value). Each powershell.exe start costs 1-5 s on a practice VM, so starts
// took most of a Windows build. During a build, scripts go instead to one long-lived powershell.exe that
// reads them from stdin. Each script runs in its own child scope with the same preamble, error and
// exit-code rules as `powershell.exe -Command`. The scoring engine never uses the worker: a powershell.exe
// left running beside a competitor's session would look like something to hunt down.

// psWorkerRecycle starts a fresh process after this many scripts, so a module or global one script
// leaves behind cannot pile up over a whole build.
const psWorkerRecycle = 250

// psNeedsOwnProcess: a script that can end the process itself (exit, [Environment]::Exit) runs in its own
// powershell.exe, as before. A false match ("exit" in a message) only costs one start.
// So does a script that changes Defender's settings (the win.defender plants): Defender judges a
// long-lived process by everything it has run, and refused to run the next change once the worker had
// turned real-time protection off (a domain controller build failed on it; one process per script did not).
var psNeedsOwnProcess = regexp.MustCompile(`(?i)\bexit\b|SetShouldExit|Stop-Process|\b(Add|Set|Remove)-MpPreference\b`)

// The worker loop. Requests arrive on their own pipe (handle in BF_PSW_IN), not stdin: stdin stays NUL as
// it was for each powershell.exe, so a native command that prompts (gpupdate's Y/N) reads EOF at once
// instead of swallowing the next request. A request is one line: "<nonce> <base64 UTF-8 script>". The
// reply is one stdout line: "BF-PSW <nonce> <ok 0|1> <base64 output>", in the console output encoding
// (the bytes -Command wrote). Output is everything the script writes to the pipeline and the warning,
// verbose, debug and information (Write-Host) streams, rendered as Out-String renders it, then the
// terminating error if there was one, as -Command printed them. A native command's stderr goes to
// stderr directly, as before.
//
// -Command ran the script in the global scope. Here it runs in a child scope with the global
// preferences set for its duration: CDXML cmdlets (ScheduledTasks, Defender, DnsServer, NetTCPIP) read
// $ErrorActionPreference from the global scope, not the caller's. The appended `$?` gives -Command's
// exit rule (the script fails when its last statement failed); a top-level return skips it and counts as
// success, and the one-pass foreach catches a break or continue outside any loop of the script's own.
const psWorkerLoop = `
$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding $false
$bfInH = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr][long]$env:BF_PSW_IN), $true
$rd = New-Object System.IO.StreamReader (New-Object System.IO.FileStream $bfInH, ([System.IO.FileAccess]::Read)), $utf8
$wr = New-Object System.IO.StreamWriter ([Console]::OpenStandardOutput()), $utf8
$bfHome = (Get-Location).ProviderPath
while ($null -ne ($bfLine = $rd.ReadLine())) {
  $bfReq = $bfLine.Split(' ')
  $bfOut = New-Object System.Collections.Generic.List[object]
  $bfErr = ''
  $global:__bfOK = $true
  $bfEAP, $bfPP = $global:ErrorActionPreference, $global:ProgressPreference
  try {
    $bfSrc = $utf8.GetString([Convert]::FromBase64String($bfReq[1]))
    $bfSb = [scriptblock]::Create($bfSrc + [Environment]::NewLine + '$global:__bfOK = $?')
    $global:ErrorActionPreference, $global:ProgressPreference = 'Stop', 'SilentlyContinue'
    foreach ($bfOnce in 1) {
      & $bfSb 3>&1 4>&1 5>&1 6>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.WarningRecord]) { $bfOut.Add('WARNING: ' + $_.Message) }
        elseif ($_ -is [System.Management.Automation.VerboseRecord]) { $bfOut.Add('VERBOSE: ' + $_.Message) }
        elseif ($_ -is [System.Management.Automation.DebugRecord]) { $bfOut.Add('DEBUG: ' + $_.Message) }
        elseif ($_ -is [System.Management.Automation.InformationRecord]) { $bfOut.Add("$($_.MessageData)") }
        else { $bfOut.Add($_) }
      }
    }
  } catch {
    $global:__bfOK = $false
    $bfErr = try { $_ | Out-String } catch { "$_" }
  } finally {
    $global:ErrorActionPreference, $global:ProgressPreference = $bfEAP, $bfPP
  }
  $bfText = try { ($bfOut | Out-String) + $bfErr } catch { "output could not be rendered: $_" }
  try { Set-Location -LiteralPath $bfHome } catch { }
  [Console]::Error.Flush()
  $wr.WriteLine('BF-PSW ' + $bfReq[0] + ' ' + [int][bool]$global:__bfOK + ' ' + [Convert]::ToBase64String([Console]::OutputEncoding.GetBytes($bfText)))
  $wr.Flush()
}
`

type psWorker struct {
	cmd    *exec.Cmd
	in     *os.File // write end of the request pipe
	out    *bufio.Reader
	errMu  sync.Mutex
	errBuf bytes.Buffer // stderr since the last request
	n      int          // scripts run
	dead   bool
}

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	raw := make([]byte, 2*len(u))
	for i, c := range u {
		raw[2*i], raw[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func startPSWorker() (*psWorker, error) {
	p := &psWorker{}
	r, wpipe, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close() // the worker holds its own copy
	p.in = wpipe
	p.cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePS(psWorkerLoop))
	p.cmd.Env = append(os.Environ(), "BF_PSW_IN="+strconv.FormatUint(uint64(r.Fd()), 10))
	// AdditionalInheritedHandles wants handles already marked inheritable; only this process gets it (the
	// handle list), and the child sees the same value.
	if err := windows.SetHandleInformation(windows.Handle(r.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		wpipe.Close()
		return nil, err
	}
	p.cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(r.Fd())}}
	o, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	e, err := p.cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	p.out = bufio.NewReaderSize(o, 1<<16)
	if err := p.cmd.Start(); err != nil {
		wpipe.Close()
		return nil, err
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := e.Read(b)
			if n > 0 {
				p.errMu.Lock()
				if p.errBuf.Len() < 1<<20 {
					p.errBuf.Write(b[:n])
				}
				p.errMu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	return p, nil
}

func (p *psWorker) takeStderr() string {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	s := p.errBuf.String()
	p.errBuf.Reset()
	return s
}

// kill ends the worker and anything it started (a hung DISM or msiexec child would otherwise outlive it).
func (p *psWorker) kill() {
	p.dead = true
	if p.cmd.Process != nil {
		exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(p.cmd.Process.Pid)).Run()
		p.cmd.Process.Kill()
	}
	p.in.Close()
	go p.cmd.Wait()
}

func (p *psWorker) close() {
	p.dead = true
	p.in.Close() // the loop reads EOF and the process ends
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		p.kill()
	}
}

var errWorkerLost = errors.New("powershell worker lost")

// run sends one script and waits for its reply. errWorkerLost means the request may not have been read
// (the caller can run the script in its own process instead); any other error is the script's result.
func (p *psWorker) run(script string, limit time.Duration) (out string, ok bool, err error) {
	p.n++
	p.takeStderr()
	nonce := strconv.FormatInt(time.Now().UnixNano(), 36)
	// A write the worker never reads (hung at start, script bigger than the pipe buffer) must time out too.
	wrote := make(chan error, 1)
	go func() {
		_, err := io.WriteString(p.in, nonce+" "+base64.StdEncoding.EncodeToString([]byte(script))+"\n")
		wrote <- err
	}()
	select {
	case err := <-wrote:
		if err != nil {
			p.kill()
			return "", false, errWorkerLost
		}
	case <-time.After(limit):
		p.kill()
		return "", false, fmt.Errorf("powershell.exe timed out after %s", limit)
	}
	type reply struct {
		line string
		pre  string
		err  error
	}
	ch := make(chan reply, 1)
	go func() {
		var pre strings.Builder // anything written straight to stdout ([Console]::Write) before the reply
		for {
			l, err := p.out.ReadString('\n')
			if err != nil {
				ch <- reply{pre: pre.String() + l, err: err}
				return
			}
			if strings.HasPrefix(l, "BF-PSW "+nonce+" ") {
				ch <- reply{line: strings.TrimRight(l, "\r\n"), pre: pre.String()}
				return
			}
			pre.WriteString(l)
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			p.kill()
			return "", false, fmt.Errorf("powershell worker ended mid-script: %s", strings.TrimSpace(r.pre+p.takeStderr()))
		}
		f := strings.SplitN(r.line, " ", 4)
		if len(f) != 4 {
			p.kill()
			return "", false, fmt.Errorf("powershell worker: bad reply %q", r.line)
		}
		b, derr := base64.StdEncoding.DecodeString(f[3])
		if derr != nil {
			p.kill()
			return "", false, fmt.Errorf("powershell worker: bad reply: %v", derr)
		}
		ok = f[2] == "1"
		var stderr string
		if !ok { // a native command's stderr (the cause of a failed last statement) can trail the reply
			for i := 0; i < 10; i++ {
				time.Sleep(20 * time.Millisecond)
				p.errMu.Lock()
				n := p.errBuf.Len()
				p.errMu.Unlock()
				if n > 0 && i >= 1 {
					time.Sleep(20 * time.Millisecond)
					break
				}
			}
			stderr = p.takeStderr()
		}
		out = r.pre + string(b)
		if !ok && stderr != "" {
			out += "\n" + stderr
		}
		return out, ok, nil
	case <-time.After(limit):
		p.kill()
		return "", false, fmt.Errorf("powershell.exe timed out after %s", limit)
	}
}

// StartWorker sends this host's PowerShell scripts to one long-lived powershell.exe until StopWorker
// (builds only; BF_PS_WORKER=0 turns it off).
func (w *Windows) StartWorker() {
	if os.Getenv("BF_PS_WORKER") == "0" {
		return
	}
	w.wmu.Lock()
	w.useWorker = true
	w.wmu.Unlock()
}

// StopWorker ends the worker; scripts start their own powershell.exe again.
func (w *Windows) StopWorker() {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	w.useWorker = false
	if w.worker != nil {
		w.worker.close()
		w.worker = nil
	}
}

// viaWorker runs a script in the worker when one is in use. handled is false when the caller must
// start its own powershell.exe: no worker, a script that may end its process, or a worker that could
// not take the request.
func (w *Windows) viaWorker(script string) (out string, handled bool, err error) {
	if psNeedsOwnProcess.MatchString(script) {
		return "", false, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if !w.useWorker {
		return "", false, nil
	}
	if w.worker != nil && (w.worker.dead || w.worker.n >= psWorkerRecycle) {
		if !w.worker.dead {
			w.worker.close()
		}
		w.worker = nil
	}
	if w.worker == nil {
		p, err := startPSWorker()
		if err != nil {
			w.useWorker = false // no worker on this machine: every script starts its own process, as before
			return "", false, nil
		}
		w.worker = p
	}
	limit := w.CmdTimeout
	if limit <= 0 {
		limit = 20 * time.Minute
	}
	o, ok, err := w.worker.run(script, limit)
	if errors.Is(err, errWorkerLost) {
		w.worker = nil
		return "", false, nil
	}
	if err != nil {
		w.worker = nil
		return "", true, err
	}
	if !ok {
		return "", true, fmt.Errorf("powershell: %s", strings.TrimSpace(o))
	}
	return strings.TrimSpace(o), true, nil
}
