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
	"time"
	"unicode/utf16"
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
var psNeedsOwnProcess = regexp.MustCompile(`(?i)\bexit\b|SetShouldExit|Stop-Process`)

// The worker loop. A request is one line: "<nonce> <base64 UTF-8 script>". The reply is one line:
// "BF-PSW <nonce> <ok 0|1> <base64 output>", in the console output encoding (the bytes -Command wrote). Output is everything the script writes to the
// pipeline and the warning, verbose, debug and information (Write-Host) streams, rendered as
// Out-String renders it, as -Command rendered it to stdout. Error records go to stderr, as with
// -Command; a native command's stderr goes there directly. The appended `$?` gives -Command's exit
// rule: the script fails when its last statement failed.
const psWorkerLoop = `
$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding $false
$rd = New-Object System.IO.StreamReader ([Console]::OpenStandardInput()), $utf8
$wr = New-Object System.IO.StreamWriter ([Console]::OpenStandardOutput()), $utf8
$bfHome = (Get-Location).ProviderPath
while ($null -ne ($bfLine = $rd.ReadLine())) {
  $bfReq = $bfLine.Split(' ')
  $bfOut = New-Object System.Collections.Generic.List[object]
  $global:__bfOK = $false
  try {
    $bfSrc = $utf8.GetString([Convert]::FromBase64String($bfReq[1]))
    $bfSb = [scriptblock]::Create('$ErrorActionPreference=''Stop''; $ProgressPreference=''SilentlyContinue''; ' + $bfSrc + [Environment]::NewLine + '$global:__bfOK = $?')
    & $bfSb 3>&1 4>&1 5>&1 6>&1 | ForEach-Object {
      if ($_ -is [System.Management.Automation.WarningRecord]) { $bfOut.Add('WARNING: ' + $_.Message) }
      elseif ($_ -is [System.Management.Automation.VerboseRecord]) { $bfOut.Add('VERBOSE: ' + $_.Message) }
      elseif ($_ -is [System.Management.Automation.DebugRecord]) { $bfOut.Add('DEBUG: ' + $_.Message) }
      elseif ($_ -is [System.Management.Automation.InformationRecord]) { $bfOut.Add("$($_.MessageData)") }
      else { $bfOut.Add($_) }
    }
  } catch {
    $global:__bfOK = $false
    [Console]::Error.WriteLine(($_ | Out-String))
  }
  $bfText = try { $bfOut | Out-String } catch { "output could not be rendered: $_" }
  try { Set-Location -LiteralPath $bfHome } catch { }
  [Console]::Error.Flush()
  $wr.WriteLine('BF-PSW ' + $bfReq[0] + ' ' + [int][bool]$global:__bfOK + ' ' + [Convert]::ToBase64String([Console]::OutputEncoding.GetBytes($bfText)))
  $wr.Flush()
}
`

type psWorker struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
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
	p.cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePS(psWorkerLoop))
	var err error
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		return nil, err
	}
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
	if _, err := io.WriteString(p.in, nonce+" "+base64.StdEncoding.EncodeToString([]byte(script))+"\n"); err != nil {
		p.kill()
		return "", false, errWorkerLost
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
		stderr := p.takeStderr()
		if !ok && stderr == "" {
			time.Sleep(50 * time.Millisecond) // a native child's last stderr bytes can trail the reply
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
