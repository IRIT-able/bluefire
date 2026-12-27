// Command bluefire validates scenarios, plans and applies builds, and hosts
// the builder UI, scoreboard and coverage tools.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"bluefire/internal/build"
	"bluefire/internal/check"
	_ "bluefire/internal/checks"
	"bluefire/internal/coverage"
	"bluefire/internal/docs"
	"bluefire/internal/engine"
	"bluefire/internal/host"
	"bluefire/internal/scenario"
	"bluefire/internal/scoreboard"
	"bluefire/internal/seal"
	"bluefire/internal/ui"
	"bluefire/scenarios"
)

var version = "0.1.0"

type command struct {
	name, args, help string
	run              func(args []string) int
}

var commands []command

func init() {
	commands = append(commands,
		command{"validate", "<scenario.yaml> [--seed N] [--json] [--installers DIR]", "check a scenario file and report every problem with file:line:col (exit 3: DIR lacks an installer the build needs)", cmdValidate},
		command{"plan", "<scenario.yaml> [--seed N]", "dry run: list every change a build would make", cmdPlan},
		command{"build", "<scenario.yaml> [--seed N] [--apply] [--engine PATH] [--out DIR] [--debug-pass-file F] [--start] [--keep-tools] [--no-review]", "apply a scenario to this practice VM (dry run unless --apply)", cmdBuild},
		command{"revert", "", "undo a build on this machine", cmdRevert},
		command{"readme", "<scenario.yaml> [--seed N] [--format html|md]", "print the README competitors will see", cmdReadme},
		command{"key", "<scenario.yaml> [--seed N] [--format html|md]", "print the answer key", cmdKey},
		command{"schema", "", "print the JSON Schema for scenario files", func([]string) int { os.Stdout.Write(scenario.SchemaJSON()); return 0 }},
		command{"types", "[--markdown]", "list check types and their parameters", cmdTypes},
		command{"scoreboard", "--key ROUNDKEY [--port N] [--listen ADDR] [--minutes M] [--data FILE]", "run the LAN scoreboard for an air-gapped lab", cmdScoreboard},
		command{"coverage", "--script FILE --debug-pass P [--html OUT] [--json]", "on a built image: run a hardening script and report what it fixed, missed and broke", cmdCoverage},
		command{"ui", "[--port N]", "open the scenario builder (local web page, works offline)", cmdUI},
		command{"examples", "[--out DIR]", "list the ready-made scenarios, or copy them to DIR", cmdExamples},
		command{"selftest", "[--only PREFIX[,PREFIX…]] [--no-accounts]", "run every check module's lifecycle on this (disposable) machine", cmdSelftest},
		command{"version", "", "print the version", func([]string) int { fmt.Println("bluefire", version); return 0 }},
	)
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
		usage()
		return
	}
	for _, c := range commands {
		if c.name == os.Args[1] {
			os.Exit(c.run(os.Args[2:]))
		}
	}
	fmt.Fprintf(os.Stderr, "bluefire: unknown command %q\n\n", os.Args[1])
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Println("Bluefire " + version + " — practice image builder and scoring engine\n\nUsage: bluefire <command> [arguments]\n")
	sort.SliceStable(commands, func(i, j int) bool { return false })
	for _, c := range commands {
		fmt.Printf("  %-10s %s\n             %s\n", c.name, c.args, c.help)
	}
}

// parse splits flags from the positional arguments, wherever they appear.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for len(args) > 0 {
		fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return pos
}

type seedFlag struct{ v *int64 }

func (s *seedFlag) String() string { return "" }
func (s *seedFlag) Set(x string) error {
	var n int64
	if _, err := fmt.Sscan(x, &n); err != nil {
		return fmt.Errorf("seed must be an integer")
	}
	s.v = &n
	return nil
}

// load reads and resolves a scenario, printing diagnostics to stderr.
func load(path string, seed *int64) (*scenario.Resolved, []scenario.Diag, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return nil, nil, false
	}
	res, diags := scenario.Load(path, data, seed)
	return res, diags, res != nil
}

func printDiags(diags []scenario.Diag) {
	for _, d := range diags {
		fmt.Fprintln(os.Stderr, d)
	}
}

func need(pos []string, what string) bool {
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "bluefire: expected exactly one "+what)
		return false
	}
	return true
}

func cmdValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	var seed seedFlag
	fs.Var(&seed, "seed", "seed to resolve with")
	asJSON := fs.Bool("json", false, "print diagnostics as JSON")
	installers := fs.String("installers", "", "also check that this msi_cache directory holds every installer the build cannot do without")
	pos := parse(fs, args)
	if !need(pos, "scenario file") {
		return 2
	}
	res, diags, ok := load(pos[0], seed.v)
	if *asJSON {
		if diags == nil {
			diags = []scenario.Diag{}
		}
		json.NewEncoder(os.Stdout).Encode(diags)
	} else {
		printDiags(diags)
	}
	if !ok {
		n := 0
		for _, d := range diags {
			if !d.Warning {
				n++
			}
		}
		fmt.Fprintf(os.Stderr, "%s: %d error(s). Nothing was changed.\n", pos[0], n)
		return 1
	}
	if !*asJSON {
		fmt.Printf("%s: OK — %d checks (seed %d), maximum score %d\n", pos[0], len(res.Checks), res.Seed, res.MaxPoints())
	}
	if *installers != "" {
		if miss := missingInstallers(res, *installers); len(miss) > 0 {
			fmt.Fprintf(os.Stderr, "%s: no installer in %s matches: %s\n", pos[0], *installers, strings.Join(miss, ", "))
			return 3
		}
	}
	return 0
}

// missingInstallers names the installers this scenario's checks need that dir does not hold. Without this
// the build finds out inside the VM, after a clone, two boots and most of its checks.
func missingInstallers(res *scenario.Resolved, dir string) []string {
	var miss []string
	for i := range res.Checks {
		m, _ := scenario.Module(&res.Checks[i], &res.Facts)
		if n, ok := m.(check.NeedsInstaller); ok && host.FindInstaller(dir, n.Installer()) == "" {
			miss = append(miss, n.Installer())
		}
	}
	return miss
}

func printPlan(res *scenario.Resolved) {
	fmt.Printf("Plan for %q (%s, seed %d)\n", res.Scenario.Name, res.Scenario.Target.OS, res.Seed)
	fmt.Printf("  accounts: ensure (you) %s", res.Scenario.You.Name)
	for _, a := range res.Scenario.Users.Admins {
		fmt.Printf(", admin %s (password set from scenario)", a.Name)
	}
	for _, u := range res.Scenario.Users.Standard {
		fmt.Printf(", user %s", u)
	}
	fmt.Println()
	for _, l := range res.Plan() {
		tag := fmt.Sprintf("%+d", l.Points)
		if l.Group != "" {
			tag = "group " + l.Group
		}
		auto := ""
		if l.Auto {
			auto = " [auto]"
		}
		fmt.Printf("  %-34s %-24s %s%s\n", l.ID, l.Type, tag, auto)
		for _, c := range l.Changes {
			fmt.Printf("      - %s\n", c)
		}
	}
	fmt.Printf("  then: write README to the desktop, install and start the scoring engine, remove build traces\n")
	fmt.Printf("  total: %d checks, maximum score %d\n", len(res.Checks), res.MaxPoints())
}

func cmdPlan(args []string) int {
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	var seed seedFlag
	fs.Var(&seed, "seed", "seed to resolve with")
	pos := parse(fs, args)
	if !need(pos, "scenario file") {
		return 2
	}
	res, diags, ok := load(pos[0], seed.v)
	printDiags(diags)
	if !ok {
		return 1
	}
	printPlan(res)
	return 0
}

func docCmd(name string, md, htm func(*scenario.Resolved) string) func([]string) int {
	return func(args []string) int {
		fs := flag.NewFlagSet(name, flag.ExitOnError)
		var seed seedFlag
		fs.Var(&seed, "seed", "seed to resolve with")
		format := fs.String("format", "md", "md or html")
		pos := parse(fs, args)
		if !need(pos, "scenario file") {
			return 2
		}
		res, diags, ok := load(pos[0], seed.v)
		printDiags(diags)
		if !ok {
			return 1
		}
		if *format == "html" {
			fmt.Print(htm(res))
		} else {
			fmt.Print(md(res))
		}
		return 0
	}
}

func cmdReadme(a []string) int { return docCmd("readme", docs.ReadmeMarkdown, docs.ReadmeHTML)(a) }
func cmdKey(a []string) int    { return docCmd("key", docs.AnswerKeyMarkdown, docs.AnswerKeyHTML)(a) }

func writeDocs(dir string, res *scenario.Resolved) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, body := range map[string]string{"README.md": docs.ReadmeMarkdown(res), "README.html": docs.ReadmeHTML(res),
		"answer-key.md": docs.AnswerKeyMarkdown(res), "answer-key.html": docs.AnswerKeyHTML(res)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// setHome gives the commands a build runs a home folder. A build started by the guest agent has no HOME, and a package whose
// set-up script asks for it (openssl's default paths do) then fails to install.
func setHome(goos string) {
	if goos != "windows" && os.Getenv("HOME") == "" {
		os.Setenv("HOME", "/root")
	}
}

func cmdBuild(args []string) int {
	setHome(runtime.GOOS)
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	var seed seedFlag
	fs.Var(&seed, "seed", "seed to resolve with")
	apply := fs.Bool("apply", false, "actually change this machine (default: dry run)")
	enginePath := fs.String("engine", "", "path to the bluefire-engine binary (default: next to bluefire)")
	out := fs.String("out", "", "directory OUTSIDE the image (shared folder, USB) for README and answer key")
	debugPass := fs.String("debug-pass", "", "passphrase for the coach's debug view and coverage mode; prefer --debug-pass-file or $BLUEFIRE_DEBUG_PASS, which stay out of shell history")
	debugFile := fs.String("debug-pass-file", "", "file whose first line is the debug passphrase (keep it off the image)")
	start := fs.Bool("start", false, "start the scoring engine right away instead of at the next boot (for testing)")
	keep := fs.Bool("keep-tools", false, "do not delete the scenario file, this binary, histories or logs")
	noReview := fs.Bool("no-review", false, "leave the answer key off the image (the review page then shows check results only)")
	pos := parse(fs, args)
	if !need(pos, "scenario file") {
		return 2
	}
	res, diags, ok := load(pos[0], seed.v)
	printDiags(diags)
	if !ok {
		fmt.Fprintln(os.Stderr, "Scenario is invalid. Nothing was changed.")
		return 1
	}
	printPlan(res)
	if !*apply {
		fmt.Println("\nDry run only. Inside the practice VM, re-run with --apply to make these changes.")
		return 0
	}
	if family := scenario.OSFamily(res.Scenario.Target.OS); family != runtime.GOOS {
		fmt.Fprintf(os.Stderr, "bluefire: scenario targets %s but this machine runs %s\n", res.Scenario.Target.OS, runtime.GOOS)
		return 1
	}
	if *debugFile != "" {
		b, err := os.ReadFile(*debugFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bluefire:", err)
			return 1
		}
		*debugPass = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	} else if *debugPass == "" {
		*debugPass = os.Getenv("BLUEFIRE_DEBUG_PASS")
	} else {
		fmt.Fprintln(os.Stderr, "warning: --debug-pass on the command line is saved in your shell history when the shell exits. Use --debug-pass-file, or run `unset HISTFILE` in this shell before you log out.")
	}
	self, _ := os.Executable()
	if *enginePath == "" {
		name := "bluefire-engine"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		*enginePath = filepath.Join(filepath.Dir(self), name)
	}
	bin, err := os.ReadFile(*enginePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bluefire: cannot read the engine binary: %v (use --engine)\n", err)
		return 1
	}
	h := host.Local()
	cache := res.Scenario.Packages.DebCache
	switch runtime.GOOS {
	case "windows":
		cache = res.Scenario.Packages.MSICache
	case "freebsd":
		cache = res.Scenario.Packages.PkgCache
	}
	if cache != "" {
		if !filepath.IsAbs(cache) {
			cache = filepath.Join(filepath.Dir(pos[0]), cache)
		}
		cache, _ = filepath.Abs(cache)
		if c, ok := h.(interface{ SetPkgCache(string) }); ok {
			c.SetPkgCache(cache)
		}
		fmt.Println("Packages will be installed only from", cache)
	}
	o := build.Options{EngineBin: seal.StripTrailer(bin), Paths: engine.DefaultPaths(runtime.GOOS), DebugPass: *debugPass, KeepTools: *keep, NoReview: *noReview, Start: *start, Log: os.Stdout}
	if !*keep {
		abs, _ := filepath.Abs(pos[0])
		o.Cleanup = []string{abs, self, *enginePath}
		if *debugFile != "" {
			o.Cleanup = append(o.Cleanup, *debugFile)
		}
		if cache != "" {
			o.Cleanup = append(o.Cleanup, filepath.Join(cache, "Packages"), filepath.Join(cache, "bluefire-offline.list"))
			for _, n := range []string{"meta", "meta.conf", "packagesite.pkg", "packagesite.txz", "data.pkg", "filesite.pkg", "bluefire-repos/bluefire-offline.conf", "bluefire-repos"} {
				o.Cleanup = append(o.Cleanup, filepath.Join(cache, n)) // pkg repo's catalogue (FreeBSD)
			}
		}
	}
	if *out != "" {
		if err := writeDocs(*out, res); err != nil {
			fmt.Fprintln(os.Stderr, "bluefire: writing documents:", err)
			return 1
		}
	}
	if _, err := build.Apply(res, h, o); err != nil {
		fmt.Fprintln(os.Stderr, "bluefire: build failed:", err)
		return 1
	}
	fmt.Printf("\nBuilt %q with seed %d: %d checks, maximum score %d.\n", res.Scenario.Name, res.Seed, len(res.Checks), res.MaxPoints())
	if *start {
		fmt.Println("The scoring engine is installed and running (--start).")
	} else {
		fmt.Println("The scoring engine is installed and will start at the next boot. Shut this machine down now and snapshot or export it.")
	}
	if cache != "" {
		fmt.Println("NOTE: the package cache", cache, "names every planted package. Remove it (or detach that disk) before competitors get the image.")
	}
	fmt.Println("NOTE: this shell's history is rewritten when you log out. Run `unset HISTFILE` (bash) before leaving, or the build command will be readable on the image.")
	if runtime.GOOS == "windows" {
		fmt.Println("NOTE: Windows cannot delete a running program: delete", self, "yourself before shutting down.")
	}
	if *out != "" {
		fmt.Println("README and answer key written to", *out)
	} else {
		fmt.Printf("Answer key: run `bluefire key %s --seed %d` on your own machine (it is not stored on the image).\n", filepath.Base(pos[0]), res.Seed)
	}
	return 0
}

func cmdRevert(args []string) int {
	p := engine.DefaultPaths(runtime.GOOS)
	secret, err := seal.LoadSecret(p.Engine, p.ID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire: no Bluefire image found here:", err)
		return 1
	}
	blob, err := os.ReadFile(p.Bundle)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	b, err := seal.OpenBundle(secret, blob)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	errs := build.Revert(host.Local(), p, b, os.Stdout)
	for _, e := range errs {
		fmt.Fprintln(os.Stderr, "revert:", e)
	}
	if len(errs) > 0 {
		return 1
	}
	fmt.Println("Reverted.")
	return 0
}

func cmdScoreboard(args []string) int {
	fs := flag.NewFlagSet("scoreboard", flag.ExitOnError)
	key := fs.String("key", "", "round key (the same value as engine.scoreboard.round_key in the scenarios)")
	port := fs.Int("port", 8650, "port")
	listen := fs.String("listen", "0.0.0.0", "address to listen on (use the lab-facing address)")
	minutes := fs.Int("minutes", 0, "round length in minutes; scores freeze afterwards (0 = open-ended)")
	data := fs.String("data", "bluefire-round.json", "file that keeps the round across restarts (\"\" = memory only)")
	fs.Parse(args)
	if len(*key) < 8 {
		fmt.Fprintln(os.Stderr, "bluefire: --key is required and must be at least 8 characters")
		return 2
	}
	s := scoreboard.New(*key, *minutes, *data)
	addr := fmt.Sprintf("%s:%d", *listen, *port)
	fmt.Printf("Bluefire scoreboard on http://%s/  (round started %s)\n", addr, s.Started.Format("15:04:05"))
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	return 0
}

func cmdCoverage(args []string) int {
	fs := flag.NewFlagSet("coverage", flag.ExitOnError)
	script := fs.String("script", "", "hardening script to run (.sh, .ps1, or any executable)")
	pass := fs.String("debug-pass", "", "the debug passphrase chosen at build time (coverage reveals the answer key)")
	htmlOut := fs.String("html", "", "also write an HTML report to this file")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Parse(args)
	if *script == "" {
		fmt.Fprintln(os.Stderr, "bluefire: --script is required")
		return 2
	}
	p := engine.DefaultPaths(runtime.GOOS)
	secret, err := seal.LoadSecret(p.Engine, p.ID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire: no built Bluefire image found on this machine:", err)
		return 1
	}
	blob, _ := os.ReadFile(p.Bundle)
	b, err := seal.OpenBundle(secret, blob)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	if b.DebugHash == "" || !seal.AnswerMatches(b.DebugHash, *pass) {
		fmt.Fprintln(os.Stderr, "bluefire: coverage shows which checks exist, so it needs the debug passphrase the image was built with (build with --debug-pass)")
		return 1
	}
	h := host.Local()
	abs, _ := filepath.Abs(*script)
	run := func() (int, error) {
		name, a := abs, []string{}
		switch strings.ToLower(filepath.Ext(abs)) {
		case ".sh":
			name, a = "sh", []string{abs}
		case ".ps1":
			name, a = "powershell.exe", []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", abs}
		}
		out, code, err := h.Run(name, a...)
		os.WriteFile(abs+".coverage.log", []byte(out), 0o600)
		return code, err
	}
	r, err := coverage.Run(b, h, filepath.Base(abs), run)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	if *asJSON {
		json.NewEncoder(os.Stdout).Encode(r)
	} else {
		fmt.Print(r.Text())
		fmt.Println("\nScript output saved to", abs+".coverage.log")
	}
	if *htmlOut != "" {
		if err := os.WriteFile(*htmlOut, []byte(r.HTML()), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "bluefire:", err)
			return 1
		}
	}
	return 0
}

func cmdUI(args []string) int {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	port := fs.Int("port", 8642, "port on 127.0.0.1")
	fs.Parse(args)
	if err := ui.Serve(*port); err != nil {
		fmt.Fprintln(os.Stderr, "bluefire:", err)
		return 1
	}
	return 0
}

func cmdExamples(args []string) int {
	fs := flag.NewFlagSet("examples", flag.ExitOnError)
	out := fs.String("out", "", "copy the scenario files into this directory")
	fs.Parse(args)
	es, _ := scenarios.FS.ReadDir(".")
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, _ := scenarios.FS.ReadFile(e.Name())
		if *out != "" {
			os.MkdirAll(*out, 0o755)
			if err := os.WriteFile(filepath.Join(*out, e.Name()), b, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "bluefire:", err)
				return 1
			}
		}
		if res, _ := scenario.Load(e.Name(), b, nil); res != nil {
			fmt.Printf("%-28s %-15s %-7s %3d checks, max %3d  %s\n", e.Name(), res.Scenario.Target.OS, res.Scenario.Difficulty, len(res.Checks), res.MaxPoints(), res.Scenario.Name)
		}
	}
	return 0
}

func cmdTypes(args []string) int {
	fs := flag.NewFlagSet("types", flag.ExitOnError)
	md := fs.Bool("markdown", false, "emit docs/CHECKS.md")
	fs.Parse(args)
	cat := ""
	if *md {
		fmt.Println("# Check catalog\n\nGenerated by `bluefire types --markdown`. Do not edit by hand.")
	}
	for _, t := range check.Types() {
		if t.Category != cat {
			cat = t.Category
			if *md {
				fmt.Printf("\n## %s\n", cat)
			} else {
				fmt.Printf("\n%s\n", strings.ToUpper(cat))
			}
		}
		kind := "scored"
		if t.Penalty {
			kind = "penalty"
		}
		if *md {
			fmt.Printf("\n### `%s`\n\n%s\n\n- Kind: %s · OS: %s\n", t.Name, t.Summary, kind, strings.Join(t.OS, ", "))
			for _, p := range t.Params {
				req := ""
				if p.Required {
					req = ", required"
				}
				extra := ""
				if len(p.Enum) > 0 {
					extra = " One of: `" + strings.Join(p.Enum, "`, `") + "`."
				}
				if p.Default != nil {
					extra += fmt.Sprintf(" Default: `%v`.", p.Default)
				}
				fmt.Printf("- `%s` (%s%s): %s%s\n", p.Name, p.Kind, req, p.Help, extra)
			}
		} else {
			fmt.Printf("  %-28s %-8s %-14s %s\n", t.Name, kind, strings.Join(t.OS, ","), t.Summary)
		}
	}
	return 0
}

func cmdSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	only := fs.String("only", "", "only run types whose name starts with one of these comma-separated prefixes")
	noAccounts := fs.Bool("no-accounts", false, "do not create the fixture accounts (for hosts where only some checks can run)")
	cache := fs.String("deb-cache", "", "install packages only from this directory")
	fs.Parse(args)
	h := host.Local()
	if !host.Exists(h, build.Marker(runtime.GOOS)) {
		fmt.Fprintf(os.Stderr, "bluefire: refusing to run: %s does not exist. selftest plants and removes real vulnerabilities; run it only in a disposable VM or container.\n", build.Marker(runtime.GOOS))
		return 1
	}
	if c, ok := h.(interface{ SetPkgCache(string) }); ok && *cache != "" {
		c.SetPkgCache(*cache)
	}
	// Same PowerShell setup as a build (one long-lived process on Windows; BF_PS_WORKER=0 for one per script),
	// so selftest proves the checks the way a build runs them.
	if w, ok := h.(interface {
		StartWorker()
		StopWorker()
	}); ok {
		w.StartWorker()
		defer w.StopWorker()
	}
	// The fixtures assume the default facts' accounts exist.
	f := check.DefaultFacts(runtime.GOOS)
	for _, u := range append([]string{f.You, f.Admins[0].Name}, f.Users...) {
		if *noAccounts {
			break
		}
		if _, ok := host.FindUser(h, u); !ok {
			if err := h.UserAdd(host.UserSpec{Name: u, UID: -1}); err != nil {
				fmt.Fprintln(os.Stderr, "bluefire: preparing accounts:", err)
				return 1
			}
			h.SetPassword(u, "Start#"+u+"1", "selftestsalt")
		}
	}
	for _, u := range []string{f.You, f.Admins[0].Name} {
		if !*noAccounts && !host.IsAdmin(h, u) {
			h.GroupAddMember(host.AdminGroup(h), u)
		}
	}
	pass, fail, skip := 0, 0, 0
	for _, t := range check.Types() {
		match := false
		for _, pre := range strings.Split(*only, ",") {
			match = match || strings.HasPrefix(t.Name, pre)
		}
		if !t.Supports(runtime.GOOS) || !match {
			continue
		}
		for _, fx := range t.Fixtures {
			if fx.OS != "" && fx.OS != runtime.GOOS {
				continue
			}
			name := t.Name + "/" + fx.Name
			if fx.FakeOnly {
				fmt.Printf("SKIP  %s (fixture cannot run on a real host)\n", name)
				skip++
				continue
			}
			if err := check.Lifecycle(t, fx, h, nil); err != nil {
				fmt.Printf("FAIL  %s: %v\n", name, err)
				fail++
			} else {
				fmt.Printf("PASS  %s\n", name)
				pass++
			}
		}
	}
	fmt.Printf("\nselftest on %s %s: %d passed, %d failed, %d skipped\n", h.Distro().ID, h.Distro().Version, pass, fail, skip)
	if fail > 0 {
		return 1
	}
	return 0
}
