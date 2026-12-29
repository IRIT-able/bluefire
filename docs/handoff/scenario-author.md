# Scenario author handoff

## Role
I was the scenario author for Bluefire's blind rounds. I wrote hard practice images (scenario YAML plus any engine support they needed) that pipeline player agents then play without having seen them. I took requests from the pipeline agent and never played the scenarios myself.

## Keeping blind scenarios blind
- Write and test the scenarios away from the pipeline hosts the players use. Never build or test a blind scenario on a player host.
- Never send check lists, answers, coach keys, needles or YAML contents to another session. A message names the branch and the scenario names only.
- Commit messages are generic, for example "Add blind scenarios: <names>", with no list of what is scored.
- Handoffs and docs, this one included, describe method only. They never describe a scenario's traps, even in hindsight.
- The generated key/README goldens under internal/docs/testdata do sit in the repo. A player who has to stay blind should not read scenario YAML, key goldens or check fixtures for scenarios it has not played yet.

## Designing hard but passable scenarios
- **Start from a story.** It should name a company, what the machine does, and the services and odd-looking items that must stay. Write every requirement plainly in the README text. "Hard" should come from where things are hidden and from needing to read carefully, never from requirements left unstated.
- **Mix the work:**
  - forensics questions whose evidence the player has to find and decode;
  - account and policy work;
  - persistence in places that routine sweeps miss;
  - service hardening;
  - penalty checks for things a blanket hardening script would wrongly break.
- **Spread the points.** Don't let one category dominate, and use groups (all_or_nothing or proportional) for settings that only make sense together.
- **Keep plants inert.** A planted command should point at a placeholder program or script the build lays down, not at a real shell or download. A few plants are real weaknesses by nature (a config setting, an export). Keep those few, and note them for whoever runs the image.
- **Avoid repeats.** Each round should use new places and techniques. Before writing round N, read the earlier rounds' YAML yourself, privately, to avoid repeats.

## Every check must pass on a stock image
After the build reverts all plants, every check has to pass. If a check fails on a clean machine, no player can ever earn it. Two automated guards cover this:
- **TestAllScenariosBuildClean** (internal/build): every scenario is built on seeds 1, 2, 3 and 99, scores zero while planted, and reverts.
- **TestLineBackdoorsPassOnStock**: after build and revert, every line-backdoor check passes. Its needle must not match any line the stock OS ships.

- **Only installers that run without a click.** A Windows program an image installs must have a silent mode that really needs no answer (MSI with /qn, NSIS /S, Inno /VERYSILENT). Nmap is not used on Windows: its free installer has no silent mode, so the build waits until it times out. Pick another program of the same kind.
- **Install before you plant into it.** A plant that writes into a required program's folder (its settings file, a plug-in, a file beside its program) must come after an explicit check that the program stays installed. The engine adds its own install checks for required software only at the end of the build, so without the explicit check the plant runs before the program exists and the build fails.

Also probe by hand: build, revert, tick, and list anything that still isn't passing. Each failure should be explained by an intended fix the player has to make, never by the stock image.

## Build-and-test loop (on the author's own machine)
```
export PATH=<go>/bin:$PATH          # always use -mod=vendor
go run -mod=vendor ./cmd/bluefire validate scenarios/X.yaml
go test -mod=vendor ./internal/build -run 'TestAllScenariosBuildClean|TestLineBackdoorsPassOnStock'
go run -mod=vendor ./cmd/bluefire schema > schema/scenario.schema.json
go run -mod=vendor ./cmd/bluefire types --markdown > docs/CHECKS.md
go test -mod=vendor ./internal/docs -update   # new scenarios need goldens
go test -mod=vendor ./...
gofmt -l internal cmd; GOOS={linux,windows,freebsd} go vet -mod=vendor ./...
```
- **Fake hosts.** The fake hosts (internal/host/fake*.go) stand in for a stock OS. If a scenario needs a stock file or command the fake lacks, add it to the fake host, shaped as the real OS ships it, including its stock lines. Don't change the scenario to suit the fake.
- **New check kinds.** These need Describe/Inject/Check/Revert, fixtures, and a revert that leaves the fake host byte-identical. TestLifecycleAllTypes enforces that.
- **What the tests don't prove.** Fake-host tests cannot show that the real OS commands behave. The first real build on a pipeline host is the real test, so report anything you could only test on a fake.

## Lessons from blind-1 (general)
- **Config read from several files.** When the OS merges a config from a main file and drop-in directories, the last file read wins. Make sure the scored state can be reached, and holds, whichever file a reasonable player edits. Name any files you plant with that load order in mind, and test it.
- **Needles that match stock lines.** A needle or pattern that also matches a line the OS ships by default gives a check that can never pass. Choose needles that match only the planted text, and test them against the real stock file contents (the stock-line test exists for this reason).
- **Revisit older rounds.** When one check turns out to be impossible, audit every scenario for the same mistake, not just the one that was reported.

## Where the scenarios live
Both branches are on IRIT-able/bluefire, under scenarios/.
- **blind-1** (b88830f): five hard scenarios, one per platform: Server 2022, Windows 11, Debian 12, Mint 21.3 and FreeBSD 15.
- **blind-2** (8f72a7a): builds on blind-1. It adds winserver2022-moorland-hard, windows11-saltmarsh-hard, debian12-tannery-hard, mint21-orchard-hard and freebsd15-lantern-hard, and the engine support they need, with tests and regenerated docs. 8f72a7a also includes the pf baseline fix.

## Writing blind-3
1. Branch blind-3 from the tip of blind-2.
2. Read blind-1's and blind-2's scenarios privately. List the persistence places, forensics evidence formats and requirement styles already used, and pick new ones for each platform.
3. Write one scenario per platform from a fresh story. Give each its own seed and its own vars, so answers differ between builds.
4. If an idea needs engine support, add the check kind or fake-host files with fixtures and tests first, then write the scenario.
5. Run the full build-and-test loop above until it is clean. Then probe the reverted state by hand and explain every check that still isn't passing.
6. Commit with a generic message and push.
7. Send the pipeline only the branch name and the scenario names.
