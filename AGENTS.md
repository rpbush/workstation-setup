# AGENTS.md

Instructions for coding agents working in this repository.

## What this repo is

A bootstrap kit for a fresh Windows 11 workstation. A PowerShell orchestrator (`boot.ps1`) applies WinGet DSC configurations and makes registry and Windows-feature tweaks. There is no build step, no package manager and no test suite. This is an original project, not a fork.

- `boot.ps1`: the orchestrator. It parses parameters, dot-sources `src/*.ps1`, runs Phase 1 and then Phase 2, and prints a summary.
- `src/*.ps1`: helpers for logging, detection (`Test-*`), elevation, WinGet and MDM.
- `rpbush.dev.dsc.yml`: dev apps, plus an optional Dev Drive `Disk` resource.
- `rpbush.office.dsc.yml`: Office and Teams. It is kept separate so it can be skipped or installed on its own.

## Verify

CI (`.github/workflows/lint.yml`, Windows runner) runs these:
- `Invoke-ScriptAnalyzer -Path boot.ps1 -Settings PSScriptAnalyzerSettings.psd1 -EnableExit`
- a `powershell-yaml` parse of both DSC files.

CI lints only `boot.ps1`. When you change `src/`, run the analyzer on `src/*.ps1` locally as well. The script can only really be exercised on a Windows 11 machine. From a full checkout, run `./boot.ps1` from the repo root.

## Gotchas

- **`src/` files are dot-sourced, not modules.** They share `boot.ps1`'s scope, so all helpers can see `$script:` state (`$script:IsAdmin`, `$script:ErrorCount`, the tracking arrays). Don't convert them to `.psm1` unless you also solve state sharing.
- **`boot.ps1` stops with a fatal error if `src/` is missing next to it.** The single-file download one-liner in `readme.md` fetches only `boot.ps1`. Keep that in mind when you touch the bootstrap path or the README.
- **The script runs as the user, not as admin.** WinGet is a per-user AppX package and fails silently when elevated or run as SYSTEM.
  - Never add `#Requires -RunAsAdministrator`.
  - Wrap admin-only work (Windows features, HKLM) in `Invoke-AdminCommand { ... }` (`src/Elevation.ps1`), which elevates one command at a time through UAC.
  - `Invoke-WinGetCommand` (`src/WinGet.ps1`) covers the reverse case: it runs the logged-in user's `winget.exe` from a SYSTEM context.
- **Two phases, with a reboot in between.**
  - Phase 1 holds prerequisites that may need a reboot; today that is only the NFS Client.
  - Before rebooting, the script copies itself, `src/` and the `*.yml`/`*.yaml` files to `C:\ProgramData\WorkstationSetup\`. It then sets the HKLM `RunOnce` value `ContinueSetup` to re-run with `-ResumeAfterReboot`.
  - Phase 2 is the main install. On resume it removes the `RunOnce` value.
  - Any new prerequisite that needs a reboot goes in Phase 1 and follows the same copy-plus-RunOnce pattern. Otherwise the resume loses work.
- **How the DSC files are found.**
  1. The script first looks for local copies next to itself and copies them to `$env:TEMP`.
  2. Otherwise it downloads them from `raw.githubusercontent.com/$RepoOwner/$RepoName/$RepoBranch/`. The defaults are `rpbush` / `workstation-setup` / `main`, and forks override them with parameters.
- **Apply DSC with `winget configuration -f <file> --accept-configuration-agreements`.** Don't use `--accept-package-agreements`; that flag belongs to `install`. Call `Ensure-WinGetConfigurationEnabled` first.
- **The log path is saved in `$env:TEMP\SetupLogPath.txt`.** A resumed run appends to the same log.

## Conventions

- **Adding an app:** add a `Microsoft.WinGet.DSC/WinGetPackage` resource to `rpbush.dev.dsc.yml` (schema `https://aka.ms/configuration-dsc-schema/0.2`). Set `id` to the winget package id, `directives.allowPrerelease: true` and `settings.source: winget`.
- **Imperative work** (registry, optional features, Store fallbacks) goes in `boot.ps1`. Search for `Start-Section "..."` to find the right neighbouring section.
- **Gate imperative installs** with the `Test-*` helpers in `src/Detection.ps1`, and push skipped items to `$script:AlreadySetItems`.
- **Wrap each unit of work** in `Start-Section` / `End-Section` with `Write-Log -Level INFO|WARNING|ERROR|SUCCESS -Section ...` calls. Record results in `$script:InstalledItems`, `AlreadySetItems`, `SettingsApplied`, `FailedItems` or `SectionResults`, or the item won't show up in the summary.
- **Don't reintroduce removed things.** `MAS_AIO.cmd` and `rpbush.nonAdmin.dsc.yml` don't exist, and network-drive mapping (N:, S:) was removed in favour of Group Policy.

## Git workflow

- Work on a branch and open a pull request against `main`; recent changes landed as squashed PRs.
- Don't push directly to `main`.
- This repository is public. Never commit secrets, credentials, internal hostnames or personal data.

## Offloading work to a local-model CLI agent (maintainer's workstation only)

On the maintainer's main workstation, `opencode` is set up with two
self-hosted models (a Qwen4 model on a home server and a smaller local Qwen
model), so a session there can hand small jobs to a separate CLI agent instead
of spending its own context and vendor usage on them. Both models are
self-hosted, so work given to them stays on the maintainer's own
infrastructure. This applies on that workstation only; anywhere else, check
what is installed first.

- **What to offload:** light admin work, simple coding tasks, online lookups
  and other small, self-contained jobs. Give the agent one clear task and the
  paths it needs. You stay responsible for the result: read it and check it
  before you rely on it. Commits and pushes stay with you.
- **How to start one:** `o4 "<task>"` runs one job on the server model,
  `o9 "<task>"` runs one job on the local model, and `oc` is the same wrapper
  for anything else. Always go through these wrappers: they supply the
  credentials. The agent works in the directory it is started in. Put
  `OPENCODE_ENABLE_EXA=1` in front of the command when the task needs web
  search; the search queries are the one part that goes to an external
  service, so keep private data out of a task that has it turned on.
- **Exit watcher, required.** Whoever starts a CLI agent (opencode or any
  other) must hold a watcher that notifies that same session, inside its own
  terminal interface, when the agent exits. Use your harness's own mechanism:
  in Claude Code, start the agent with Bash `run_in_background` (the session
  is notified when it exits) or watch it with Monitor; in other CLIs, their
  equivalent tracked background task. If yours has none, run the agent in the
  foreground within the tool's time limit, so that the call returning is the
  notice. A log file, a marker file, mail or any other place nobody is
  watching is not a watcher, and neither is a detached process (`nohup`, `&`,
  `setsid`, a detached tmux) that reports nothing back to your session. The
  agent's output may go to a file; the exit notice may not. If the agent has
  exited and no notification appeared in your session, the wrong watcher is
  configured: fix it before you start another agent. Start agents
  non-interactively (`o4`, `o9`, `oc run`), not in the interactive `oc`
  screen.
