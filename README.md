# Frenetic Warden CLI

Thin stateless CLI and interactive remote TUI for **Frenetic Warden** (`https://api.freneticsecurity.com`).

Zero local daemons, zero local Docker builds, and zero personal access tokens — authentication uses OAuth device login with OS keyring storage, and all scanning, triage, and air-gapped build/test verification runs on the managed EU control plane.

## Install

Requires **Python 3.11+**.

```bash
# Recommended (with uv):
uv tool install git+https://github.com/teempai/frenetic-warden-cli.git

# Or with pipx:
pipx install git+https://github.com/teempai/frenetic-warden-cli.git

# Or with pip:
pip install git+https://github.com/teempai/frenetic-warden-cli.git
```

To upgrade later:

```bash
uv tool upgrade frenetic-warden-cli
```

## Quickstart

```bash
# 1. Sign in with GitHub (pass `--corpus off` to opt out of anonymized vulnerability patterns at setup)
warden login

# 2. Connect the read-only Frenetic Warden GitHub App to your repositories
warden connect --app core

# 3. View actionable verified fixes and top product/CI risks (or launch the TUI)
warden summary
warden tui
```

## Common Commands

```bash
warden summary                         # Actionable summary: verified fixes first, top risks, coverage
warden whoami                          # Inspect active workspace, quotas, and privacy settings
warden repos list                      # List connected repositories and baseline build status
warden scan owner/repo                 # Run snapshot, CVE match, Tier-1 SAST/IaC, and code audit
warden audit owner/repo                # Run on-demand first-party source-code security audit
warden baseline owner/repo             # Run offline install + build + test baseline check
warden audits list --severity CRITICAL # Filter open findings (--track, --severity, --search, --limit)
warden fixes list                      # Review verified patches and sandbox verification results
warden fixes show <fix-id-prefix>      # Inspect diff, verification checks, and privacy receipt
warden policy set owner/repo --mode safe_deps --draft
warden connect --app rollout           # Opt-in companion PR rollout GitHub App (alias: --app auto-pr)
warden fixes open-pr <fix-id-prefix> --dry-run
warden privacy corpus off              # Opt out of anonymized vulnerability patterns anytime (on|off)
warden members invite --role member    # Invite teammates into your workspace
warden workspace create "My Org" --corpus off
warden workspace rename "My Org"       # Rename your active workspace
```

## Data Handling & Privacy

- Repository source code is analyzed ephemerally on EU (Helsinki) workers and discarded immediately after each job — source code is never stored persistently.
- Anonymized vulnerability/fix pattern contribution is **ON by default** to improve remediation quality (only anonymized vulnerability/fix patterns are collected; no repository source code is stored) and can be toggled **off or on** at workspace creation (`warden login --corpus off`, `warden workspace create "My Org" --corpus off`) or anytime later (`warden privacy corpus off` / `on`).
- Full privacy, sub-processor, and GDPR/DPA details: https://freneticsecurity.com/privacy
