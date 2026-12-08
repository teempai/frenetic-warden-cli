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
# 1. Sign in with GitHub (or pass `--invite inv_...` if you received an invite code)
warden login

# 2. Connect the read-only Frenetic Warden GitHub App to your repositories
warden connect --app core

# 3. Launch the interactive remote TUI
warden tui
```

## Common Commands

```bash
warden whoami                          # Inspect active workspace, quotas, and settings
warden repos list                      # List connected repositories and baseline build status
warden scan owner/repo                 # Run snapshot, CVE match, Tier-1 SAST/IaC, and code audit
warden audit owner/repo                # Run on-demand first-party source-code security audit
warden baseline owner/repo             # Run offline install + build + test baseline check
warden audits list                     # List open CVE, secret, Actions, IaC, and code findings
warden fixes list                      # Review verified patches and sandbox verification results
warden policy set owner/repo --mode safe_deps --draft
warden connect --app rollout           # Opt-in companion PR rollout GitHub App
warden fixes open-pr <fix-id> --dry-run
warden members invite --role member    # Invite teammates into your workspace
warden workspace rename "My Org"       # Rename your active workspace
```
