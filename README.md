# Frenetic Warden CLI

Thin stateless CLI and interactive 4-tab remote TUI for **Frenetic Warden** (`https://api.freneticsecurity.com`).

Zero local daemons, zero local Docker builds, and zero personal access tokens — authentication uses OAuth device login with OS keyring storage, and all code scanning, agentic incident triage, and air-gapped gVisor build/test verification run on the managed EU control plane.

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

# 3. View actionable verified fixes and top risks, or launch the interactive 4-tab TUI
warden summary
warden tui
```

## Common Commands

### Code Security, Audits & Rollouts

```bash
warden summary                         # Actionable summary: verified fixes first, top risks, coverage
warden whoami                          # Inspect active workspace, quotas, Live Shield & kill switch
warden repos list                      # List connected repositories and baseline build status
warden scan owner/repo                 # Run snapshot, CVE match, Tier-1 SAST/IaC/C/C++ & code audit
warden audit owner/repo                # Run on-demand first-party source-code security audit
warden baseline owner/repo             # Run offline install + build + test baseline check
warden audits list --severity CRITICAL # Filter open findings (--track, --severity, --search, --limit)
warden fixes list                      # Review verified patches and sandbox verification results
warden fixes show <fix-id-prefix>      # Inspect diff, verification checks, and EU-ZDR privacy receipt
warden policy set owner/repo --mode safe_deps --draft
warden connect --app rollout           # Opt-in companion PR rollout GitHub App (alias: --app auto-pr)
warden fixes open-pr <fix-id-prefix> --dry-run
warden rollout kill-switch on|off      # Instant workspace Auto-PR kill switch
warden privacy corpus off              # Opt out of anonymized vulnerability patterns anytime (on|off)
warden members invite --role member    # Invite teammates into your workspace
warden workspace create "My Org" --corpus off
warden workspace rename "My Org"       # Rename your active workspace
```

### Live Infrastructure Shield & Agentic Incident Triage

Connect read-only outbound agents from [`frenetic-warden-agent`](https://github.com/teempai/frenetic-warden-agent), monitor Kubernetes/cloud/PostgreSQL posture and Tetragon eBPF runtime events, run AI incident triage with cross-signal correlation, and hand off confirmed manifest defects to verified hardening PRs. All newly connected infrastructure targets default to **`observe`** mode.

```bash
warden infra list                      # List connected K8s, cloud, PG, eBPF & telemetry targets
warden infra connect-k8s prod-cluster --repo owner/repo --manifest-path k8s/platform.yaml --yaml | kubectl apply -f -
warden infra connect-pg-agent prod-pg --yaml | kubectl apply -f -
warden infra connect-upcloud           # Auto-discover UpCloud LBs & PG (also connect-aws|gcp|azure)
warden infra app-sdk <target-key>      # Print drop-in FastAPI/Express/Go telemetry SDK setup
warden infra policy <target-key> --mode observe|auto_contain
warden infra probe <target-key>        # Trigger an immediate posture/canary probe
warden incidents                       # List runtime incidents with AI triage badges & severity
warden incidents show <id>             # Inspect AI triage reasoning, correlated signals & runbook
warden incidents triage <id>           # Queue async worker EU-ZDR LLM triage (--sync for fast deterministic check)
warden incidents contain <id> --action quarantine_alert_only
warden incidents release <id>          # Ref-counted release of active containments + resolve/dismiss
warden incidents remediate <id>        # Closed-loop IaC hardening PR (--force overrides LIVE_DRIFT_ONLY)
```

### Interactive Remote TUI (`warden tui`)

- **`1 Overview`** — Workspace health, Live Shield summary, active PRs, and repository coverage
- **`2 Infra`** — Live infrastructure targets, connect modal, on-demand probes, and `observe` / `auto_contain` policy toggles
- **`3 Findings`** — CVEs, Tier-1 SAST/IaC findings, first-party code audits, and verified fixes
- **`4 Triage`** — Runtime incidents with `AI Triage` reasoning, `raw:` vs. calibrated severity, correlated incidents, `Operator Runbook`, **`F2 Triage`**, and **`F4 Contain`** (`Alert / Escalate`, `Kill Switch`, `Pause Sandbox`, `Revoke Session`)

## Data Handling & Privacy

- Repository source code is analyzed ephemerally on EU (Helsinki) workers inside air-gapped gVisor sandboxes and discarded immediately after each job — source code is never stored persistently.
- Anonymized vulnerability/fix pattern contribution is **ON by default** to improve remediation quality (only structurally anonymized vulnerability/fix patterns are collected; no repository source code is stored) and can be toggled **off or on** at workspace creation (`warden login --corpus off`, `warden workspace create "My Org" --corpus off`) or anytime later (`warden privacy corpus off` / `on`).
- Full privacy, sub-processor, and GDPR/DPA details: https://freneticsecurity.com/privacy
