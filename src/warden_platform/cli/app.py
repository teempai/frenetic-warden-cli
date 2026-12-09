"""Thin stateless `warden` CLI for Frenetic Warden Platform (`api.freneticsecurity.com`).

Zero local daemons, zero local containers, zero GitHub PATs, and zero model/API-key options.
"""

from __future__ import annotations

import json
import os
import sys
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlparse

import typer
from rich.console import Console

from warden_platform.cli.client import TokenStore, WardenAPIClient, WardenAPIError
from warden_platform.cli.ledger_theme import (
    CLAY,
    EMERALD_DARK,
    INK_MUTED,
    OCHRE_DARK,
    format_advisory_source,
    format_fix_checklist,
    format_fix_progress,
    format_incident_kind,
    format_incident_scope,
    format_incident_state,
    format_incident_triage_status,
    format_infra_kind,
    format_job_stage,
    format_review_status,
    format_severity_compact,
    format_shield_status,
    format_stack_match,
    format_threat_flags,
    format_track_label,
    format_triage_state,
    format_triage_target,
    ledger_panel,
    ledger_table,
    relative_time,
    render_unified_diff,
    sanitize_terminal_text,
)

app = typer.Typer(
    name="warden",
    help="Frenetic Warden Cloud CLI — EU-sovereign autonomous Git repository & live infrastructure security.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)


def _open_safe_browser_url(url: str) -> bool:
    """Open `url` in the system browser ONLY when it uses https:// (prevents file:/// or custom-scheme execution)."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return False
    return bool(webbrowser.open(url))
repos_app = typer.Typer(help="Manage connected GitHub repositories.")
infra_app = typer.Typer(
    help="Manage Live Infrastructure Shield targets (K8s, UpCloud, GitHub App, Telemetry, Tetragon eBPF)."
)
incidents_app = typer.Typer(
    help="Inspect, contain, release, and auto-remediate live runtime and infrastructure drift incidents.",
    invoke_without_command=True,
)
advisories_app = typer.Typer(
    help="Stream live global threat advisories (GHSA/Malware/OSV + CISA KEV) and check stack matches.",
    invoke_without_command=True,
)
supply_chain_app = typer.Typer(
    help="Inspect and run OSS Supply-Chain Version Guard audits on dependency upgrades.",
    invoke_without_command=True,
)
audits_app = typer.Typer(help="Inspect CVE and Day-1 Tier-1 proactive audit findings.")
triage_app = typer.Typer(
    help="Observe everything entering, running in, and decided by the triage pipeline.",
    invoke_without_command=True,
)
fixes_app = typer.Typer(help="Review verified patches, diffs, and sandbox validation results.")
policy_app = typer.Typer(help="Configure per-repository Auto-PR and sandbox test policies.")
rollout_app = typer.Typer(help="Inspect Rollout Pull Requests and toggle workspace kill switch.")
actions_app = typer.Typer(
    help="Unified Actions: containment orders, virtual patches, verified code/IaC patches, and GitHub PRs.",
    invoke_without_command=True,
)
vp_app = typer.Typer(
    help="Fast surgical virtual patches (shadow LOG -> BLOCK -> auto-retire across Middleware, Cloudflare WAF & Cilium L7).",
    invoke_without_command=True,
)
privacy_app = typer.Typer(
    help="Manage workspace privacy & anonymized vulnerability-pattern corpus opt-out/opt-in."
)
auth_app = typer.Typer(help="Manage linked sign-in identities.")
workspace_app = typer.Typer(help="List, switch, join, claim, or rename workspaces.")
members_app = typer.Typer(help="Invite and manage members of the active workspace.")
admin_app = typer.Typer(help="Platform administrator commands (invites, allowlist, kill switch).")
admin_invite_app = typer.Typer(help="Create single-use private beta invite tokens.")
admin_tenant_app = typer.Typer(help="Manage tenant status.")

app.add_typer(auth_app, name="auth")
app.add_typer(workspace_app, name="workspace")
app.add_typer(members_app, name="members")
app.add_typer(repos_app, name="repos")
app.add_typer(infra_app, name="infra")
app.add_typer(incidents_app, name="incidents")
app.add_typer(advisories_app, name="threats")
app.add_typer(advisories_app, name="advisories")
app.add_typer(supply_chain_app, name="supply-chain")
app.add_typer(audits_app, name="audits")
app.add_typer(triage_app, name="triage")
app.add_typer(fixes_app, name="fixes")
app.add_typer(policy_app, name="policy")
app.add_typer(rollout_app, name="rollout")
app.add_typer(actions_app, name="actions")
app.add_typer(vp_app, name="vp")
app.add_typer(vp_app, name="virtual-patches", hidden=True)
app.add_typer(privacy_app, name="privacy")
app.add_typer(admin_app, name="admin")
admin_app.add_typer(admin_invite_app, name="invite")
admin_app.add_typer(admin_tenant_app, name="tenant")

console = Console()

# Hookable client factory for clean integration testing without globals leaking across tests
_client_factory = None


def set_client_factory(factory) -> None:
    global _client_factory
    _client_factory = factory


def _get_client(api_url: str | None = None) -> WardenAPIClient:
    if _client_factory is not None:
        return _client_factory(api_url)
    return WardenAPIClient(api_url=api_url, token_store=TokenStore())


def _fail(exc: Exception) -> None:
    console.print(f"[bold {CLAY}]Error:[/bold {CLAY}] {exc}")
    raise typer.Exit(code=1) from exc


# ----------------------------------------------------------------------
# Auth & Connection Commands
# ----------------------------------------------------------------------


_TRACK_ALIASES: dict[str, str] = {
    "cve": "cve_reactive",
    "cves": "cve_reactive",
    "secrets": "tier1_gitleaks",
    "secret": "tier1_gitleaks",
    "gitleaks": "tier1_gitleaks",
    "actions": "tier1_zizmor",
    "ci": "tier1_zizmor",
    "zizmor": "tier1_zizmor",
    "iac": "tier1_trivy",
    "trivy": "tier1_trivy",
    "sast": "tier1_sast",
    "code": "code_audit",
    "code-audit": "code_audit",
    "drift": "infra_drift",
    "runtime": "runtime_incident",
}


def _normalize_track_filter(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    key = raw.strip().lower()
    return _TRACK_ALIASES.get(key, key)


def _extract_manual_check_reason(fx: dict[str, object]) -> str:
    attempts = fx.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        return ""
    chosen = next(
        (a for a in reversed(attempts) if isinstance(a, dict) and a.get("is_chosen")),
        attempts[-1] if isinstance(attempts[-1], dict) else None,
    )
    if not isinstance(chosen, dict):
        return ""
    reason = str(chosen.get("failure_summary_sanitized") or "").strip()
    if reason:
        return reason
    cat = str(chosen.get("failure_category") or "").strip()
    return cat


@app.command("login")
def cmd_login(
    provider: str = typer.Option("github", "--provider", help="Sign-in provider (default: github)."),
    invite: str | None = typer.Option(None, "--invite", help="Platform or workspace invite code (inv_...)."),
    workspace: str | None = typer.Option(
        None,
        "--workspace",
        "-w",
        help="Optional display name for your new workspace on first sign-in.",
    ),
    corpus: str | None = typer.Option(
        None,
        "--corpus",
        help=(
            "Override anonymized vulnerability-pattern corpus contribution: on | off "
            "(defaults to your browser sign-in choice; ON by default for new workspaces; "
            "no repository source code is stored)."
        ),
    ),
    no_browser: bool = typer.Option(False, "--no-browser", help="Print login URL without opening a browser."),
    poll_timeout: int = typer.Option(180, "--timeout", help="Seconds to wait for browser completion."),
    api_url: str | None = typer.Option(None, "--api-url", help="Override Control Plane API URL."),
) -> None:
    """Sign in to Frenetic Warden Platform (stores a scoped session token in OS keyring)."""
    corpus_val: str | None = None
    if corpus is not None:
        corpus_val = corpus.strip().lower()
        if corpus_val not in {"on", "off"}:
            _fail(ValueError("`--corpus` must be `on` or `off`."))
    client = _get_client(api_url)
    start_body: dict[str, object] = {"provider": provider, "invite_code": invite}
    if workspace is not None:
        start_body["workspace_name"] = workspace
    if corpus_val is not None:
        start_body["contribute_anonymized_corpus"] = corpus_val == "on"
    try:
        started = client.request(
            "POST",
            "/v1/auth/device/start",
            json_body=start_body,
            require_auth=False,
        )
    except WardenAPIError as exc:
        if exc.status_code == 422 and "contribute_anonymized_corpus" in start_body:
            # Rolling-upgrade fallback against an older API without atomic device-flow corpus opt-out.
            fallback_body = {k: v for k, v in start_body.items() if k != "contribute_anonymized_corpus"}
            try:
                started = client.request(
                    "POST",
                    "/v1/auth/device/start",
                    json_body=fallback_body,
                    require_auth=False,
                )
            except WardenAPIError as retry_exc:
                _fail(retry_exc)
        else:
            _fail(exc)

    url = started["verification_url"]
    user_code = started["user_code"]
    device_code = started["device_code"]
    interval = max(1, int(started.get("interval_seconds") or 2))

    if corpus_val == "off":
        corpus_pre_note = (
            "Anonymized vulnerability-pattern corpus will be set to OFF on sign-in "
            "(overrides browser default)."
        )
    elif corpus_val == "on":
        corpus_pre_note = (
            "Anonymized vulnerability-pattern corpus requested ON "
            "(uncheck in browser or run `warden privacy corpus off` to opt out)."
        )
    else:
        corpus_pre_note = (
            "Choose anonymized vulnerability-pattern sharing on the browser sign-in page "
            "(ON by default for new workspaces; uncheck there or pass `--corpus off` to opt out)."
        )

    console.print(
        ledger_panel(
            f"Open: [bold {EMERALD_DARK}]{url}[/bold {EMERALD_DARK}]\n"
            f"Code: [bold]{user_code}[/bold]\n"
            f"Provider: {provider}\n"
            f"Privacy: Ephemeral analysis only (no source code stored). {corpus_pre_note}\n"
            f"Details: https://freneticsecurity.com/privacy",
            title="Frenetic Warden Sign-In",
            subtitle=provider,
        )
    )
    if not no_browser:
        _open_safe_browser_url(url)

    deadline = time.monotonic() + poll_timeout
    while time.monotonic() < deadline:
        try:
            poll = client.request(
                "POST",
                "/v1/auth/device/poll",
                json_body={"device_code": device_code},
                require_auth=False,
            )
        except WardenAPIError as exc:
            _fail(exc)

        st = poll.get("status")
        if st == "approved" and poll.get("api_token"):
            backend = client.token_store.save_token(poll["api_token"], api_url=client.api_url)
            if backend == "keyring":
                console.print(
                    f"[bold {EMERALD_DARK}]● Signed in.[/bold {EMERALD_DARK}] Session token stored in OS keyring."
                )
            else:
                console.print(
                    f"[bold {OCHRE_DARK}]● Signed in (plaintext file fallback).[/bold {OCHRE_DARK}] "
                    f"OS keyring unavailable — token written in plaintext to `{client.token_store.token_file}` (mode 0600). "
                    "For headless/CI machines, prefer setting `WARDEN_API_TOKEN`."
                )
            server_corpus = poll.get("contribute_anonymized_corpus")
            effective_corpus: bool | None = (
                bool(server_corpus) if isinstance(server_corpus, bool) else None
            )
            if corpus_val == "off" and effective_corpus is not False:
                try:
                    client.request(
                        "PATCH",
                        "/v1/tenant/privacy",
                        json_body={"contribute_anonymized_corpus": False},
                    )
                    effective_corpus = False
                except WardenAPIError as exc:
                    console.print(
                        f"[{OCHRE_DARK}]Warning: signed in, but could not disable corpus on active workspace ({exc.detail}). "
                        f"Run `warden privacy corpus off` as a workspace admin.[/{OCHRE_DARK}]"
                    )
                    return
            if effective_corpus is False:
                console.print(
                    f"[{INK_MUTED}]Anonymized vulnerability-pattern corpus: OFF (opted out). "
                    f"Re-enable anytime with `warden privacy corpus on` or `warden tui` (Shift+P).[/{INK_MUTED}]"
                )
            else:
                console.print(
                    f"[{INK_MUTED}]Anonymized corpus: ON (collects only anonymized vulnerability/fix patterns; "
                    f"no repository source code is stored). Opt out anytime with `warden privacy corpus off` or `warden tui` (Shift+P).[/{INK_MUTED}]"
                )
            return
        if st == "denied":
            _fail(RuntimeError(f"Access denied: {poll.get('error') or 'beta_access_required'}"))
        if st in {"expired", "not_found"}:
            _fail(RuntimeError("Login code expired. Run `warden login` again."))
        time.sleep(interval)

    _fail(RuntimeError("Timed out waiting for browser login."))


@auth_app.command("link")
def cmd_link_identity(
    provider: str, api_url: str | None = typer.Option(None, "--api-url"),
    no_browser: bool = typer.Option(False, "--no-browser"),
) -> None:
    """Link another sign-in method after proving control of it in your browser."""
    client = _get_client(api_url)
    try:
        started = client.request("POST", "/v1/auth/link", json_body={"provider": provider})
        url = started["authorization_url"]
        console.print(f"Open {url}", markup=False)
        if not no_browser:
            _open_safe_browser_url(url)
        code = typer.prompt("Paste the one-time linking code from your browser", hide_input=True)
        client.request("POST", "/v1/auth/link", json_body={
            "provider": provider, "code": code, "state": started["state"],
        })
        console.print("Sign-in identity linked.")
    except WardenAPIError as exc:
        _fail(exc)


@app.command("logout")
def cmd_logout(
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Revoke the current CLI session token and remove it locally."""
    client = _get_client(api_url)
    server_revoked = True
    revoke_error = ""
    try:
        client.request("POST", "/v1/auth/logout")
    except WardenAPIError as exc:
        if exc.status_code != 401:
            server_revoked = False
            revoke_error = str(exc)
    client.token_store.clear_token(api_url=client.api_url)
    if not server_revoked:
        console.print(
            f"[bold {CLAY}]Warning:[/bold {CLAY}] Cleared local token, but server session revocation failed: "
            f"{sanitize_terminal_text(revoke_error)}"
        )
        raise typer.Exit(code=1)
    console.print(f"[{EMERALD_DARK}]Logged out and cleared local session token.[/{EMERALD_DARK}]")


@app.command("whoami")
def cmd_whoami(
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Show the authenticated user, linked sign-in providers, and active workspace."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/auth/whoami")
    except WardenAPIError as exc:
        _fail(exc)

    user = data["user"]
    tenant = data["tenant"]
    idents = ", ".join(
        f"{i['provider']}:{i['provider_username'] or i['provider_subject']}"
        for i in data.get("identities") or []
    )
    workspaces = data.get("workspaces") or []
    ws_suffix = (
        f" — {len(workspaces)} workspaces total (`warden workspace list`)"
        if len(workspaces) > 1
        else ""
    )
    repo_count = data.get("repo_count")
    repo_line = (
        f"{repo_count} / {tenant['max_repos']} repos"
        if repo_count is not None
        else f"max {tenant['max_repos']} repos"
    )
    claim_line = (
        "\n[bold]Own Workspace:[/bold] eligible to claim (`warden workspace create \"<name>\"`)"
        if data.get("can_claim_workspace")
        else ""
    )
    if data["rollout_kill_switch_effective"]:
        auto_pr_state = f"[{CLAY}]PAUSED (kill switch ON)[/{CLAY}]"
    elif data.get("rollout_app_connected") is False:
        auto_pr_state = (
            f"[{OCHRE_DARK}]Not connected[/{OCHRE_DARK}] "
            "(read-only; run `warden connect --app rollout` to enable PRs)"
        )
    elif data.get("rollout_app_connected") is True:
        r_count = int(data.get("rollout_repos_count") or 0)
        if r_count > 0:
            auto_pr_state = f"[{EMERALD_DARK}]LIVE[/{EMERALD_DARK}] ({r_count} repo(s), kill switch OFF)"
        else:
            auto_pr_state = f"[{OCHRE_DARK}]Connected (0 repos enabled)[/{OCHRE_DARK}]"
    else:
        auto_pr_state = f"[{EMERALD_DARK}]Kill switch OFF[/{EMERALD_DARK}]"
    shield = data.get("shield") if isinstance(data.get("shield"), dict) else None
    shield_line = ""
    if shield:
        sh_st = str(shield.get("status") or "UNCONFIGURED").upper()
        tot = int(shield.get("total_targets") or 0)
        hlth = int(shield.get("healthy_targets") or 0)
        act_inc = int(shield.get("active_incidents") or 0) + int(shield.get("contained_incidents") or 0)
        if sh_st == "OK":
            sh_txt = f"[{EMERALD_DARK}]● OK[/{EMERALD_DARK}] ({hlth}/{tot} targets healthy)"
        elif sh_st == "DRIFT":
            sh_txt = f"[{OCHRE_DARK}]▲ DRIFT[/{OCHRE_DARK}] ({act_inc} incident(s), {hlth}/{tot} healthy)"
        elif sh_st in {"BREACH", "CONTAINED"}:
            sh_txt = f"[bold {CLAY}]■ {sh_st}[/bold {CLAY}] ({act_inc} incident(s))"
        else:
            sh_txt = f"[{INK_MUTED}]○ Not configured[/{INK_MUTED}] (`warden infra bootstrap`)"
        if shield.get("sandbox_paused"):
            sh_txt += f" · [bold {CLAY}]SANDBOX PAUSED[/bold {CLAY}]"
        shield_line = f"\n[bold]Live Shield:[/bold] {sh_txt}"
    console.print(
        ledger_panel(
            f"[bold]User:[/bold] {user['display_name']} ({user.get('primary_email') or 'no email'})\n"
            f"[bold]Linked Sign-Ins:[/bold] {idents}\n"
            f"[bold]Workspace:[/bold] {tenant['name']} (`{tenant['slug']}`, {data['role']}){ws_suffix}\n"
            f"[bold]Repo Quota:[/bold] {repo_line}\n"
            f"[bold]Auto-PR:[/bold] {auto_pr_state}"
            f"{shield_line}\n"
            f"[bold]Anonymized Corpus:[/bold] "
            + (
                "ON (default) — anonymized vulnerability patterns only, no source code stored (opt out: `warden privacy corpus off`)"
                if tenant["contribute_anonymized_corpus"]
                else "OFF (opted out; opt in: `warden privacy corpus on`)"
            )
            + f"{claim_line}",
            title="Frenetic Warden Session",
            subtitle=tenant["slug"],
        )
    )


# ----------------------------------------------------------------------
# Workspaces & Multi-User Member Management
# ----------------------------------------------------------------------


@workspace_app.command("list")
def cmd_workspace_list(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List workspaces you belong to and highlight the active workspace."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/workspaces")
    except WardenAPIError as exc:
        _fail(exc)

    table = ledger_table("Workspaces")
    table.add_column("ACTIVE")
    table.add_column("SLUG", style="bold")
    table.add_column("NAME")
    table.add_column("ROLE")
    table.add_column("STATUS")
    table.add_column("MAX REPOS", justify="right")
    for item in data.get("workspaces") or []:
        t = item["tenant"]
        table.add_row(
            f"[{EMERALD_DARK}]●[/{EMERALD_DARK}]" if item.get("is_active") else "",
            t["slug"],
            t["name"],
            item["role"],
            t["status"],
            str(t["max_repos"]),
        )
    console.print(table)
    if data.get("can_claim_workspace"):
        console.print(
            f"[{INK_MUTED}]You are eligible to claim your own workspace: `warden workspace create \"<name>\"`[/{INK_MUTED}]"
        )


@workspace_app.command("use")
def cmd_workspace_use(
    slug: str = typer.Argument(..., help="Target workspace slug."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Switch your active CLI session to another workspace you belong to."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", f"/v1/workspaces/{slug}/use")
    except WardenAPIError as exc:
        _fail(exc)
    ws = res["workspace"]
    console.print(
        f"[green]Switched active workspace to {ws['name']} (`{ws['slug']}`, {res['role']}).[/green]"
    )


@workspace_app.command("join")
def cmd_workspace_join(
    invite_code: str = typer.Argument(..., help="Workspace invite code (`inv_...`)."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Join an existing workspace using a workspace invite code and switch to it."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", "/v1/workspaces/join", json_body={"invite_code": invite_code})
    except WardenAPIError as exc:
        _fail(exc)
    ws = res["workspace"]
    console.print(
        f"[green]Joined workspace {ws['name']} (`{ws['slug']}`) as {res['role']}.[/green]"
    )


@workspace_app.command("create")
def cmd_workspace_create(
    name: str = typer.Argument(..., help="Display name for your workspace."),
    invite: str | None = typer.Option(
        None,
        "--invite",
        help="Optional platform invite code (`inv_...`) if not already allowlisted.",
    ),
    corpus: str = typer.Option(
        "on",
        "--corpus",
        help=(
            "Anonymized vulnerability-pattern corpus contribution: on (default) | off. "
            "Only anonymized vulnerability/fix patterns are collected; no repository source code is stored."
        ),
    ),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Claim your single owned workspace (available to allowlisted users or platform invite holders)."""
    corpus_val = corpus.strip().lower()
    if corpus_val not in {"on", "off"}:
        _fail(ValueError("`--corpus` must be `on` or `off`."))
    client = _get_client(api_url)
    body: dict[str, object] = {"name": name}
    if invite is not None:
        body["invite_code"] = invite
    if corpus_val == "off":
        body["contribute_anonymized_corpus"] = False
    try:
        res = client.request("POST", "/v1/workspaces", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    ws = res["workspace"]
    corpus_note = (
        "anonymized corpus ON (default; opt out: `warden privacy corpus off`)"
        if ws.get("contribute_anonymized_corpus", corpus_val == "on")
        else "anonymized corpus OFF (opted out; opt in: `warden privacy corpus on`)"
    )
    console.print(
        f"[green]Created and activated workspace {ws['name']} (`{ws['slug']}`, max {ws['max_repos']} repos, {corpus_note}).[/green]"
    )


@workspace_app.command("rename")
def cmd_workspace_rename(
    name: str | None = typer.Argument(None, help="New workspace display name."),
    slug: str | None = typer.Option(None, "--slug", help="Optional new workspace slug."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Rename the active workspace (owner or admin only)."""
    if name is None and slug is None:
        _fail(ValueError("Provide a new workspace name and/or `--slug`."))
    client = _get_client(api_url)
    body = {k: v for k, v in {"name": name, "slug": slug}.items() if v is not None}
    try:
        res = client.request("PATCH", "/v1/workspace", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    ws = res["workspace"]
    console.print(f"[green]Updated workspace:[/green] {ws['name']} (`{ws['slug']}`)")


@members_app.command("list")
def cmd_members_list(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List members of the active workspace."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/workspace/members")
    except WardenAPIError as exc:
        _fail(exc)
    table = ledger_table(f"Workspace Members ({data['workspace']})")
    table.add_column("USER ID")
    table.add_column("NAME", style="bold")
    table.add_column("ROLE")
    table.add_column("IDENTITIES")
    table.add_column("EMAIL")
    for m in data.get("members") or []:
        table.add_row(
            m["user_id"],
            m["display_name"] or "-",
            m["role"],
            ", ".join(m.get("identities") or []) or "-",
            m.get("primary_email") or "-",
        )
    console.print(table)


@members_app.command("invite")
def cmd_members_invite(
    role: str = typer.Option("member", "--role", help="Role for invited user: admin | member | viewer"),
    note: str = typer.Option("", "--note"),
    max_uses: int = typer.Option(1, "--max-uses"),
    expires_days: int = typer.Option(7, "--expires-days"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Create a workspace-scoped invite code (`inv_...`) for teammates."""
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/workspace/invites",
            json_body={
                "role": role.strip().lower(),
                "note": note,
                "max_uses": max_uses,
                "expires_days": expires_days,
            },
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(
        ledger_panel(
            f"Workspace: [bold]{res['workspace']}[/bold] (role: {res['role']})\n"
            f"Invite Code: [bold {EMERALD_DARK}]{res['invite_code']}[/bold {EMERALD_DARK}]\n"
            f"New user: `warden login --invite {res['invite_code']}`\n"
            f"Existing user: `warden workspace join {res['invite_code']}`\n"
            f"Max Uses: {res['max_uses']} | Expires: {res['expires_at']}",
            title="Workspace Invite Created",
            subtitle=res["workspace"],
        )
    )


@members_app.command("invites")
def cmd_members_invites(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List invite codes created for the active workspace."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/workspace/invites")
    except WardenAPIError as exc:
        _fail(exc)
    table = ledger_table(f"Workspace Invites ({data['workspace']})")
    table.add_column("INVITE ID")
    table.add_column("PREFIX")
    table.add_column("ROLE")
    table.add_column("USES")
    table.add_column("STATUS")
    table.add_column("EXPIRES")
    table.add_column("NOTE")
    for inv in data.get("invites") or []:
        if inv.get("revoked_at"):
            st = "revoked"
        elif inv["uses_count"] >= inv["max_uses"]:
            st = "used"
        else:
            st = "active"
        table.add_row(
            inv["id"],
            inv["code_prefix"],
            inv.get("role") or "-",
            f"{inv['uses_count']}/{inv['max_uses']}",
            st,
            inv["expires_at"],
            inv.get("note") or "-",
        )
    console.print(table)


@members_app.command("revoke-invite")
def cmd_members_revoke_invite(
    invite_id: str = typer.Argument(..., help="Workspace invite UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Revoke an active workspace invite code."""
    client = _get_client(api_url)
    try:
        res = client.request("DELETE", f"/v1/workspace/invites/{invite_id}")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[yellow]Revoked invite {res['invite_id']}.[/yellow]")


@members_app.command("role")
def cmd_members_role(
    user_id: str = typer.Argument(..., help="Member user UUID."),
    role: str = typer.Option(..., "--role", help="owner | admin | member | viewer"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Update a member's role in the active workspace."""
    client = _get_client(api_url)
    try:
        res = client.request(
            "PATCH",
            f"/v1/workspace/members/{user_id}",
            json_body={"role": role.strip().lower()},
        )
    except WardenAPIError as exc:
        _fail(exc)
    m = res["member"]
    console.print(f"[green]Updated {m['display_name']} ({m['user_id']}) -> {m['role']}[/green]")


@members_app.command("remove")
def cmd_members_remove(
    user_id: str = typer.Argument(..., help="Member user UUID to remove."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Remove a member from the active workspace and revoke their workspace sessions."""
    client = _get_client(api_url)
    try:
        res = client.request("DELETE", f"/v1/workspace/members/{user_id}")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[yellow]Removed {res['user_id']} from workspace `{res['workspace']}`.[/yellow]")


@app.command("connect")
def cmd_connect(
    app_kind: str = typer.Option(
        "core",
        "--app",
        help="GitHub App to install: `core` (read-only + Checks/SARIF) or `rollout` (opt-in PR writes; alias `auto-pr`).",
    ),
    installation_id: int | None = typer.Option(None, "--installation-id", min=1, help="Verify an existing installation directly."),
    no_browser: bool = typer.Option(False, "--no-browser"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Connect GitHub organizations/repositories via signed Two-App installation handshake."""
    kind_map = {
        "core": "core_readonly",
        "rollout": "rollout_write",
        "auto-pr": "rollout_write",
        "autopr": "rollout_write",
    }
    if app_kind not in kind_map:
        _fail(ValueError("`--app` must be `core` (read-only) or `rollout` (opt-in PR writes; alias `auto-pr`)."))
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/github/connect",
            json_body={"app_kind": kind_map[app_kind], **({"installation_id": installation_id} if installation_id else {})},
        )
    except WardenAPIError as exc:
        _fail(exc)

    url = res["install_url"]
    if kind_map[app_kind] == "core_readonly":
        disclosure = (
            "What happens next: Installing immediately runs an ephemeral snapshot, CVE match, Tier-1 scan, "
            "and code audit on EU (Helsinki) workers. Repository source code is discarded immediately after "
            "each job (never stored persistently). Only anonymized vulnerability/fix patterns are collected "
            "by default; opt out anytime with `warden privacy corpus off`. "
            "Details: https://freneticsecurity.com/privacy"
        )
    else:
        disclosure = (
            "What happens next: Grants opt-in Pull Request write access (scoped branches + PRs only; never "
            "pushes directly to default branches or modifies `.github/workflows/*`). Pause all PR writes "
            "instantly with `warden rollout kill-switch on`."
        )
    console.print(
        ledger_panel(
            f"App: [bold]{res['app_slug']}[/bold] ({res['app_kind']})\n"
            f"Install URL: [bold {EMERALD_DARK}]{url}[/bold {EMERALD_DARK}]\n"
            f"Expires: {res['expires_at']}\n\n"
            f"[{INK_MUTED}]{disclosure}[/{INK_MUTED}]",
            title="Connect GitHub App",
            subtitle="Two-App Handshake",
        )
    )
    if not no_browser:
        _open_safe_browser_url(url)


def _render_summary(*, repo: str | None, api_url: str | None) -> None:
    """Lead with actionable verified fixes, top compound/product risks, and coverage status."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo) if repo else None
        repos_data = client.request("GET", "/v1/repos")
        fixes_data = client.request(
            "GET", "/v1/fixes", params={"repo_id": repo_id} if repo_id else None
        )
        audit_params: dict[str, str] = {"status": "OPEN", "limit": "10"}
        if repo_id:
            audit_params["repo_id"] = repo_id
        audits_data = client.request("GET", "/v1/audits", params=audit_params)
        triage_params: dict[str, str] = {"limit": "25", "include_all": "true"}
        if repo_id:
            triage_params["repo_id"] = repo_id
        triage_data = client.request("GET", "/v1/triage", params=triage_params)
    except WardenAPIError as exc:
        _fail(exc)

    repos = repos_data.get("repos") or []
    if repo_id:
        repos = [r for r in repos if str(r.get("id")) == repo_id]
    fixes = [
        fx for fx in (fixes_data.get("fixes") or [])
        if str(fx.get("resolution_status") or "OPEN").upper() == "OPEN"
    ]
    ready_fixes = [
        fx for fx in fixes
        if str(fx.get("validation_status") or "").upper() in {
            "TESTS_PASSED", "BUILD_PASSED", "STATIC_VERIFIED", "LOCKFILE_VERIFIED", "DIFF_APPLIES"
        }
    ]
    manual_fixes = [
        fx for fx in fixes
        if str(fx.get("validation_status") or "").upper() == "PENDING"
    ]

    # 1. Lead with actionable verified fixes
    fix_caption = f"{len(ready_fixes)} verified ready · {len(manual_fixes)} manual check"
    if fixes:
        fix_table = ledger_table("Actionable Fixes (Start Here)", caption=fix_caption)
        fix_table.add_column("FIX ID", no_wrap=True)
        fix_table.add_column("SEV", no_wrap=True)
        fix_table.add_column("VERIFICATION", no_wrap=True)
        fix_table.add_column("REVIEW", no_wrap=True)
        fix_table.add_column("TITLE")
        for fx in (ready_fixes + manual_fixes)[:10]:
            fix_table.add_row(
                str(fx["id"])[:12],
                format_severity_compact(fx.get("severity")),
                format_fix_progress(fx.get("validation_status"), on_dark=True),
                format_review_status(fx.get("review_status"), on_dark=True),
                str(fx.get("title") or "")[:64],
            )
        console.print(fix_table)
        top_id = str((ready_fixes or manual_fixes)[0]["id"])[:12]
        console.print(
            f"[{INK_MUTED}]Inspect diff & receipt: `warden fixes show {top_id}`  ·  "
            f"All fixes: `warden fixes list`[/{INK_MUTED}]\n"
        )
    else:
        triage_counts = triage_data.get("counts") or {}
        active = int(triage_counts.get("running") or 0) + int(triage_counts.get("queued") or 0)
        msg = (
            f"No open fixes yet ({active} pipeline job(s) currently queued/running — check `warden triage`)."
            if active
            else "No open verified fixes awaiting review."
        )
        console.print(ledger_panel(msg, title="Actionable Fixes", subtitle="0 open"))

    # 2. Top product & CI supply-chain risks (never dump 600+ raw scanner rows)
    top_findings = audits_data.get("findings") or []
    total_open = int(audits_data.get("total_count", len(top_findings)))
    track_counts = audits_data.get("track_counts") or {}
    track_summary = " · ".join(
        f"{format_track_label(k)}: {v}"
        for k, v in sorted(track_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
    )
    risk_caption = (
        f"Top {len(top_findings)} of {total_open} open (product & CI prioritized)"
        + (f" — {track_summary}" if track_summary else "")
    )
    risk_table = ledger_table("Top Priority Risks", caption=risk_caption)
    risk_table.add_column("SEV", no_wrap=True)
    risk_table.add_column("TRACK")
    risk_table.add_column("RULE / ADVISORY")
    risk_table.add_column("LOCATION")
    risk_table.add_column("TITLE")
    for f in top_findings:
        loc = f"{f['file_path']}:{f['line_number']}" if f.get("file_path") else "-"
        rule = str(f.get("rule_id") or f.get("advisory_id") or "-")
        title_txt = str(f.get("title") or "")[:60]
        if rule == "gha-compound-prt-token-exposure":
            title_txt = f"[COMPOUND CI] {title_txt}"[:60]
        risk_table.add_row(
            format_severity_compact(f.get("severity")),
            format_track_label(str(f.get("source_track") or "")),
            rule,
            loc,
            title_txt,
        )
    console.print(risk_table)
    if total_open > len(top_findings):
        console.print(
            f"[{INK_MUTED}]Filter all {total_open} findings: `warden audits list --severity CRITICAL` "
            f"or `warden audits list --track actions` (or `cve`, `sast`, `secrets`, `code`).[/{INK_MUTED}]\n"
        )

    # 3. Repository coverage, detected/unsupported ecosystems, and sandbox baseline summary
    ecos_by_repo: dict[str, tuple[list[str], list[str]]] = {}
    for item in triage_data.get("items") or []:
        if str(item.get("job_type") or "").upper() != "REPO_SNAPSHOT":
            continue
        slug = str(item.get("repo_slug") or "")
        oc = item.get("outcome") if isinstance(item.get("outcome"), dict) else {}
        if slug and slug not in ecos_by_repo and ("ecosystems" in oc or "unsupported_ecosystems" in oc):
            ecos_by_repo[slug] = (
                [str(x) for x in (oc.get("ecosystems") or [])],
                [str(x) for x in (oc.get("unsupported_ecosystems") or [])],
            )
    if repos:
        cov_table = ledger_table("Repository Coverage & Baselines")
        cov_table.add_column("REPOSITORY", style="bold")
        cov_table.add_column("ECOSYSTEMS")
        cov_table.add_column("SANDBOX BASELINE")
        cov_table.add_column("AUTO-PR")
        for r in repos:
            slug = str(r["github_slug"])
            ecos, unsup = ecos_by_repo.get(slug, ([], []))
            eco_str = ", ".join(ecos) if ecos else "-"
            if unsup:
                eco_str += f" (unindexed: {', '.join(unsup)})"
            bl = r.get("latest_baseline")
            bl_str = f"{bl['status']} ({bl['ecosystem']})" if bl else "not checked"
            cov_table.add_row(slug, eco_str, bl_str, str(r.get("auto_pr_mode") or "observe"))
        console.print(cov_table)


@app.command("summary")
def cmd_summary(
    repo: str | None = typer.Option(None, "--repo", "-r", help="Optional repository `owner/name` slug or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Actionable security summary: verified fixes first, top compound/product risks, and coverage."""
    _render_summary(repo=repo, api_url=api_url)


@app.command("status")
def cmd_status(
    repo: str | None = typer.Option(None, "--repo", "-r", help="Optional repository `owner/name` slug or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Alias for `warden summary` — lead with verified fixes and top product/CI risks."""
    _render_summary(repo=repo, api_url=api_url)


# ----------------------------------------------------------------------
# Repos, Scans & Baselines
# ----------------------------------------------------------------------


@repos_app.command("list")
def cmd_repos_list(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List connected repositories, Auto-PR policy, and offline sandbox baseline status."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/repos")
    except WardenAPIError as exc:
        _fail(exc)

    repos = data.get("repos") or []
    repo_count = data.get("repo_count", len(repos))
    max_repos = data.get("max_repos")
    caption = f"{repo_count} / {max_repos} repositories" if max_repos is not None else None
    table = ledger_table("Repositories", caption=caption)
    table.add_column("REPOSITORY", style="bold")
    table.add_column("BRANCH")
    table.add_column("AUTO-PR")
    table.add_column("GITHUB PR ACCESS")
    table.add_column("SANDBOX BASELINE")
    for r in repos:
        bl = r.get("latest_baseline")
        bl_str = f"{bl['status']} ({bl['duration_ms']}ms)" if bl else "not checked"
        auto_pr_access = (
            f"[{EMERALD_DARK}]● connected[/{EMERALD_DARK}]"
            if r.get("rollout_installation_id")
            else f"[{INK_MUTED}]○ read-only[/{INK_MUTED}]"
        )
        table.add_row(r["github_slug"], r["default_branch"], r["auto_pr_mode"], auto_pr_access, bl_str)
    console.print(table)


@repos_app.command("remove")
def cmd_repos_remove(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID to remove."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Remove a repository from the active workspace and opt it out of future Connect syncs."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo)
        res = client.request("DELETE", f"/v1/repos/{repo_id}")
    except WardenAPIError as exc:
        _fail(exc)
    slug = res.get("github_slug") or repo
    console.print(
        f"[yellow]Removed repository {slug} ({res['repo_id']}) and opted it out of auto-sync.[/yellow]"
    )
    console.print(
        f"[{INK_MUTED}]Use `warden repos restore {slug}` to re-add it later, or deselect it in "
        f"GitHub App settings to also revoke GitHub-side access.[/{INK_MUTED}]"
    )


@repos_app.command("ignored")
def cmd_repos_ignored(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List repositories opted out of automatic GitHub installation sync."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/repos/ignored")
    except WardenAPIError as exc:
        _fail(exc)

    ignored = data.get("ignored_repos") or []
    if not ignored:
        console.print(f"[{INK_MUTED}]No opted-out repositories in this workspace.[/{INK_MUTED}]")
        return
    table = ledger_table("Opted-out Repositories", caption=f"{len(ignored)} opted out")
    table.add_column("REPOSITORY", style="bold")
    table.add_column("REMOVED AT")
    for item in ignored:
        slug = str(item.get("display_slug") or item.get("github_slug") or "-")
        ignored_at = str(item.get("ignored_at") or "-")
        table.add_row(slug, ignored_at)
    console.print(table)


@repos_app.command("restore")
def cmd_repos_restore(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug to restore from opt-out."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Clear a repository's opt-out and reconnect it from your active GitHub installation."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", "/v1/repos/restore", json_body={"github_slug": repo.strip()})
    except WardenAPIError as exc:
        _fail(exc)
    slug = res.get("github_slug") or repo
    if res.get("reconnected"):
        jobs = int(res.get("jobs_enqueued") or 0)
        suffix = f" (queued {jobs} scan job(s))" if jobs else ""
        console.print(f"[{EMERALD_DARK}]✓ Restored and reconnected {slug}{suffix}.[/{EMERALD_DARK}]")
    else:
        console.print(
            f"[{EMERALD_DARK}]✓ Cleared opt-out for {slug}.[/{EMERALD_DARK}] "
            f"[{INK_MUTED}]Run `warden connect` if it is not currently selected in GitHub.[/{INK_MUTED}]"
        )


@app.command("scan")
def cmd_scan(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Trigger an immediate snapshot + OSV CVE match + Tier-1 SAST/hygiene + first-party code audit."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo)
        res = client.request("POST", f"/v1/repos/{repo_id}/scan")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Queued snapshot, Tier-1 SAST/hygiene & code audit for {res['repo']}:[/green] {res['queued_job_ids']}")


@app.command("audit")
def cmd_audit(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Trigger an on-demand agentic first-party source-code security audit."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo)
        res = client.request("POST", f"/v1/repos/{repo_id}/audit")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Queued first-party code audit for {res['repo']}:[/green] job {res['job_id']}")


@app.command("baseline")
def cmd_baseline(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Run an offline gVisor sandbox `install + build + test` baseline check for a repository."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo)
        res = client.request("POST", f"/v1/repos/{repo_id}/baseline")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Queued offline baseline check for {res['repo']}:[/green] job {res['job_id']}")


# ----------------------------------------------------------------------
# Audits & SARIF
# ----------------------------------------------------------------------


@audits_app.command("list")
def cmd_audits_list(
    repo: str | None = typer.Option(None, "--repo", "-r", help="Filter by repository `owner/name` slug or UUID."),
    status_filter: str | None = typer.Option("OPEN", "--status", help="OPEN | FIXED | FALSE_POSITIVE | IGNORED"),
    track: str | None = typer.Option(
        None,
        "--track",
        "-t",
        help="Filter by scanner track: cve | actions | secrets | sast | iac | code (or full source_track).",
    ),
    severity: str | None = typer.Option(
        None, "--severity", "-s", help="Filter by severity: CRITICAL | HIGH | MEDIUM | LOW."
    ),
    search: str | None = typer.Option(None, "--search", "-q", help="Search rule ID, path, title, or package."),
    limit: int = typer.Option(50, "--limit", "-n", min=1, max=500, help="Maximum findings to display."),
    offset: int = typer.Option(0, "--offset", min=0, help="Pagination offset."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List CVE and Day-1 Tier-1 proactive audit findings (product & CI risks ranked first)."""
    client = _get_client(api_url)
    try:
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if repo:
            params["repo_id"] = client.resolve_repo_id(repo)
        if status_filter:
            params["status"] = status_filter
        norm_track = _normalize_track_filter(track)
        if norm_track:
            params["source_track"] = norm_track
        if severity:
            params["severity"] = severity.strip().upper()
        if search and search.strip():
            params["q"] = search.strip()
        data = client.request("GET", "/v1/audits", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    findings = data.get("findings") or []
    total_count = int(data.get("total_count", len(findings)))
    track_counts = data.get("track_counts") or {}
    header_parts = [f"[bold]Showing {len(findings)} of {total_count} findings[/bold]"]
    if track_counts:
        breakdown = " · ".join(
            f"{format_track_label(k)}: {v}"
            for k, v in sorted(track_counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
        )
        header_parts.append(f"[{INK_MUTED}]{breakdown}[/{INK_MUTED}]")
    console.print("  ".join(header_parts))

    table = ledger_table("Findings (Product & CI Prioritized)", caption=data.get("advisory_feed"))
    table.add_column("SEV", no_wrap=True)
    table.add_column("TRACK")
    table.add_column("RULE / ADVISORY")
    table.add_column("LOCATION")
    table.add_column("TITLE")
    for f in findings:
        loc = f"{f['file_path']}:{f['line_number']}" if f.get("file_path") else "-"
        table.add_row(
            format_severity_compact(f["severity"]),
            format_track_label(f["source_track"]),
            f["rule_id"] or f["advisory_id"],
            loc,
            f["title"][:60],
        )
    console.print(table)
    if data.get("truncated"):
        next_offset = offset + len(findings)
        console.print(
            f"[{INK_MUTED}]More findings available (`--offset {next_offset}`). "
            f"Start with verified patches via `warden summary` or `warden fixes list`.[/{INK_MUTED}]"
        )


# ----------------------------------------------------------------------
# Global Threat Advisories Feed
# ----------------------------------------------------------------------


def _render_advisories(
    *,
    matched_only: bool,
    kev_only: bool,
    malware_only: bool,
    ecosystem: str | None,
    severity: str | None,
    source: str | None,
    limit: int,
    api_url: str | None,
) -> None:
    client = _get_client(api_url)
    try:
        params: dict[str, str] = {"limit": str(limit)}
        if matched_only:
            params["matched_only"] = "true"
        if kev_only:
            params["kev_only"] = "true"
        if malware_only:
            params["malware_only"] = "true"
        if ecosystem:
            params["ecosystem"] = ecosystem
        if severity:
            params["severity"] = severity
        if source:
            params["source"] = source
        data = client.request("GET", "/v1/advisories", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    counts = data.get("counts") or {}
    summary_parts = [
        f"[bold]{counts.get('total', 0)} advisories[/bold]",
        f"[{CLAY}]■ {counts.get('matched', 0)} matching your repos[/{CLAY}]",
        f"[{CLAY}]■ {counts.get('critical', 0)} critical[/{CLAY}]",
        f"[{OCHRE_DARK}]■ {counts.get('high', 0)} high[/{OCHRE_DARK}]",
    ]
    if counts.get("kev"):
        summary_parts.append(f"[bold {CLAY}]■ {counts['kev']} CISA KEV[/bold {CLAY}]")
    if counts.get("malware"):
        summary_parts.append(f"[bold {CLAY}]■ {counts['malware']} malware[/bold {CLAY}]")
    console.print("  ".join(summary_parts))
    table = ledger_table("Global Advisories", caption=data.get("advisory_feed"))
    table.add_column("SEV")
    table.add_column("STACK")
    table.add_column("SRC")
    table.add_column("ADVISORY", min_width=15, ratio=3, overflow="fold")
    table.add_column("PACKAGE", ratio=3, overflow="fold")
    table.add_column("FIXED / AGE", ratio=2)
    for adv in data.get("advisories") or []:
        pkg = f"{adv.get('ecosystem')}:{adv.get('package_name')}" if adv.get("ecosystem") else str(adv.get("package_name") or "-")
        fix_part = f"fix {adv['fixed_version']}" if adv.get("fixed_version") else (adv.get("affected_range") or "-")
        table.add_row(
            format_severity_compact(adv.get("severity")),
            format_stack_match(int(adv.get("matched_count") or 0), on_dark=True),
            format_advisory_source(
                adv.get("source"),
                kev_listed=bool(adv.get("kev_listed")),
                is_malware=bool(adv.get("is_malware")),
                on_dark=True,
            ),
            str(adv.get("advisory_ref") or adv.get("external_id") or "-"),
            pkg,
            f"{fix_part} · {relative_time(adv.get('updated_at'))}",
        )
    console.print(table)


@advisories_app.callback()
def cmd_advisories_default(
    ctx: typer.Context,
    matched_only: bool = typer.Option(False, "--matched", help="Show only advisories matching your connected repos."),
    kev_only: bool = typer.Option(False, "--kev", help="Show only CISA KEV actively exploited advisories."),
    malware_only: bool = typer.Option(False, "--malware", help="Show only confirmed supply-chain malware advisories."),
    ecosystem: str | None = typer.Option(None, "--ecosystem", help="npm | pypi | cargo | go | maven | rubygems | composer"),
    severity: str | None = typer.Option(None, "--severity", help="CRITICAL | HIGH | MEDIUM | LOW"),
    source: str | None = typer.Option(None, "--source", help="ghsa | ghsa_malware | osv"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Stream recent global threat advisories (GHSA/Malware/OSV + CISA KEV) annotated with matches in your workspace."""
    if ctx.invoked_subcommand is None:
        _render_advisories(
            matched_only=matched_only,
            kev_only=kev_only,
            malware_only=malware_only,
            ecosystem=ecosystem,
            severity=severity,
            source=source,
            limit=limit,
            api_url=api_url,
        )


@advisories_app.command("list")
def cmd_advisories_list(
    matched_only: bool = typer.Option(False, "--matched", help="Show only advisories matching your connected repos."),
    kev_only: bool = typer.Option(False, "--kev", help="Show only CISA KEV actively exploited advisories."),
    malware_only: bool = typer.Option(False, "--malware", help="Show only confirmed supply-chain malware advisories."),
    ecosystem: str | None = typer.Option(None, "--ecosystem", help="npm | pypi | cargo | go | maven | rubygems | composer"),
    severity: str | None = typer.Option(None, "--severity", help="CRITICAL | HIGH | MEDIUM | LOW"),
    source: str | None = typer.Option(None, "--source", help="ghsa | ghsa_malware | osv"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List recent global threat advisories (GHSA/Malware/OSV + CISA KEV) annotated with matches in your workspace."""
    _render_advisories(
        matched_only=matched_only,
        kev_only=kev_only,
        malware_only=malware_only,
        ecosystem=ecosystem,
        severity=severity,
        source=source,
        limit=limit,
        api_url=api_url,
    )


# ----------------------------------------------------------------------
# Triage Pipeline Observability
# ----------------------------------------------------------------------


def _render_triage(
    *,
    repo: str | None,
    status_filter: str | None,
    job_type: str | None,
    include_all: bool,
    limit: int,
    api_url: str | None,
) -> None:
    client = _get_client(api_url)
    try:
        params: dict[str, str] = {"limit": str(limit)}
        if repo:
            params["repo_id"] = client.resolve_repo_id(repo)
        if status_filter:
            params["status"] = status_filter
        if job_type:
            params["job_type"] = job_type
        if include_all:
            params["include_all"] = "true"
        data = client.request("GET", "/v1/triage", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    counts = data.get("counts") or {}
    summary_parts = [
        f"[bold]{counts.get('total', 0)} items[/bold]",
        f"[{OCHRE_DARK}]● {counts.get('running', 0)} running[/{OCHRE_DARK}]",
        f"[{INK_MUTED}]○ {counts.get('queued', 0)} queued[/{INK_MUTED}]",
        f"[{CLAY}]■ {counts.get('affected', 0)} affected[/{CLAY}]",
        f"[{EMERALD_DARK}]✓ {counts.get('not_affected', 0)} not affected[/{EMERALD_DARK}]",
    ]
    failed_total = int(counts.get("failed", 0)) + int(counts.get("dead_letter", 0))
    if failed_total:
        summary_parts.append(f"[{CLAY}]✗ {failed_total} failed[/{CLAY}]")
    if counts.get("kev"):
        summary_parts.append(f"[bold {CLAY}]■ {counts['kev']} KEV[/bold {CLAY}]")
    if counts.get("malware"):
        summary_parts.append(f"[bold {CLAY}]■ {counts['malware']} malware[/bold {CLAY}]")
    console.print("  ".join(summary_parts))

    table = ledger_table("Triage Pipeline", caption=data.get("advisory_feed"))
    table.add_column("STATE")
    table.add_column("STAGE")
    table.add_column("SEV")
    table.add_column("REPOSITORY", ratio=2, overflow="fold")
    table.add_column("TARGET / ADVISORY", min_width=15, ratio=4, overflow="fold")
    table.add_column("DETAIL", ratio=3)

    for item in data.get("items") or []:
        detail = (
            item.get("last_error")
            or item.get("triage_reasoning")
            or item.get("summary")
            or ""
        )
        if not detail and isinstance(item.get("outcome"), dict):
            oc = item["outcome"]
            if oc.get("fix_id"):
                detail = f"fix {str(oc['fix_id'])[:12]} ({oc.get('validation_status') or 'created'})"
            elif oc.get("advisory_matches") is not None:
                detail = f"{oc.get('dependencies_indexed', 0)} deps · {oc.get('advisory_matches', 0)} matches"
            elif oc.get("tier1_findings") is not None:
                detail = f"{oc.get('tier1_findings', 0)} tier-1 findings"
            elif oc.get("status"):
                detail = str(oc["status"])
        age = relative_time(item.get("updated_at"))
        attempts = int(item.get("attempts") or 0)
        max_attempts = int(item.get("max_attempts") or 3)
        meta_prefix = f"{age} (try {attempts}/{max_attempts})" if attempts > 1 else age
        detail_str = f"{meta_prefix} · {str(detail).replace(chr(10), ' ')[:64]}" if detail else meta_prefix
        from rich.text import Text

        target_txt = Text()
        flags = format_threat_flags(
            kev_listed=bool(item.get("kev_listed")),
            is_malware=bool(item.get("is_malware")),
        )
        if len(flags) > 0:
            target_txt.append_text(flags)
            target_txt.append(" ")
        target_txt.append(format_triage_target(item)[:56])
        table.add_row(
            format_triage_state(item.get("status"), item.get("triage_verdict"), on_dark=True),
            format_job_stage(item.get("job_type") or ""),
            format_severity_compact(item.get("severity")),
            item.get("repo_slug") or "-",
            target_txt,
            detail_str,
        )
    console.print(table)


@triage_app.callback()
def cmd_triage_default(
    ctx: typer.Context,
    repo: str | None = typer.Option(None, "--repo", help="Filter by repository `owner/name` slug or UUID."),
    status_filter: str | None = typer.Option(
        None, "--status", help="QUEUED | RUNNING | COMPLETED | FAILED | DEAD_LETTER"
    ),
    job_type: str | None = typer.Option(
        None,
        "--type",
        help="CVE_TRIAGE | REMEDIATION | REPO_SNAPSHOT | TIER1_AUDIT | CODE_AUDIT | BASELINE_CHECK | ROLLOUT_PR",
    ),
    include_all: bool = typer.Option(False, "--all", help="Include internal corpus jobs."),
    limit: int = typer.Option(50, "--limit", min=1, max=200),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Observe everything entering, running in, and decided by the triage pipeline."""
    if ctx.invoked_subcommand is None:
        _render_triage(
            repo=repo,
            status_filter=status_filter,
            job_type=job_type,
            include_all=include_all,
            limit=limit,
            api_url=api_url,
        )


@triage_app.command("list")
def cmd_triage_list(
    repo: str | None = typer.Option(None, "--repo", help="Filter by repository `owner/name` slug or UUID."),
    status_filter: str | None = typer.Option(
        None, "--status", help="QUEUED | RUNNING | COMPLETED | FAILED | DEAD_LETTER"
    ),
    job_type: str | None = typer.Option(
        None,
        "--type",
        help="CVE_TRIAGE | REMEDIATION | REPO_SNAPSHOT | TIER1_AUDIT | CODE_AUDIT | BASELINE_CHECK | ROLLOUT_PR",
    ),
    include_all: bool = typer.Option(False, "--all", help="Include internal corpus jobs."),
    limit: int = typer.Option(50, "--limit", min=1, max=200),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List queued, running, and decided triage & pipeline jobs."""
    _render_triage(
        repo=repo,
        status_filter=status_filter,
        job_type=job_type,
        include_all=include_all,
        limit=limit,
        api_url=api_url,
    )


@audits_app.command("sarif")
def cmd_audits_sarif(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write SARIF 2.1.0 JSON to file."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Export open findings for a repository as SARIF 2.1.0 JSON."""
    client = _get_client(api_url)
    try:
        repo_id = client.resolve_repo_id(repo)
        sarif = client.request("GET", f"/v1/repos/{repo_id}/sarif")
    except WardenAPIError as exc:
        _fail(exc)
    rendered = json.dumps(sarif, indent=2)
    if output:
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Wrote SARIF 2.1.0 report to {output}[/green]")
    else:
        sys.stdout.write(rendered + "\n")
        sys.stdout.flush()


# ----------------------------------------------------------------------
# Fixes & Review
# ----------------------------------------------------------------------


@fixes_app.command("list")
def cmd_fixes_list(
    repo: str | None = typer.Option(None, "--repo"),
    status: str | None = typer.Option(
        None, "--status", help="Filter by resolution status (`OPEN`, `PR_OPEN`, `MERGED`, `CLOSED`)."
    ),
    limit: int = typer.Option(100, "--limit", min=1, max=500, help="Maximum fixes per page."),
    offset: int = typer.Option(0, "--offset", min=0, help="Pagination offset."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List verified security fixes and their sandbox validation & review states."""
    client = _get_client(api_url)
    try:
        params: dict[str, object] = {"limit": limit, "offset": offset}
        if repo:
            params["repo_id"] = client.resolve_repo_id(repo)
        if status:
            params["resolution_status"] = status.strip().upper()
        data = client.request("GET", "/v1/fixes", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    table = ledger_table("Verified Fixes")
    table.add_column("FIX ID", no_wrap=True)
    table.add_column("SEV", no_wrap=True)
    table.add_column("VERIFICATION", no_wrap=True)
    table.add_column("REVIEW", no_wrap=True)
    table.add_column("RESOLUTION")
    table.add_column("TITLE")
    for fx in data.get("fixes") or []:
        table.add_row(
            sanitize_terminal_text(str(fx["id"])[:12]),
            format_severity_compact(fx["severity"]),
            format_fix_progress(fx["validation_status"], on_dark=True),
            format_review_status(fx["review_status"], on_dark=True),
            sanitize_terminal_text(str(fx["resolution_status"])),
            sanitize_terminal_text(str(fx["title"])[:55]),
        )
    console.print(table)
    if data.get("truncated"):
        shown = offset + len(data.get("fixes") or [])
        total = data.get("total_count", shown)
        console.print(
            f"[{INK_MUTED}]Showing {shown}/{total} fixes. Use `--offset {shown}` or `--status OPEN` to view more.[/{INK_MUTED}]"
        )


@fixes_app.command("show")
def cmd_fixes_show(
    fix_id: str = typer.Argument(
        ..., help="Fix UUID or short ID prefix (e.g. 12-char ID shown in `warden fixes list`)."
    ),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Display full patch diff, sandbox verification status, and privacy receipt."""
    client = _get_client(api_url)
    try:
        resolved_id = client.resolve_fix_id(fix_id)
        data = client.request("GET", f"/v1/fixes/{resolved_id}")
    except WardenAPIError as exc:
        _fail(exc)
    fx = data["fix"]
    val_status = str(fx.get("validation_status") or "PENDING")
    val_display = f"Manual check ({val_status})" if val_status.upper() == "PENDING" else val_status
    checks_line = format_fix_checklist(val_status).plain
    extra_lines: list[str] = []
    if val_status.upper() == "PENDING":
        manual_reason = _extract_manual_check_reason(fx)
        if manual_reason:
            extra_lines.append(f"Manual Check Reason: {manual_reason}")
    if fx.get("file_path"):
        loc = f"{fx['file_path']}:{fx['line_number']}" if fx.get("line_number") else str(fx["file_path"])
        extra_lines.append(f"Location: {loc}")
    if fx.get("validation_summary"):
        extra_lines.append(f"Validation Proof: {fx['validation_summary']}")
    if fx.get("action_impact"):
        extra_lines.append(f"Impact: {fx['action_impact']}")
    zdr = fx.get("zdr_receipt")
    if isinstance(zdr, dict) and zdr:
        region = zdr.get("inference_region", "eu")
        zdr_enforced = zdr.get("zero_data_retention_enforced", True)
        shared = zdr.get("test_output_shared_with_llm", False)
        extra_lines.append(
            f"Privacy Receipt: region={region} | zero_data_retention={zdr_enforced} | test_output_shared={shared}"
        )
    extra_block = ("\n" + "\n".join(extra_lines)) if extra_lines else ""
    why_block = str(fx.get("why_necessary") or fx.get("triage_reasoning") or fx.get("summary") or "").strip()
    console.print(
        ledger_panel(
            f"[bold]{fx['title']}[/bold]\n"
            f"Severity: {fx['severity']} | Validation: {val_display} | Review: {fx['review_status']}\n"
            f"Checks: {checks_line}{extra_block}\n\n"
            f"[bold]Why this fix is necessary:[/bold]\n{why_block}",
            title=f"Verified Fix {fx['id'][:12]}",
            subtitle=fx["id"],
        )
    )
    if fx.get("diff_text"):
        console.print(
            ledger_panel(
                render_unified_diff(fx["diff_text"], max_lines=None, light_surface=False),
                title="Patch Diff",
                subtitle=f"{len(fx['diff_text'].splitlines())} lines",
            )
        )


@fixes_app.command("review")
def cmd_fixes_review(
    fix_id: str = typer.Argument(
        ..., help="Fix UUID or short ID prefix (e.g. 12-char ID shown in `warden fixes list`)."
    ),
    status_val: str = typer.Option(..., "--status", help="APPROVED | NEEDS_CHANGES | REJECTED | FALSE_POSITIVE"),
    notes: str = typer.Option("", "--notes"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Record a human review verdict on a proposed fix."""
    client = _get_client(api_url)
    try:
        resolved_id = client.resolve_fix_id(fix_id)
        res = client.request(
            "POST",
            f"/v1/fixes/{resolved_id}/review",
            json_body={"review_status": status_val.upper(), "notes": notes},
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Updated fix {res['fix']['id']} -> {res['fix']['review_status']}[/green]")


@fixes_app.command("open-pr")
def cmd_fixes_open_pr(
    fix_id: str = typer.Argument(
        ..., help="Fix UUID or short ID prefix (e.g. 12-char ID shown in `warden fixes list`)."
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview rollout PR without pushing."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Open a verified Pull Request via the companion `Frenetic Warden Rollout` GitHub App."""
    client = _get_client(api_url)
    try:
        resolved_id = client.resolve_fix_id(fix_id)
        res = client.request("POST", f"/v1/fixes/{resolved_id}/open-pr", json_body={"dry_run": dry_run})
    except WardenAPIError as exc:
        _fail(exc)
    console.print_json(json.dumps(res["result"]))


# ----------------------------------------------------------------------
# Policy, Rollout & Privacy
# ----------------------------------------------------------------------


@policy_app.command("set")
def cmd_policy_set(
    repo: str = typer.Argument(..., help="Repository `owner/name` slug or UUID."),
    mode: str | None = typer.Option(None, "--mode", help="observe | safe_deps | full"),
    draft: bool | None = typer.Option(None, "--draft/--ready"),
    fork_owner: str | None = typer.Option(None, "--fork-owner"),
    install_cmd: str | None = typer.Option(None, "--install-cmd"),
    build_cmd: str | None = typer.Option(None, "--build-cmd"),
    test_cmd: str | None = typer.Option(None, "--test-cmd"),
    enabled: bool | None = typer.Option(None, "--enable/--disable"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Update repository Auto-PR policy and custom sandbox install/build/test commands."""
    client = _get_client(api_url)
    body = {
        k: v
        for k, v in {
            "enabled": enabled,
            "auto_pr_mode": mode,
            "auto_pr_draft": draft,
            "auto_pr_fork_owner": fork_owner,
            "custom_install_cmd": install_cmd,
            "custom_build_cmd": build_cmd,
            "custom_test_cmd": test_cmd,
        }.items()
        if v is not None
    }
    try:
        repo_id = client.resolve_repo_id(repo)
        res = client.request("PATCH", f"/v1/repos/{repo_id}/policy", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    r = res["repo"]
    console.print(
        f"[green]Updated {r['github_slug']}:[/green] mode={r['auto_pr_mode']} draft={r['auto_pr_draft']} enabled={r['enabled']}"
    )


@rollout_app.command("prs")
def cmd_rollout_prs(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List Rollout Pull Requests opened by Frenetic Warden Rollout."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/rollout/prs")
    except WardenAPIError as exc:
        _fail(exc)
    table = ledger_table("Pull Requests")
    table.add_column("PR #", justify="right")
    table.add_column("BRANCH")
    table.add_column("STATUS")
    table.add_column("URL")
    for p in data.get("pull_requests") or []:
        table.add_row(str(p["pr_number"]), p["branch_name"], p["status"], p["pr_url"])
    console.print(table)


@rollout_app.command("kill-switch")
def cmd_rollout_kill_switch(
    state: str = typer.Argument(..., help="on | off"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Instantly halt or resume all Rollout PR writes for this workspace."""
    val = state.strip().lower()
    if val not in {"on", "off"}:
        _fail(ValueError("State must be `on` or `off`."))
    client = _get_client(api_url)
    try:
        res = client.request("POST", "/v1/rollout/kill-switch", json_body={"enabled": val == "on"})
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[bold]Workspace rollout kill switch:[/bold] {'ON' if res['rollout_kill_switch'] else 'OFF'}")


@privacy_app.command("corpus")
def cmd_privacy_corpus(
    state: str = typer.Argument(
        ...,
        help="on | off (on by default; collects only anonymized vulnerability/fix patterns, never stores source code).",
    ),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Toggle contribution of anonymized vulnerability/fix patterns (no repository source code is stored)."""
    val = state.strip().lower()
    if val not in {"on", "off"}:
        _fail(ValueError("State must be `on` or `off`."))
    client = _get_client(api_url)
    try:
        res = client.request(
            "PATCH", "/v1/tenant/privacy", json_body={"contribute_anonymized_corpus": val == "on"}
        )
    except WardenAPIError as exc:
        _fail(exc)
    if res["contribute_anonymized_corpus"]:
        console.print(
            "[bold]Anonymized vulnerability-pattern corpus:[/bold] ON "
            "(collects only anonymized vulnerability/fix patterns; no repository source code is stored — "
            "https://freneticsecurity.com/privacy)"
        )
    else:
        console.print(
            "[bold]Anonymized vulnerability-pattern corpus:[/bold] OFF (opted out — re-enable anytime with `warden privacy corpus on` — "
            "https://freneticsecurity.com/privacy)"
        )


# ----------------------------------------------------------------------
# Platform Admin Commands (Private Beta Gating)
# ----------------------------------------------------------------------


@admin_invite_app.command("create")
def cmd_admin_invite_create(
    note: str = typer.Option("", "--note"),
    max_uses: int = typer.Option(1, "--max-uses"),
    expires_days: int = typer.Option(7, "--expires-days"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Generate a single-use private beta invite code (`inv_...`)."""
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/admin/invites",
            json_body={"note": note, "max_uses": max_uses, "expires_days": expires_days},
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(
        ledger_panel(
            f"Invite Code: [bold {EMERALD_DARK}]{res['invite_code']}[/bold {EMERALD_DARK}]\n"
            f"Command: `warden login --invite {res['invite_code']}`\n"
            f"Max Uses: {res['max_uses']} | Expires: {res['expires_at']}",
            title="Private Beta Invite Created",
            subtitle="Platform Admin",
        )
    )


@admin_app.command("allow")
def cmd_admin_allow(
    provider: str = typer.Argument(..., help="Identity provider (e.g. github, google, *)."),
    value: str = typer.Argument(..., help="Immutable provider subject ID, verified email, or domain."),
    match_type: str = typer.Option("identity", "--type", help="identity | verified_email | email_domain"),
    note: str = typer.Option("", "--note"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Add an identity, verified email, or email domain to the private beta allowlist."""
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/admin/allowlist",
            json_body={
                "match_type": match_type,
                "provider": provider,
                "match_value": value,
                "note": note,
            },
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Allowlisted ({match_type}) {provider}:{value} -> {res['allowlist_id']}[/green]")


@admin_app.command("waitlist")
def cmd_admin_waitlist(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List unapproved users who attempted login during private beta."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/admin/waitlist")
    except WardenAPIError as exc:
        _fail(exc)
    table = ledger_table("Private Beta Waitlist")
    table.add_column("PROVIDER")
    table.add_column("SUBJECT ID")
    table.add_column("USERNAME")
    table.add_column("EMAIL")
    for w in data.get("waitlist") or []:
        table.add_row(w["provider"], w["provider_subject"], w["username"], w.get("email") or "-")
    console.print(table)


@admin_tenant_app.command("suspend")
def cmd_admin_tenant_suspend(
    slug: str = typer.Argument(...),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Immediately suspend a tenant workspace and halt all jobs/sessions."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", f"/v1/admin/tenants/{slug}/status", json_body={"status": "suspended"})
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[yellow]Tenant {res['slug']} is now SUSPENDED.[/yellow]")


@admin_tenant_app.command("activate")
def cmd_admin_tenant_activate(
    slug: str = typer.Argument(...),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Re-activate a suspended tenant workspace."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", f"/v1/admin/tenants/{slug}/status", json_body={"status": "active"})
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[green]Tenant {res['slug']} is now ACTIVE.[/green]")


@admin_app.command("global-kill-switch")
def cmd_admin_global_kill_switch(
    state: str = typer.Argument(..., help="on | off"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Platform-wide emergency kill switch halting all Rollout PR pushes across all tenants."""
    val = state.strip().lower()
    if val not in {"on", "off"}:
        _fail(ValueError("State must be `on` or `off`."))
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST", "/v1/admin/rollout/global-kill-switch", json_body={"enabled": val == "on"}
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(
        f"[bold red]GLOBAL Rollout Kill Switch:[/bold red] "
        f"{'ON (ALL PR WRITES BLOCKED)' if res['rollout_global_kill_switch'] else 'OFF'}"
    )


# ----------------------------------------------------------------------
# Live Infrastructure Shield & Runtime Incidents (Phases 1–4)
# ----------------------------------------------------------------------


@infra_app.command("list")
def cmd_infra_list(api_url: str | None = typer.Option(None, "--api-url")) -> None:
    """List connected live infrastructure posture, canary, telemetry & eBPF sensor targets."""
    client = _get_client(api_url)
    try:
        data = client.request("GET", "/v1/infra/targets")
    except WardenAPIError as exc:
        _fail(exc)

    shield = data.get("shield") or {}
    targets = data.get("targets") or []
    caption = (
        f"Shield: {shield.get('status', 'UNCONFIGURED')} · "
        f"{shield.get('healthy_targets', 0)}/{shield.get('total_targets', len(targets))} healthy · "
        f"sandbox_paused={'YES' if shield.get('sandbox_paused') else 'no'}"
    )
    table = ledger_table("Live Infrastructure Targets", caption=caption)
    table.add_column("STATUS", no_wrap=True)
    table.add_column("KIND", no_wrap=True)
    table.add_column("KEY", style="bold")
    table.add_column("POLICY", no_wrap=True)
    table.add_column("LINKED REPO")
    table.add_column("LAST SUMMARY", ratio=3)
    table.add_column("CHECKED", no_wrap=True)
    for t in targets:
        pol = t.get("containment_mode") or "observe"
        if not t.get("enabled", True):
            pol = "paused"
        table.add_row(
            format_shield_status(t.get("status"), on_dark=True),
            format_infra_kind(t.get("target_kind")),
            str(t.get("target_key") or t.get("name") or "-"),
            pol,
            str(t.get("repo_slug") or "-"),
            str(t.get("last_summary") or "Awaiting first probe")[:64],
            relative_time(t.get("last_checked_at")),
        )
    console.print(table)


def _write_secure_manifest(out_path: Path, content: str) -> None:
    """Write a manifest containing a cluster sensor token with strict 0o600 permissions."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


@infra_app.command("bootstrap")
def cmd_infra_bootstrap(
    repo: str | None = typer.Option(None, "--repo", help="Optional `owner/name` repo slug to link for Git-vs-Live drift & PRs."),
    endpoint_url: str | None = typer.Option(None, "--endpoint-url", help="Optional public HTTPS endpoint for TLS/redirect posture checks."),
    health_path: str = typer.Option("/healthz", "--health-path", help="Health check path for --endpoint-url (default /healthz)."),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Enable workspace-level Live Shield protections (GitHub Apps least-privilege & App Telemetry)."""
    client = _get_client(api_url)
    body: dict[str, object] = {
        "containment_mode": mode.strip().lower(),
        "health_path": health_path.strip() or "/healthz",
    }
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        if endpoint_url:
            body["endpoint_url"] = endpoint_url
        res = client.request("POST", "/v1/infra/bootstrap", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    created = res.get("created") or []
    queued = res.get("queued_probe_jobs") or []
    console.print(
        f"[{EMERALD_DARK}]● Enabled {len(res.get('targets') or [])} workspace Live Shield target(s)[/{EMERALD_DARK}] "
        f"(new={len(created)}, queued_probes={len(queued)})."
    )
    console.print(
        "Next: connect Kubernetes clusters with [bold]warden infra connect-k8s <name> --yaml | kubectl apply -f -[/bold]\n"
        "      or auto-discover cloud resources with [bold]warden infra connect-upcloud / connect-aws / connect-gcp / connect-azure[/bold]."
    )


@infra_app.command("connect-k8s")
def cmd_infra_connect_k8s(
    name: str = typer.Argument(..., help="Display name for your Kubernetes cluster (e.g. prod-uks or eks-eu)."),
    target_key: str | None = typer.Option(None, "--key", help="Optional stable target key."),
    repo: str | None = typer.Option(None, "--repo", help="Optional `owner/name` repo to link for Git-vs-Live drift & Auto-PRs."),
    manifest_path: str = typer.Option("", "--manifest-path", help="Repo manifest path (e.g. k8s/platform.yaml)."),
    namespaces: str = typer.Option("", "--namespaces", help="Comma-separated namespaces to watch (blank = auto-discover all app namespaces)."),
    sandbox_namespace: str = typer.Option("", "--sandbox-namespace", help="Optional air-gapped sandbox namespace for strict zero-egress checks."),
    expect_gvisor: bool = typer.Option(False, "--expect-gvisor", help="Require RuntimeClass/gvisor (runsc) in cluster."),
    expect_lb_forwarded_headers: bool = typer.Option(False, "--expect-lb-forwarded-headers", help="Require UpCloud LB set_forwarded_headers annotation."),
    min_replicas: int = typer.Option(1, "--min-replicas", min=0, max=100, help="Minimum replicas expected per watched Deployment."),
    no_ebpf: bool = typer.Option(False, "--no-ebpf", help="Install posture-only agent without the Tetragon eBPF DaemonSet."),
    enforce: bool = typer.Option(False, "--enforce", help="Opt-in kernel Sigkill blocking for 169.254.169.254 metadata SSRF & air-gapped sandbox egress (default: audit)."),
    image_pull_secret: str = typer.Option("", "--image-pull-secret", help="Optional K8s imagePullSecret name in `warden-security`."),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    stdout_yaml: bool = typer.Option(False, "--yaml", help="Print ONLY raw ready-to-apply YAML to stdout (pipe straight into `kubectl apply -f -`)."),
    out: Path | None = typer.Option(None, "--out", help="Write ready-to-apply YAML to a chmod-600 file."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Connect ANY Kubernetes cluster in 1 command using the outbound Shield agent (zero inbound ports, zero Secrets RBAC)."""
    client = _get_client(api_url)
    watch_ns = [n.strip() for n in namespaces.split(",") if n.strip()]
    cfg_map: dict[str, object] = {
        "connection_mode": "agent",
        "include_ebpf": not no_ebpf,
        "enforcement_mode": "enforce" if enforce else "audit",
        "min_replicas": min_replicas,
        "expect_gvisor": expect_gvisor,
        "expect_lb_forwarded_headers": expect_lb_forwarded_headers,
    }
    if watch_ns:
        cfg_map["watch_namespaces"] = watch_ns
    if sandbox_namespace.strip():
        cfg_map["sandbox_namespace"] = sandbox_namespace.strip()
    if image_pull_secret.strip():
        cfg_map["image_pull_secret"] = image_pull_secret.strip()

    body: dict[str, object] = {
        "name": name,
        "target_kind": "k8s_cluster",
        "containment_mode": mode.strip().lower(),
        "manifest_path": manifest_path,
        "config": cfg_map,
        "credentials": {},
    }
    if target_key:
        body["target_key"] = target_key
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/targets", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    manifest_yaml = str(res.get("install_manifest_yaml") or "")
    t = res["target"]
    if out is not None and manifest_yaml:
        _write_secure_manifest(out, manifest_yaml)
    if stdout_yaml:
        sys.stdout.write(manifest_yaml)
        return

    console.print(
        f"[{EMERALD_DARK}]✓ Connected Kubernetes cluster `{t['name']}`[/{EMERALD_DARK}] "
        f"(key=`{t['target_key']}`, mode=outbound-agent, eBPF={'off' if no_ebpf else 'on'})."
    )
    if out is not None:
        console.print(f"Wrote ready-to-apply manifest (chmod 600) to [bold]{out}[/bold].")
        console.print(f"Apply now: [bold {EMERALD_DARK}]kubectl apply -f {out}[/bold {EMERALD_DARK}]")
    else:
        raw_tok = str(res.get("sensor_token") or "")
        apply_hint = (
            f"warden infra install-manifest {t['target_key']} --rotate-token | kubectl apply -f -"
        )
        console.print(
            ledger_panel(
                "One-command install (outbound HTTPS only · ZERO Secrets RBAC):\n"
                f"[bold {EMERALD_DARK}]{apply_hint}[/bold {EMERALD_DARK}]\n\n"
                + (
                    f"Or re-run with `--yaml | kubectl apply -f -`.\n"
                    f"One-time Sensor Token (`X-Warden-Sensor-Token`): {raw_tok}"
                    if raw_tok
                    else ""
                ),
                title="Kubernetes Shield Agent Ready",
                subtitle=t["target_key"],
            )
        )


@infra_app.command("install-manifest")
def cmd_infra_install_manifest(
    target: str = typer.Argument(..., help="Target key, name, or UUID of a connected `k8s_cluster` or `pg_posture` target."),
    token: str | None = typer.Option(None, "--token", help="Embed an existing sensor token into the manifest."),
    rotate_token: bool = typer.Option(False, "--rotate-token", help="Mint a fresh sensor token and embed it directly into the manifest."),
    no_ebpf: bool | None = typer.Option(None, "--no-ebpf/--with-ebpf", help="Override whether to include the Tetragon eBPF DaemonSet."),
    enforce: bool | None = typer.Option(None, "--enforce/--audit", help="Override Tetragon enforcement mode (opt-in Sigkill for metadata SSRF & air-gapped sandbox egress)."),
    image_pull_secret: str | None = typer.Option(None, "--image-pull-secret", help="Optional K8s imagePullSecret name."),
    out: Path | None = typer.Option(None, "--out", help="Write manifest to a chmod-600 file instead of stdout."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Print or save the ready-to-apply Kubernetes / PG Posture agent YAML (pipe straight to `kubectl apply -f -`)."""
    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        if rotate_token or token or no_ebpf is not None or enforce is not None or image_pull_secret is not None:
            payload: dict[str, object] = {"rotate_token": rotate_token}
            if token:
                payload["sensor_token"] = token
            if no_ebpf is not None:
                payload["include_ebpf"] = not no_ebpf
            if enforce is not None:
                payload["enforcement_mode"] = "enforce" if enforce else "audit"
            if image_pull_secret is not None:
                payload["image_pull_secret"] = image_pull_secret
            res = client.request(
                "POST", f"/v1/infra/targets/{tid}/install-manifest", json_body=payload
            )
        else:
            res = client.request("GET", f"/v1/infra/targets/{tid}/install-manifest")
    except WardenAPIError as exc:
        _fail(exc)

    manifest_yaml = str(res.get("manifest_yaml") or "")
    if out is not None:
        _write_secure_manifest(out, manifest_yaml)
        console.print(
            f"[{EMERALD_DARK}]✓ Wrote Shield agent manifest (chmod 600) to {out}[/{EMERALD_DARK}]"
        )
        return
    sys.stdout.write(manifest_yaml)


@infra_app.command("connect-pg-agent")
def cmd_infra_connect_pg_agent(
    name: str = typer.Argument(..., help="Display name for your PostgreSQL database (e.g. prod-pg-rls)."),
    target_key: str | None = typer.Option(None, "--key", help="Optional stable target key."),
    dsn_secret: str = typer.Option("warden-pg-posture-dsn", "--dsn-secret", help="Local K8s Secret name holding the read-only DB DSN (never leaves your VPC)."),
    dsn_key: str = typer.Option("WARDEN_PG_DSN", "--dsn-key", help="Key name inside --dsn-secret."),
    namespace: str = typer.Option("warden-security", "--namespace", help="Namespace to run the in-VPC agent in."),
    rls_tables: str = typer.Option("", "--rls-tables", help="Comma-separated tenant tables to require Forced RLS on (blank = auto-discover `tenant_id` tables)."),
    check_role: str = typer.Option("", "--check-role", help="Optional runtime app role name to verify non-superuser/NOBYPASSRLS."),
    repo: str | None = typer.Option(None, "--repo", help="Optional `owner/name` repo to link."),
    manifest_path: str = typer.Option("", "--manifest-path", help="Optional schema/migration path in your linked repo."),
    image_pull_secret: str = typer.Option("", "--image-pull-secret", help="Optional K8s imagePullSecret."),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    stdout_yaml: bool = typer.Option(False, "--yaml", help="Print ONLY raw YAML to stdout (`| kubectl apply -f -`)."),
    out: Path | None = typer.Option(None, "--out", help="Write manifest to a chmod-600 file."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Connect an in-VPC PostgreSQL catalog posture agent (checks RLS, roles, TLS — zero DB creds leave your VPC)."""
    client = _get_client(api_url)
    cfg_map: dict[str, object] = {
        "connection_mode": "agent",
        "namespace": namespace.strip() or "warden-security",
        "pg_dsn_secret_name": dsn_secret.strip() or "warden-pg-posture-dsn",
        "pg_dsn_secret_key": dsn_key.strip() or "WARDEN_PG_DSN",
    }
    if rls_tables.strip():
        cfg_map["expected_rls_tables"] = [t.strip() for t in rls_tables.split(",") if t.strip()]
    if check_role.strip():
        cfg_map["check_role_name"] = check_role.strip()
    if image_pull_secret.strip():
        cfg_map["image_pull_secret"] = image_pull_secret.strip()
    body: dict[str, object] = {
        "name": name,
        "target_kind": "pg_posture",
        "containment_mode": mode.strip().lower(),
        "manifest_path": manifest_path,
        "config": cfg_map,
        "credentials": {},
    }
    if target_key:
        body["target_key"] = target_key
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/targets", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    manifest_yaml = str(res.get("install_manifest_yaml") or "")
    t = res["target"]
    if out is not None and manifest_yaml:
        _write_secure_manifest(out, manifest_yaml)
    if stdout_yaml:
        sys.stdout.write(manifest_yaml)
        return
    console.print(
        f"[{EMERALD_DARK}]✓ Connected in-VPC PostgreSQL Posture Agent `{t['name']}`[/{EMERALD_DARK}] "
        f"(key=`{t['target_key']}`, local secret=`{cfg_map['namespace']}/{cfg_map['pg_dsn_secret_name']}`)."
    )
    console.print(
        ledger_panel(
            f"Apply in-VPC Postgres posture agent:\n"
            f"[bold {EMERALD_DARK}]warden infra install-manifest {t['target_key']} --rotate-token | kubectl apply -f -[/bold {EMERALD_DARK}]\n\n"
            f"Ensure Secret `{cfg_map['namespace']}/{cfg_map['pg_dsn_secret_name']}` holds `{cfg_map['pg_dsn_secret_key']}` (stays strictly inside your VPC).",
            title="In-VPC PostgreSQL Posture Agent Ready",
            subtitle=t["target_key"],
        )
    )


def _render_cloud_discovery_summary(provider_label: str, res: dict[str, object], register_k8s: bool) -> None:
    lbs = list(res.get("discovered_load_balancers") or [])
    dbs = list(res.get("discovered_databases") or [])
    clusters = list(res.get("discovered_k8s_clusters") or [])
    queued = list(res.get("queued_probe_jobs") or [])
    warnings = list(res.get("warnings") or [])
    console.print(
        f"[{EMERALD_DARK}]✓ {provider_label} auto-discovery complete:[/{EMERALD_DARK}] "
        f"{len(lbs)} Load Balancer(s), {len(dbs)} Managed DB(s), "
        f"{len(clusters)} K8s cluster(s) (queued {len(queued)} immediate probe(s))."
    )
    table = ledger_table(f"Discovered {provider_label} Infrastructure")
    table.add_column("TYPE", no_wrap=True)
    table.add_column("NAME", style="bold")
    table.add_column("REGION / ZONE", no_wrap=True)
    table.add_column("ID")
    table.add_column("STATE", no_wrap=True)
    for lb in lbs:
        table.add_row(f"{provider_label} LB", str(lb.get("name", "-")), str(lb.get("region") or lb.get("location") or lb.get("zone") or "-"), str(lb.get("id") or lb.get("uuid") or "-")[:48], str(lb.get("state") or lb.get("operational_state") or "-"))
    for db in dbs:
        table.add_row(f"{provider_label} DB", str(db.get("name", "-")), str(db.get("region") or db.get("location") or db.get("zone") or "-"), str(db.get("id") or db.get("uuid") or "-")[:48], str(db.get("state") or "-"))
    for cl in clusters:
        table.add_row(f"{provider_label} K8s", str(cl.get("name", "-")), str(cl.get("region") or cl.get("location") or cl.get("zone") or "-"), str(cl.get("id") or cl.get("uuid") or "-")[:48], str(cl.get("state") or "-"))
    if lbs or dbs or clusters:
        console.print(table)
    if clusters and not register_k8s:
        first_cl = str(clusters[0].get("name") or "my-cluster")
        console.print(
            f"\nAttach in-cluster K8s posture + eBPF in 1 command:\n"
            f"  [bold {EMERALD_DARK}]warden infra connect-k8s {first_cl} --yaml | kubectl apply -f -[/bold {EMERALD_DARK}]"
        )
    elif isinstance(res.get("sensor_tokens"), dict) and res["sensor_tokens"]:
        for tkey in res["sensor_tokens"]:
            console.print(
                f"Apply Shield agent for [bold]{tkey}[/bold]:\n"
                f"  [bold {EMERALD_DARK}]warden infra install-manifest {tkey} --rotate-token | kubectl apply -f -[/bold {EMERALD_DARK}]"
            )
    for w in warnings:
        console.print(f"[yellow]Note: {w}[/yellow]")


@infra_app.command("connect-aws")
def cmd_infra_connect_aws(
    region: str = typer.Option("eu-north-1", "--region", help="AWS region to scan (e.g. eu-north-1, eu-central-1)."),
    access_key_id: str | None = typer.Option(None, "--access-key-id", help="Read-only AWS Access Key ID (prompted if omitted)."),
    secret_access_key: str | None = typer.Option(None, "--secret-access-key", help="Read-only AWS Secret Access Key (prompted securely if omitted)."),
    session_token: str = typer.Option("", "--session-token", help="Optional AWS STS session token."),
    repo: str | None = typer.Option(None, "--repo"),
    manifest_path: str = typer.Option("", "--manifest-path"),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    register_k8s: bool = typer.Option(False, "--register-k8s", help="Also register agent-mode targets for discovered EKS clusters."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Auto-discover and connect AWS ELBv2 Load Balancers, RDS databases, and EKS clusters (read-only)."""
    ak = (access_key_id or "").strip() or typer.prompt("Read-only AWS Access Key ID").strip()
    sk = (secret_access_key or "").strip() or typer.prompt("Read-only AWS Secret Access Key", hide_input=True).strip()
    client = _get_client(api_url)
    body: dict[str, object] = {
        "access_key_id": ak,
        "secret_access_key": sk,
        "session_token": session_token.strip(),
        "region": region.strip(),
        "manifest_path": manifest_path,
        "containment_mode": mode.strip().lower(),
        "register_k8s_clusters": register_k8s,
    }
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/discover/aws", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    _render_cloud_discovery_summary("AWS", res, register_k8s)


@infra_app.command("connect-gcp")
def cmd_infra_connect_gcp(
    project_id: str = typer.Option(..., "--project-id", help="GCP Project ID."),
    access_token: str | None = typer.Option(None, "--access-token", help="Optional read-only GCP OAuth2 access token."),
    service_account_file: Path | None = typer.Option(None, "--service-account-file", help="Path to read-only GCP Service Account JSON key file."),
    repo: str | None = typer.Option(None, "--repo"),
    manifest_path: str = typer.Option("", "--manifest-path"),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    register_k8s: bool = typer.Option(False, "--register-k8s", help="Also register agent-mode targets for discovered GKE clusters."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Auto-discover and connect GCP Global Forwarding Rules, Cloud SQL, and GKE clusters (read-only)."""
    sa_json = ""
    tok = (access_token or "").strip()
    if service_account_file is not None:
        if not service_account_file.is_file():
            _fail(ValueError(f"Service account file not found: {service_account_file}"))
        sa_json = service_account_file.read_text(encoding="utf-8")
    elif not tok:
        tok = typer.prompt("Read-only GCP OAuth2 access token", hide_input=True).strip()
    client = _get_client(api_url)
    body: dict[str, object] = {
        "project_id": project_id.strip(),
        "access_token": tok,
        "service_account_json": sa_json,
        "manifest_path": manifest_path,
        "containment_mode": mode.strip().lower(),
        "register_k8s_clusters": register_k8s,
    }
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/discover/gcp", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    _render_cloud_discovery_summary("GCP", res, register_k8s)


@infra_app.command("connect-azure")
def cmd_infra_connect_azure(
    subscription_id: str = typer.Option(..., "--subscription-id", help="Azure Subscription ID."),
    tenant_id: str = typer.Option("", "--tenant-id", help="Azure Entra Tenant ID (for Service Principal auth)."),
    client_id: str = typer.Option("", "--client-id", help="Azure App / Service Principal Client ID."),
    client_secret: str | None = typer.Option(None, "--client-secret", help="Azure Service Principal Client Secret (prompted securely if omitted)."),
    access_token: str | None = typer.Option(None, "--access-token", help="Or supply a read-only Azure ARM Bearer access token directly."),
    repo: str | None = typer.Option(None, "--repo"),
    manifest_path: str = typer.Option("", "--manifest-path"),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    register_k8s: bool = typer.Option(False, "--register-k8s", help="Also register agent-mode targets for discovered AKS clusters."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Auto-discover and connect Azure Application Gateways, PostgreSQL Flexible Servers, and AKS clusters (read-only)."""
    tok = (access_token or "").strip()
    secret = (client_secret or "").strip()
    if not tok and not secret:
        if tenant_id and client_id:
            secret = typer.prompt("Read-only Azure Client Secret", hide_input=True).strip()
        else:
            tok = typer.prompt("Read-only Azure ARM access token", hide_input=True).strip()
    client = _get_client(api_url)
    body: dict[str, object] = {
        "subscription_id": subscription_id.strip(),
        "tenant_id": tenant_id.strip(),
        "client_id": client_id.strip(),
        "client_secret": secret,
        "access_token": tok,
        "manifest_path": manifest_path,
        "containment_mode": mode.strip().lower(),
        "register_k8s_clusters": register_k8s,
    }
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/discover/azure", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    _render_cloud_discovery_summary("Azure", res, register_k8s)


@infra_app.command("app-sdk")
def cmd_infra_app_sdk(
    target: str = typer.Argument(..., help="Target key, name, or UUID (e.g. warden-app-telemetry, k8s_cluster, or ebpf_sensor)."),
    framework: str = typer.Option("fastapi", "--framework", help="fastapi | express | go | webhook"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Print a drop-in customer application telemetry middleware / webhook snippet for `/v1/infra/events`."""
    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        res = client.request(
            "GET", f"/v1/infra/targets/{tid}/sdk-snippet", params={"framework": framework.strip().lower()}
        )
    except WardenAPIError as exc:
        _fail(exc)
    sys.stdout.write(str(res.get("snippet") or ""))


@infra_app.command("connect-upcloud")
def cmd_infra_connect_upcloud(
    token: str | None = typer.Option(None, "--token", help="Read-only UpCloud REST API token (prompted securely if omitted)."),
    repo: str | None = typer.Option(None, "--repo", help="Optional `owner/name` repo to link for Git drift & Auto-PRs."),
    manifest_path: str = typer.Option("", "--manifest-path", help="Optional repo manifest path."),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    register_k8s: bool = typer.Option(False, "--register-k8s", help="Also register agent-mode targets for discovered UKS clusters."),
    no_ebpf: bool = typer.Option(False, "--no-ebpf", help="When used with --register-k8s, disable Tetragon eBPF in generated manifests."),
    image_pull_secret: str = typer.Option("", "--image-pull-secret", help="Optional K8s imagePullSecret for --register-k8s."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Auto-discover and connect UpCloud Load Balancers, Managed PostgreSQL, and UKS clusters with 1 read-only token."""
    raw_token = (token or "").strip()
    if not raw_token:
        raw_token = typer.prompt("Read-only UpCloud API token", hide_input=True).strip()
    if not raw_token:
        _fail(ValueError("UpCloud API token cannot be empty."))

    client = _get_client(api_url)
    body: dict[str, object] = {
        "upcloud_token": raw_token,
        "manifest_path": manifest_path,
        "containment_mode": mode.strip().lower(),
        "register_k8s_clusters": register_k8s,
        "include_ebpf": not no_ebpf,
        "image_pull_secret": image_pull_secret.strip(),
    }
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/discover/upcloud", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    lbs = res.get("discovered_load_balancers") or []
    dbs = res.get("discovered_databases") or []
    clusters = res.get("discovered_k8s_clusters") or []
    queued = res.get("queued_probe_jobs") or []
    warnings = res.get("warnings") or []

    console.print(
        f"[{EMERALD_DARK}]✓ UpCloud auto-discovery complete:[/{EMERALD_DARK}] "
        f"{len(lbs)} Load Balancer(s), {len(dbs)} Managed PostgreSQL DB(s), "
        f"{len(clusters)} UKS cluster(s) (queued {len(queued)} immediate probe(s))."
    )

    table = ledger_table("Discovered UpCloud Infrastructure")
    table.add_column("TYPE", no_wrap=True)
    table.add_column("NAME", style="bold")
    table.add_column("ZONE", no_wrap=True)
    table.add_column("UUID")
    table.add_column("STATE", no_wrap=True)
    for lb in lbs:
        table.add_row("UpCloud LB", str(lb.get("name", "-")), str(lb.get("zone", "-")), str(lb.get("uuid", "-")), str(lb.get("operational_state", "-")))
    for db in dbs:
        table.add_row("UpCloud PG", str(db.get("name", "-")), str(db.get("zone", "-")), str(db.get("uuid", "-")), str(db.get("state", "-")))
    for cl in clusters:
        table.add_row("UKS Cluster", str(cl.get("name", "-")), str(cl.get("zone", "-")), str(cl.get("uuid", "-")), str(cl.get("state", "-")))
    if lbs or dbs or clusters:
        console.print(table)

    if clusters and not register_k8s:
        first_cl = str(clusters[0].get("name") or "my-uks")
        console.print(
            f"\nAttach in-cluster K8s posture + eBPF to a UKS cluster in 1 command:\n"
            f"  [bold {EMERALD_DARK}]warden infra connect-k8s {first_cl} --yaml | kubectl apply -f -[/bold {EMERALD_DARK}]"
        )
    elif res.get("sensor_tokens"):
        for tkey in res["sensor_tokens"]:
            console.print(
                f"Apply Shield agent for [bold]{tkey}[/bold]:\n"
                f"  [bold {EMERALD_DARK}]warden infra install-manifest {tkey} --rotate-token | kubectl apply -f -[/bold {EMERALD_DARK}]"
            )
    for w in warnings:
        console.print(f"[yellow]Note: {w}[/yellow]")


@infra_app.command("connect")
def cmd_infra_connect(
    name: str = typer.Option(..., "--name", help="Human-readable target name."),
    kind: str = typer.Option(
        ...,
        "--kind",
        help="k8s_cluster | upcloud_lb | upcloud_pg | github_app | app_telemetry | ebpf_sensor",
    ),
    target_key: str | None = typer.Option(None, "--key", help="Optional stable key."),
    repo: str | None = typer.Option(None, "--repo", help="Optional `owner/name` repo to link for Git drift & Auto-PRs."),
    manifest_path: str = typer.Option("", "--manifest-path", help="Repo manifest path (e.g. infra/upcloud/k8s/platform.yaml)."),
    mode: str = typer.Option("observe", "--mode", help="observe | auto_contain"),
    api_server_url: str | None = typer.Option(None, "--api-server-url", help="Optional pull-mode K8s API URL (omit for recommended outbound agent mode)."),
    bearer_token: str | None = typer.Option(None, "--bearer-token", help="Read-only K8s ServiceAccount bearer token (pull mode only)."),
    ca_cert: Path | None = typer.Option(None, "--ca-cert", help="Optional PEM CA certificate file for pull-mode K8s API verification."),
    namespaces: str = typer.Option("", "--namespaces", help="Optional comma-separated K8s namespaces to watch."),
    endpoint_url: str | None = typer.Option(None, "--endpoint-url", help="External HTTPS LoadBalancer URL."),
    health_path: str = typer.Option("/healthz", "--health-path", help="Health path for --endpoint-url (default /healthz)."),
    lb_uuid: str | None = typer.Option(None, "--lb-uuid", help="UpCloud LoadBalancer UUID."),
    db_uuid: str | None = typer.Option(None, "--db-uuid", help="UpCloud Managed PostgreSQL UUID."),
    upcloud_token: str | None = typer.Option(None, "--upcloud-token", help="Read-only UpCloud REST API token."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Connect a single live infrastructure target (prefer `connect-k8s` or `connect-upcloud` for easiest setup)."""
    client = _get_client(api_url)
    cfg_map: dict[str, object] = {}
    creds_map: dict[str, object] = {}
    if api_server_url:
        cfg_map["api_server_url"] = api_server_url
    if namespaces.strip():
        cfg_map["watch_namespaces"] = [n.strip() for n in namespaces.split(",") if n.strip()]
    if endpoint_url:
        cfg_map["endpoint_url"] = endpoint_url
        if health_path.strip():
            cfg_map["health_path"] = health_path.strip()
    if lb_uuid:
        cfg_map["lb_uuid"] = lb_uuid
    if db_uuid:
        cfg_map["db_uuid"] = db_uuid
    if bearer_token:
        creds_map["bearer_token"] = bearer_token
    if ca_cert is not None:
        if not ca_cert.is_file():
            _fail(ValueError(f"CA certificate file not found: {ca_cert}"))
        creds_map["ca_cert_pem"] = ca_cert.read_text(encoding="utf-8")
    if upcloud_token:
        creds_map["upcloud_token"] = upcloud_token

    body: dict[str, object] = {
        "name": name,
        "target_kind": kind.strip().lower(),
        "containment_mode": mode.strip().lower(),
        "manifest_path": manifest_path,
        "config": cfg_map,
        "credentials": creds_map,
    }
    if target_key:
        body["target_key"] = target_key
    try:
        if repo:
            body["repo_id"] = client.resolve_repo_id(repo)
        res = client.request("POST", "/v1/infra/targets", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    t = res["target"]
    console.print(
        f"[{EMERALD_DARK}]✓ Connected {t['name']}[/{EMERALD_DARK}] "
        f"({t['target_kind']}, key=`{t['target_key']}`, mode={t['containment_mode']})."
    )
    if res.get("install_command"):
        console.print(
            ledger_panel(
                f"Apply cluster agent in 1 command:\n"
                f"[bold {EMERALD_DARK}]{res['install_command']}[/bold {EMERALD_DARK}]\n\n"
                f"One-time Sensor Token (`X-Warden-Sensor-Token`): {res.get('sensor_token', '')}",
                title="Kubernetes Shield Agent Ready",
                subtitle=t["target_key"],
            )
        )
    elif res.get("sensor_token"):
        console.print(
            ledger_panel(
                f"One-time Sensor Token (`X-Warden-Sensor-Token`):\n"
                f"[bold {EMERALD_DARK}]{res['sensor_token']}[/bold {EMERALD_DARK}]",
                title="Sensor Token Minted",
                subtitle=t["target_key"],
            )
        )


@infra_app.command("probe")
def cmd_infra_probe(
    target: str = typer.Argument(..., help="Target key, name, or UUID (or `all` to probe every enabled target)."),
    sync: bool = typer.Option(False, "--sync", help="Execute synchronously in the API process instead of queuing on worker."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Trigger an immediate posture or canary probe for one or all infrastructure targets."""
    client = _get_client(api_url)
    try:
        if target.strip().lower() == "all":
            data = client.request("GET", "/v1/infra/targets")
            targets = [t for t in (data.get("targets") or []) if t.get("enabled", True)]
            for t in targets:
                res = client.request(
                    "POST",
                    f"/v1/infra/targets/{t['id']}/probe",
                    params={"sync": "true"} if sync else None,
                )
                st = (res.get("target") or {}).get("status") if sync else res.get("status")
                console.print(f"• [bold]{t['target_key']}[/bold]: {st}")
            return
        tid = client.resolve_infra_target_id(target)
        res = client.request(
            "POST",
            f"/v1/infra/targets/{tid}/probe",
            params={"sync": "true"} if sync else None,
        )
    except WardenAPIError as exc:
        _fail(exc)

    if sync:
        t = res.get("target") or {}
        console.print(
            f"[bold]{t.get('name', target)}[/bold] -> {t.get('status')}: {t.get('last_summary', '')}"
        )
    else:
        console.print(
            f"[{EMERALD_DARK}]● Probe {res.get('status')}[/{EMERALD_DARK}] for {res.get('target_name', target)} "
            f"(job {res.get('job_id') or 'existing'})."
        )


@infra_app.command("checks")
def cmd_infra_checks(
    target: str = typer.Argument(..., help="Target key, name, or UUID."),
    limit: int = typer.Option(20, "--limit", min=1, max=100),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Show recent posture / canary / eBPF check receipts for an infrastructure target."""
    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        data = client.request("GET", f"/v1/infra/targets/{tid}/checks", params={"limit": str(limit)})
    except WardenAPIError as exc:
        _fail(exc)

    t = data.get("target") or {}
    table = ledger_table(f"Probe Receipts · {t.get('name', target)}")
    table.add_column("STATUS", no_wrap=True)
    table.add_column("KIND", no_wrap=True)
    table.add_column("DURATION", justify="right", no_wrap=True)
    table.add_column("WHEN", no_wrap=True)
    table.add_column("SUMMARY", ratio=3)
    for c in data.get("checks") or []:
        table.add_row(
            format_shield_status(c.get("status"), on_dark=True),
            str(c.get("check_kind") or "-"),
            f"{c.get('duration_ms', 0)}ms",
            relative_time(c.get("checked_at")),
            str(c.get("summary") or "-"),
        )
    console.print(table)


@infra_app.command("policy")
def cmd_infra_policy(
    target: str = typer.Argument(..., help="Target key, name, or UUID."),
    mode: str | None = typer.Option(None, "--mode", help="observe | approve | auto_contain"),
    enabled: bool | None = typer.Option(None, "--enable/--disable"),
    rotate_token: bool = typer.Option(False, "--rotate-token", help="Rotate one-time sensor token for an agent/eBPF target."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Update containment mode (`observe` | `approve` | `auto_contain`), enabled state, or sensor token."""
    client = _get_client(api_url)
    body: dict[str, object] = {}
    if mode is not None:
        m = mode.strip().lower()
        if m not in {"observe", "approve", "auto_contain"}:
            _fail(ValueError("Mode must be `observe`, `approve`, or `auto_contain`."))
        body["containment_mode"] = m
    if enabled is not None:
        body["enabled"] = enabled
    if rotate_token:
        body["rotate_sensor_token"] = True
    if not body:
        _fail(ValueError("Specify at least one of --mode, --enable/--disable, or --rotate-token."))
    try:
        tid = client.resolve_infra_target_id(target)
        res = client.request("PATCH", f"/v1/infra/targets/{tid}", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    t = res["target"]
    console.print(
        f"[{EMERALD_DARK}]✓ Updated {t['target_key']}:[/{EMERALD_DARK}] "
        f"mode={t['containment_mode']} enabled={t['enabled']}"
    )
    if res.get("sensor_token"):
        console.print(
            ledger_panel(
                f"New Sensor Token (`X-Warden-Sensor-Token`):\n"
                f"[bold {EMERALD_DARK}]{res['sensor_token']}[/bold {EMERALD_DARK}]",
                title="Sensor Token Rotated",
                subtitle=t["target_key"],
            )
        )


@infra_app.command("enable-actuator")
def cmd_infra_enable_actuator(
    target: str = typer.Argument(..., help="Target key, name, or UUID."),
    actions: str = typer.Option(
        "",
        "--actions",
        help="Comma-separated allowed actions (e.g. k8s_isolate_pod,k8s_rollback_deployment | app_block_ip,app_block_actor | webhook_contain | aws_lockdown_rds | upcloud_pg_lockdown | gcp_sql_lockdown | azure_pg_lockdown).",
    ),
    namespaces: str = typer.Option(
        "",
        "--namespaces",
        help="Comma-separated allowed non-protected K8s namespaces (required for Tier 1 K8s actuator).",
    ),
    mode: str = typer.Option(
        "approve",
        "--mode",
        help="Containment ladder mode: observe | approve | auto_contain (default: approve).",
    ),
    max_per_hour: int = typer.Option(5, "--max-per-hour", min=1, max=60, help="Hourly blast-radius circuit breaker."),
    ttl: int = typer.Option(1800, "--ttl", min=60, max=604800, help="Default reversible containment TTL in seconds."),
    preserve_min_availability: bool = typer.Option(
        True,
        "--preserve-min-availability/--allow-single-replica",
        help="Refuse isolating the sole healthy replica of a ReplicaSet.",
    ),
    webhook_url: str = typer.Option("", "--webhook-url", help="Opt-in Tier 2b HTTPS containment webhook URL."),
    webhook_secret: str = typer.Option("", "--webhook-secret", help="HMAC-SHA256 signing secret for --webhook-url."),
    quarantine_sg: str = typer.Option("", "--quarantine-sg", help="AWS quarantine Security Group ID for aws_quarantine_sg."),
    cloudflare_zone_id: str = typer.Option("", "--cloudflare-zone-id", help="Cloudflare Zone ID for cloudflare_waf_virtual_patch."),
    cloudflare_api_token: str = typer.Option("", "--cloudflare-api-token", help="Cloudflare API token (Zone Firewall Edit) for cloudflare_waf_virtual_patch."),
    host_lock: str = typer.Option("", "--host-lock", help="Optional hostname pin for Cloudflare WAF virtual patches (e.g. vp-lab.freneticsecurity.com)."),
    pod_selector: list[str] = typer.Option([], "--pod-selector", help="Default K8s pod selector key=val for Cilium L7 virtual patches (repeatable)."),
    service_port: int | None = typer.Option(None, "--service-port", min=1, max=65535, help="Default K8s service port for Cilium L7 virtual patches."),
    creds_file: Path | None = typer.Option(
        None,
        "--creds-file",
        help="Path to JSON file containing opt-in Tier 3 cloud write credentials (strictly separate from read-only creds).",
    ),
    rotate_token: bool = typer.Option(False, "--rotate-token", help="Rotate the actuator token (`wact_...`)."),
    yaml_only: bool = typer.Option(False, "--yaml", help="Print raw K8s actuator YAML to stdout for `| kubectl apply -f -`."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Opt in a target to active customer-infra containment (Tiers 1–3, strictly separate from read-only agents)."""
    m = mode.strip().lower()
    if m not in {"observe", "approve", "auto_contain"}:
        _fail(ValueError("Mode must be `observe`, `approve`, or `auto_contain`."))
    body: dict[str, object] = {
        "allowed_actions": [a.strip() for a in actions.split(",") if a.strip()],
        "allowed_namespaces": [n.strip() for n in namespaces.split(",") if n.strip()],
        "containment_mode": m,
        "max_actions_per_hour": max_per_hour,
        "default_ttl_seconds": ttl,
        "preserve_min_availability": preserve_min_availability,
        "rotate_token": rotate_token,
    }
    if webhook_url.strip():
        body["webhook_url"] = webhook_url.strip()
    if webhook_secret.strip():
        body["webhook_secret"] = webhook_secret.strip()
    if quarantine_sg.strip():
        body["quarantine_security_group_id"] = quarantine_sg.strip()
    if cloudflare_zone_id.strip():
        body["cloudflare_zone_id"] = cloudflare_zone_id.strip()
    if cloudflare_api_token.strip():
        body["cloudflare_api_token"] = cloudflare_api_token.strip()
    if host_lock.strip():
        body["host_lock"] = host_lock.strip()
    if pod_selector:
        sel_map: dict[str, str] = {}
        for item in pod_selector:
            if "=" not in item:
                _fail(ValueError(f"Invalid --pod-selector {item!r}; expected key=value."))
            k, v = item.split("=", 1)
            sel_map[k.strip()] = v.strip()
        body["default_pod_selector"] = sel_map
    if service_port is not None:
        body["default_service_port"] = service_port
    if creds_file is not None:
        try:
            parsed_creds = json.loads(creds_file.read_text(encoding="utf-8"))
        except Exception as exc:
            _fail(ValueError(f"Could not read JSON credentials from {creds_file}: {exc}"))
        if not isinstance(parsed_creds, dict):
            _fail(ValueError("--creds-file must contain a JSON object."))
        body["actuator_credentials"] = parsed_creds

    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        res = client.request("POST", f"/v1/infra/targets/{tid}/actuator", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)

    manifest = str(res.get("actuator_manifest_yaml") or "")
    if yaml_only:
        if not manifest:
            _fail(ValueError("No K8s actuator manifest was rendered (specify --namespaces for a K8s target)."))
        sys.stdout.write(manifest)
        return

    t = res["target"]
    acfg = t.get("actuator_config") or {}
    lines = [
        f"Target: [bold]{t['name']}[/bold] (`{t['target_key']}`)",
        f"Mode: [bold]{t['containment_mode']}[/bold] | Circuit Breaker: {acfg.get('max_actions_per_hour', max_per_hour)}/hr | TTL: {acfg.get('default_ttl_seconds', ttl)}s",
        f"Allowed Actions: {', '.join(acfg.get('allowed_actions') or [])}",
    ]
    if acfg.get("allowed_namespaces"):
        lines.append(f"Allowed Namespaces: {', '.join(acfg['allowed_namespaces'])}")
    if res.get("actuator_token"):
        lines.append(
            f"\nActuator Token (`X-Warden-Actuator-Token`, shown once):\n"
            f"[bold {EMERALD_DARK}]{res['actuator_token']}[/bold {EMERALD_DARK}]"
        )
    if manifest:
        lines.append(
            f"\nDeploy namespace-scoped actuator into your cluster:\n"
            f"  [bold]warden infra enable-actuator {t['target_key']} --namespaces {','.join(acfg.get('allowed_namespaces') or [])} --rotate-token --yaml | kubectl apply -f -[/bold]"
        )
    console.print(ledger_panel("\n".join(lines), title="Opt-In Containment Actuator Enabled", subtitle=t["target_key"]))


@infra_app.command("disable-actuator")
def cmd_infra_disable_actuator(
    target: str = typer.Argument(..., help="Target key, name, or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Revoke actuator token, wipe opt-in write credentials, and reset target to observe mode."""
    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        res = client.request("DELETE", f"/v1/infra/targets/{tid}/actuator")
    except WardenAPIError as exc:
        _fail(exc)
    t = res["target"]
    console.print(
        f"[yellow]Disabled containment actuator on {t['target_key']}[/yellow] "
        f"(token revoked, write credentials wiped, mode={t['containment_mode']})."
    )


@infra_app.command("remove")
def cmd_infra_remove(
    target: str = typer.Argument(..., help="Target key, name, or UUID."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Remove an infrastructure target from Live Shield monitoring."""
    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target)
        res = client.request("DELETE", f"/v1/infra/targets/{tid}")
    except WardenAPIError as exc:
        _fail(exc)
    console.print(f"[yellow]Removed infrastructure target {res['target_id']}.[/yellow]")


@infra_app.command("sandbox-pause")
def cmd_infra_sandbox_pause(
    state: str = typer.Argument(..., help="on | off"),
    reason: str = typer.Option("Manual operator pause", "--reason"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Fail-closed pause or resume untrusted sandbox execution for this workspace."""
    val = state.strip().lower()
    if val not in {"on", "off"}:
        _fail(ValueError("State must be `on` or `off`."))
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/shield/sandbox-pause",
            json_body={"paused": val == "on", "reason": reason if val == "on" else ""},
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(
        f"[bold]Workspace sandbox execution:[/bold] "
        f"{'PAUSED (fail-closed)' if res['sandbox_paused'] else 'ACTIVE'}"
    )


def _render_incidents(
    *,
    status_filter: str | None,
    kind: str | None,
    scope: str | None,
    severity: str | None,
    limit: int,
    api_url: str | None,
) -> None:
    client = _get_client(api_url)
    params: dict[str, str] = {"limit": str(limit)}
    if status_filter:
        params["status"] = status_filter.strip().upper()
    if kind:
        params["kind"] = kind.strip().lower()
    if scope:
        params["scope"] = scope.strip().lower()
    if severity:
        params["severity"] = severity.strip().upper()
    try:
        data = client.request("GET", "/v1/incidents", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    shield = data.get("shield") or {}
    caption = (
        f"Shield: {shield.get('status', 'UNCONFIGURED')} · "
        f"active={shield.get('active_incidents', 0)} · contained={shield.get('contained_incidents', 0)}"
    )
    table = ledger_table("Runtime & Infrastructure Incidents", caption=caption)
    table.add_column("ID", no_wrap=True)
    table.add_column("STATE", no_wrap=True)
    table.add_column("SCOPE", no_wrap=True)
    table.add_column("KIND", no_wrap=True)
    table.add_column("SEV", no_wrap=True)
    table.add_column("TRIAGE", no_wrap=True)
    table.add_column("RULE")
    table.add_column("TARGET / REPO")
    table.add_column("TITLE", ratio=3)
    table.add_column("SEEN", no_wrap=True)
    for inc in data.get("incidents") or []:
        table.add_row(
            str(inc.get("id") or "")[:10],
            format_incident_state(inc.get("status"), on_dark=True),
            format_incident_scope(inc.get("scope"), on_dark=True),
            format_incident_kind(inc.get("incident_kind")),
            format_severity_compact(inc.get("severity")),
            format_incident_triage_status(
                inc.get("triage_status"), inc.get("root_cause_class"), on_dark=True
            ),
            str(inc.get("rule_id") or "-"),
            str(inc.get("target_name") or inc.get("repo_slug") or "-"),
            str(inc.get("title") or "-")[:60],
            relative_time(inc.get("last_seen_at")),
        )
    console.print(table)


@incidents_app.callback()
def cmd_incidents_default(
    ctx: typer.Context,
    status_filter: str | None = typer.Option(None, "--status", help="ACTIVE | CONTAINED | RESOLVED | DISMISSED"),
    kind: str | None = typer.Option(None, "--kind", help="drift | canary | app_anomaly | ebpf_runtime"),
    scope: str | None = typer.Option(
        None, "--scope", help="customer_product | customer_infra | warden_control_plane"
    ),
    severity: str | None = typer.Option(None, "--severity", help="CRITICAL | HIGH | MEDIUM | LOW"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List live runtime security incidents, canary breaches, and infrastructure drift."""
    if ctx.invoked_subcommand is None:
        _render_incidents(
            status_filter=status_filter,
            kind=kind,
            scope=scope,
            severity=severity,
            limit=limit,
            api_url=api_url,
        )


@incidents_app.command("list")
def cmd_incidents_list(
    status_filter: str | None = typer.Option(None, "--status", help="ACTIVE | CONTAINED | RESOLVED | DISMISSED"),
    kind: str | None = typer.Option(None, "--kind", help="drift | canary | app_anomaly | ebpf_runtime"),
    scope: str | None = typer.Option(
        None, "--scope", help="customer_product | customer_infra | warden_control_plane"
    ),
    severity: str | None = typer.Option(None, "--severity", help="CRITICAL | HIGH | MEDIUM | LOW"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List live runtime security incidents, canary breaches, and infrastructure drift."""
    _render_incidents(
        status_filter=status_filter,
        kind=kind,
        scope=scope,
        severity=severity,
        limit=limit,
        api_url=api_url,
    )


def _resolve_incident_id(client: WardenAPIClient, raw_id: str) -> str:
    val = raw_id.strip()
    if len(val) == 36 and val.count("-") == 4:
        return val
    data = client.request("GET", "/v1/incidents", params={"limit": "200"})
    matches = [
        str(i["id"])
        for i in (data.get("incidents") or [])
        if str(i.get("id") or "").lower().startswith(val.lower())
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise WardenAPIError(400, f"Ambiguous incident ID prefix `{val}` ({len(matches)} matches).")
    return val


@incidents_app.command("show")
def cmd_incidents_show(
    incident_id: str = typer.Argument(..., help="Runtime incident UUID or unique prefix."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Display full live evidence, AI triage reasoning, operator runbook, and containment orders."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_incident_id(client, incident_id)
        data = client.request("GET", f"/v1/incidents/{resolved}")
    except WardenAPIError as exc:
        _fail(exc)
    inc = data["incident"]
    orders = data.get("containment_orders") or []
    actions = inc.get("containment_actions") or []
    actions_str = (
        "\n".join(
            f"  • [{sanitize_terminal_text(str(a.get('status')))}] "
            f"{sanitize_terminal_text(str(a.get('action')))} "
            f"({'auto' if a.get('auto') else sanitize_terminal_text(str(a.get('actor', 'op')))}): "
            f"{sanitize_terminal_text(str(a.get('detail', '')))}"
            for a in actions
        )
        or "  (none)"
    )
    raw_sev = sanitize_terminal_text(str(inc.get("raw_severity") or inc.get("severity") or ""))
    inc_sev = sanitize_terminal_text(str(inc["severity"]))
    sev_display = f"{inc_sev} (raw: {raw_sev})" if raw_sev and raw_sev != inc_sev else inc_sev
    triage_block = (
        f"AI Triage: {sanitize_terminal_text(str(inc.get('triage_status') or 'PENDING'))} | "
        f"Root Cause: {sanitize_terminal_text(str(inc.get('root_cause_class') or '-'))} | "
        f"Confidence: {sanitize_terminal_text(str(inc.get('triage_confidence') or '-'))} | "
        f"Recommended: {sanitize_terminal_text(str(inc.get('recommended_action') or '-'))}\n"
    )
    corr_ids = inc.get("correlated_incident_ids") or []
    if corr_ids:
        triage_block += f"Correlated Incidents: {', '.join(sanitize_terminal_text(str(x)[:10]) for x in corr_ids[:8])}\n"
    triage_detail = ""
    if inc.get("triage_reasoning"):
        triage_detail += f"\n[bold]AI Triage Reasoning:[/bold]\n{sanitize_terminal_text(str(inc['triage_reasoning']))}\n"
    if inc.get("operator_runbook"):
        triage_detail += f"\n[bold]Operator Runbook:[/bold]\n{sanitize_terminal_text(str(inc['operator_runbook']))}\n"
    if orders:
        ord_lines = "\n".join(
            f"  • [{sanitize_terminal_text(str(o.get('status')))}] "
            f"{sanitize_terminal_text(str(o.get('action')))} "
            f"({sanitize_terminal_text(str(o.get('tier')))}) id={sanitize_terminal_text(str(o.get('id', ''))[:8])}"
            for o in orders[:8]
        )
        triage_detail += f"\n[bold]Containment Orders (`warden actions`):[/bold]\n{ord_lines}\n"
    console.print(
        ledger_panel(
            f"[bold]{sanitize_terminal_text(str(inc['title']))}[/bold]\n"
            f"State: {sanitize_terminal_text(str(inc['status']))} | Kind: {sanitize_terminal_text(str(inc['incident_kind']))} | Severity: {sev_display}\n"
            f"Scope: {sanitize_terminal_text(str(inc.get('scope') or '-'))} | Rule: {sanitize_terminal_text(str(inc['rule_id']))}\n"
            f"{triage_block}"
            f"Linked Fix: {sanitize_terminal_text(str(inc.get('linked_fix_id') or '-'))}\n\n"
            f"{sanitize_terminal_text(str(inc.get('summary') or ''))}\n"
            f"{triage_detail}\n"
            f"[bold]Containment Actions:[/bold]\n{actions_str}\n\n"
            f"[bold]Evidence:[/bold]\n{sanitize_terminal_text(json.dumps(inc.get('evidence') or {}, indent=2)[:1500])}",
            title=f"Incident {inc['id'][:12]}",
            subtitle=inc["id"],
        )
    )


@incidents_app.command("triage")
def cmd_incidents_triage(
    incident_id: str = typer.Argument(..., help="Runtime incident UUID or unique prefix."),
    sync: bool = typer.Option(
        False,
        "--sync",
        help="Run fast deterministic triage synchronously on the API node (omit for async worker EU-ZDR LLM triage).",
    ),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Run agentic triage, cross-signal correlation, and severity calibration on an incident."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_incident_id(client, incident_id)
        res = client.request(
            "POST",
            f"/v1/incidents/{resolved}/triage",
            params={"sync": "true"} if sync else None,
        )
    except WardenAPIError as exc:
        _fail(exc)
    if sync and isinstance(res.get("assessment"), dict):
        a = res["assessment"]
        console.print(
            f"[{EMERALD_DARK}]● Triaged incident {resolved[:12]}[/{EMERALD_DARK}]: "
            f"severity={a.get('calibrated_severity')} class={a.get('root_cause_class')} "
            f"conf={a.get('confidence')} action={a.get('recommended_action')}"
        )
        if a.get("reasoning"):
            console.print(f"  Reasoning: {a['reasoning']}")
        if a.get("operator_runbook"):
            console.print(f"  Runbook:\n{a['operator_runbook']}")
    else:
        console.print(
            f"[{EMERALD_DARK}]● AI triage {res.get('status', 'queued')}[/{EMERALD_DARK}] "
            f"for incident {resolved[:12]}"
            + (f" (job {res.get('job_id')})." if res.get("job_id") else ".")
        )


@incidents_app.command("contain")
def cmd_incidents_contain(
    incident_id: str = typer.Argument(..., help="Runtime incident UUID or unique prefix."),
    action: str = typer.Option(
        ...,
        "--action",
        help="k8s_isolate_pod | k8s_rollback_deployment | app_block_ip | app_block_actor | webhook_contain | aws_quarantine_sg | aws_revoke_iam_sessions | aws_lockdown_rds | upcloud_pg_lockdown | gcp_sql_lockdown | azure_pg_lockdown | pause_sandbox | enable_rollout_kill_switch | revoke_session | quarantine_alert_only",
    ),
    reason: str = typer.Option("Operator-initiated containment", "--reason"),
    session_id: str | None = typer.Option(None, "--session-id"),
    param: list[str] = typer.Option([], "--param", help="Repeatable key=value parameter override (e.g. --param namespace=prod --param pod=api-1)."),
    ttl: int | None = typer.Option(None, "--ttl", min=0, max=604800, help="Reversible TTL in seconds."),
    propose: bool = typer.Option(False, "--propose", help="Stage as PENDING_APPROVAL in `warden actions` instead of executing immediately."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Apply or propose a reversible containment action (Tiers 1–3 or Control Plane) on an incident."""
    client = _get_client(api_url)
    extra_params: dict[str, str] = {}
    for item in param:
        if "=" not in item:
            _fail(ValueError(f"Invalid --param `{item}`; expected key=value."))
        k, v = item.split("=", 1)
        extra_params[k.strip()] = v.strip()
    body: dict[str, object] = {
        "action": action.strip(),
        "reason": reason,
        "params": extra_params,
        "propose_only": propose,
    }
    if session_id:
        body["session_id"] = session_id
    if ttl is not None:
        body["ttl_seconds"] = ttl
    try:
        resolved = _resolve_incident_id(client, incident_id)
        res = client.request("POST", f"/v1/incidents/{resolved}/contain", json_body=body)
    except WardenAPIError as exc:
        _fail(exc)
    receipt = res.get("receipt") or {}
    order = res.get("order") or {}
    console.print(
        f"[bold {CLAY}]■ Containment order {str(order.get('id', ''))[:8]}[/bold {CLAY}]: "
        f"{receipt.get('action')} ({order.get('status') or receipt.get('status')}) — {receipt.get('detail', '')}"
    )


@incidents_app.command("release")
def cmd_incidents_release(
    incident_id: str = typer.Argument(..., help="Runtime incident UUID or unique prefix."),
    dismiss: bool = typer.Option(False, "--dismiss", help="Mark as DISMISSED instead of RESOLVED."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Reverse active containments and resolve/dismiss a runtime incident."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_incident_id(client, incident_id)
        res = client.request(
            "POST", f"/v1/incidents/{resolved}/release", json_body={"dismiss": dismiss}
        )
    except WardenAPIError as exc:
        _fail(exc)
    inc = res["incident"]
    console.print(
        f"[{EMERALD_DARK}]✓ Incident {inc['id'][:12]} -> {inc['status']}[/{EMERALD_DARK}] (containments released)."
    )


def _resolve_order_id(client: WardenAPIClient, raw_id: str) -> str:
    val = raw_id.strip()
    if len(val) == 36 and val.count("-") == 4:
        return val
    data = client.request("GET", "/v1/actions", params={"limit": "200"})
    matches = [
        str(o["id"])
        for o in (data.get("containment_orders") or [])
        if str(o.get("id") or "").lower().startswith(val.lower())
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise WardenAPIError(400, f"Ambiguous order ID prefix `{val}` ({len(matches)} matches).")
    return val


def _render_actions_list(*, status_filter: str | None, limit: int, api_url: str | None) -> None:
    client = _get_client(api_url)
    params: dict[str, str] = {"limit": str(limit)}
    if status_filter:
        params["status"] = status_filter.strip().upper()
    try:
        data = client.request("GET", "/v1/actions", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    orders = data.get("containment_orders") or []
    vps = data.get("virtual_patches") or []
    fixes = data.get("fixes") or []
    prs = data.get("pull_requests") or []
    counts = data.get("counts") or {}
    table = ledger_table("Unified Actions · Containment, Virtual Patches, Verified Fixes & PRs")
    table.add_column("TYPE", no_wrap=True)
    table.add_column("ID / PR", no_wrap=True)
    table.add_column("STATE", no_wrap=True)
    table.add_column("PROCEDURE", ratio=2)
    table.add_column("TARGET / REPO", ratio=2)
    table.add_column("WHY", ratio=2)
    table.add_column("AGE", no_wrap=True)
    for o in orders:
        st = str(o.get("status") or "-")
        st_color = (
            OCHRE_DARK
            if st in {"PENDING_APPROVAL", "DISPATCHED", "RELEASE_PENDING"}
            else (CLAY if st in {"APPLIED", "FAILED", "REJECTED"} else EMERALD_DARK)
        )
        why_s = str(o.get("incident_title") or o.get("why_necessary") or o.get("reason") or "-")[:70]
        table.add_row(
            f"[bold]{str(o.get('tier') or 'contain')}[/bold]",
            str(o.get("id") or "")[:10],
            f"[{st_color}]{st}[/{st_color}]",
            str(o.get("action") or "-"),
            str(o.get("target_key") or o.get("target_name") or "-"),
            why_s,
            relative_time(o.get("created_at")),
        )
    for vp in vps:
        st = str(vp.get("status") or "-")
        st_color = OCHRE_DARK if st in {"PENDING_APPROVAL", "SHADOW"} else (CLAY if st == "ACTIVE_BLOCK" else EMERALD_DARK)
        why_s = str(vp.get("why_necessary") or vp.get("summary") or "-")[:70]
        table.add_row(
            "virtual_patch",
            str(vp.get("id") or "")[:10],
            f"[{st_color}]{st}[/{st_color}]",
            str(vp.get("title") or vp.get("rule_id") or "-")[:40],
            str(vp.get("target_key") or vp.get("repo_slug") or "-"),
            why_s,
            relative_time(vp.get("created_at")),
        )
    linked_pr_ids: set[str] = set()
    for fx in fixes:
        pr_obj = fx.get("pull_request") if isinstance(fx.get("pull_request"), dict) else None
        if pr_obj and pr_obj.get("id"):
            linked_pr_ids.add(str(pr_obj["id"]))
        pr_st = str((pr_obj or {}).get("status") or "").upper()
        if pr_obj and pr_st in {"OPEN", "DRAFT", "MERGED"}:
            id_col = f"#{pr_obj.get('pr_number', '-')}"
            st_col = f"[{EMERALD_DARK}]PR {pr_st}[/{EMERALD_DARK}]"
        else:
            id_col = str(fx.get("id") or "")[:10]
            rev_u = str(fx.get("review_status") or "UNREVIEWED").upper()
            st_col = f"[{EMERALD_DARK}]{rev_u}[/{EMERALD_DARK}]" if rev_u == "APPROVED" else f"[{OCHRE_DARK}]{rev_u}[/{OCHRE_DARK}]"
        why_s = str(fx.get("why_necessary") or fx.get("summary") or "-")[:70]
        table.add_row(
            f"patch:{str(fx.get('severity') or '').lower() or 'code'}",
            id_col,
            st_col,
            str(fx.get("title") or "-")[:40],
            str(fx.get("repo_slug") or "-"),
            why_s,
            relative_time(fx.get("created_at")),
        )
    for p in prs:
        if p.get("id") and str(p["id"]) in linked_pr_ids:
            continue
        why_s = str(p.get("why_necessary") or p.get("pr_url") or "-")[:70]
        table.add_row(
            "github_pr",
            f"#{p.get('pr_number', '-')}",
            f"[{EMERALD_DARK}]{p.get('status', '-')}[/{EMERALD_DARK}]",
            str(p.get("branch_name") or "-"),
            str(p.get("repo_slug") or "-"),
            why_s,
            relative_time(p.get("updated_at") or p.get("created_at")),
        )
    console.print(table)
    console.print(
        f"[{INK_MUTED}]Pending approval: {counts.get('pending_approval', 0)} · "
        f"Active containments: {counts.get('active_containments', 0)} · "
        f"Patches: {counts.get('open_fixes', len(fixes))} · "
        f"Open PRs: {counts.get('open_prs', 0)}[/{INK_MUTED}]"
    )


@actions_app.callback()
def cmd_actions_default(
    ctx: typer.Context,
    status_filter: str | None = typer.Option(None, "--status", help="PENDING_APPROVAL | DISPATCHED | APPLIED | RELEASED"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List all outbound Warden actions (customer containment orders + GitHub PR rollouts)."""
    if ctx.invoked_subcommand is None:
        _render_actions_list(status_filter=status_filter, limit=limit, api_url=api_url)


@actions_app.command("list")
def cmd_actions_list(
    status_filter: str | None = typer.Option(None, "--status", help="PENDING_APPROVAL | DISPATCHED | APPLIED | RELEASED"),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List all outbound containment orders and GitHub PR rollouts."""
    _render_actions_list(status_filter=status_filter, limit=limit, api_url=api_url)


@actions_app.command("approve")
def cmd_actions_approve(
    order_id: str = typer.Argument(..., help="Containment order UUID or unique prefix."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Approve and execute a PENDING_APPROVAL containment order."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_order_id(client, order_id)
        res = client.request("POST", f"/v1/actions/orders/{resolved}/approve")
    except WardenAPIError as exc:
        _fail(exc)
    order = res["order"]
    receipt = res.get("receipt") or {}
    console.print(
        f"[{EMERALD_DARK}]● Approved order {order['id'][:10]}[/{EMERALD_DARK}]: "
        f"{order['action']} -> {order['status']} — {receipt.get('detail', '')}"
    )


@actions_app.command("release")
def cmd_actions_release(
    order_id: str = typer.Argument(..., help="Containment order UUID or unique prefix."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Reverse an active containment order or cancel a PENDING_APPROVAL order."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_order_id(client, order_id)
        res = client.request("POST", f"/v1/actions/orders/{resolved}/release", json_body={})
    except WardenAPIError as exc:
        _fail(exc)
    order = res["order"]
    console.print(
        f"[{EMERALD_DARK}]✓ Order {order['id'][:10]} -> {order['status']}[/{EMERALD_DARK}]: "
        f"{res.get('detail', '')}"
    )


@incidents_app.command("remediate")
def cmd_incidents_remediate(
    incident_id: str = typer.Argument(..., help="Runtime incident UUID or unique prefix."),
    force: bool = typer.Option(False, "--force", help="Force PR remediation even if triaged as LIVE_DRIFT_ONLY."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Phase 4 closed-loop: hand a live incident off to Stage-2 remediation -> verified hardening PR."""
    client = _get_client(api_url)
    try:
        resolved = _resolve_incident_id(client, incident_id)
        res = client.request(
            "POST",
            f"/v1/incidents/{resolved}/remediate",
            params={"force": "true"} if force else None,
        )
    except WardenAPIError as exc:
        _fail(exc)
    console.print(
        f"[{EMERALD_DARK}]● Queued closed-loop hardening remediation[/{EMERALD_DARK}] "
        f"on {res.get('repo_slug')} ({res.get('manifest_path') or 'auto-detected'}) — "
        f"job {res.get('job_id')}."
    )


def _format_supply_chain_verdict(verdict: str | None) -> str:
    val = str(verdict or "PENDING").strip().upper()
    if val == "MALICIOUS":
        return f"[bold {CLAY}]■ MALICIOUS[/bold {CLAY}]"
    if val == "SUSPICIOUS":
        return f"[bold {OCHRE_DARK}]▲ SUSPICIOUS[/bold {OCHRE_DARK}]"
    if val == "CLEAN":
        return f"[{EMERALD_DARK}]✓ CLEAN[/{EMERALD_DARK}]"
    return f"[{INK_MUTED}]○ {val}[/{INK_MUTED}]"


def _render_supply_chain_verdicts(
    *,
    show_all: bool,
    ecosystem: str | None,
    verdict: str | None,
    q: str | None,
    limit: int,
    api_url: str | None,
) -> None:
    client = _get_client(api_url)
    params: dict[str, str] = {
        "tracked_only": "false" if show_all else "true",
        "limit": str(limit),
    }
    if ecosystem:
        params["ecosystem"] = ecosystem.strip().lower()
    if verdict:
        params["verdict"] = verdict.strip().upper()
    if q:
        params["q"] = q.strip()
    try:
        data = client.request("GET", "/v1/supply-chain/verdicts", params=params)
    except WardenAPIError as exc:
        _fail(exc)

    rows = data.get("verdicts") or []
    scope_lbl = "all global packages" if show_all else "packages tracked in this workspace"
    table = ledger_table(
        "Supply-Chain Version Guard Verdicts",
        caption=f"{len(rows)} verdict(s) · scope: {scope_lbl}",
    )
    table.add_column("VERDICT", no_wrap=True)
    table.add_column("RISK", justify="right", no_wrap=True)
    table.add_column("PACKAGE", ratio=2, min_width=20)
    table.add_column("CHECKS", no_wrap=True)
    table.add_column("SUMMARY", ratio=3, min_width=20)
    table.add_column("WHEN", no_wrap=True)

    for v in rows:
        analyzers = ["diff"]
        if v.get("used_fast_llm"):
            analyzers.append("fast")
        if v.get("used_deep_llm"):
            analyzers.append("deep")
        if v.get("detonated"):
            analyzers.append("det")
        prev_v = str(v.get("previous_version") or "").strip()
        ver_str = str(v.get("version") or "-")
        trans = f"{prev_v}->{ver_str}" if prev_v else ver_str
        eco_pkg = f"{v.get('ecosystem') or '-'}:{v.get('package_name') or '-'} ({trans})"
        table.add_row(
            _format_supply_chain_verdict(v.get("verdict")),
            str(int(v.get("risk_score") or 0)),
            eco_pkg,
            "+".join(analyzers),
            str(v.get("summary") or "-")[:90],
            relative_time(v.get("analyzed_at")),
        )
    console.print(table)


@supply_chain_app.callback()
def cmd_supply_chain_default(
    ctx: typer.Context,
    show_all: bool = typer.Option(
        False, "--all", help="Show global Supply-Chain Guard verdicts across all public OSS packages."
    ),
    ecosystem: str | None = typer.Option(None, "--ecosystem", help="npm | pypi | cargo | go | maven"),
    verdict: str | None = typer.Option(None, "--verdict", help="CLEAN | SUSPICIOUS | MALICIOUS"),
    q: str | None = typer.Option(None, "--q", help="Filter by package name, version, or summary."),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List Supply-Chain Version Guard release-diff verdicts."""
    if ctx.invoked_subcommand is None:
        _render_supply_chain_verdicts(
            show_all=show_all,
            ecosystem=ecosystem,
            verdict=verdict,
            q=q,
            limit=limit,
            api_url=api_url,
        )


@supply_chain_app.command("list")
def cmd_supply_chain_list(
    show_all: bool = typer.Option(
        False, "--all", help="Show global Supply-Chain Guard verdicts across all public OSS packages."
    ),
    ecosystem: str | None = typer.Option(None, "--ecosystem", help="npm | pypi | cargo | go | maven"),
    verdict: str | None = typer.Option(None, "--verdict", help="CLEAN | SUSPICIOUS | MALICIOUS"),
    q: str | None = typer.Option(None, "--q", help="Filter by package name, version, or summary."),
    limit: int = typer.Option(50, "--limit", min=1, max=250),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List Supply-Chain Version Guard release-diff verdicts."""
    _render_supply_chain_verdicts(
        show_all=show_all,
        ecosystem=ecosystem,
        verdict=verdict,
        q=q,
        limit=limit,
        api_url=api_url,
    )


@supply_chain_app.command("check")
def cmd_supply_chain_check(
    ecosystem: str = typer.Argument(..., help="npm | pypi | cargo | go | maven"),
    package_name: str = typer.Argument(..., help="Public OSS package name."),
    version: str = typer.Argument(..., help="Target package version to audit."),
    prev: str = typer.Option("", "--prev", help="Optional previous baseline version to diff against."),
    force: bool = typer.Option(False, "--force", help="Re-run audit even if a cached verdict exists."),
    wait: int = typer.Option(45, "--wait", min=0, max=90, help="Seconds to wait for worker analysis."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Audit a specific OSS package release diff (static + structural + AI diff review + detonation)."""
    eco = ecosystem.strip().lower()
    if eco not in {"npm", "pypi", "cargo", "go", "maven"}:
        _fail(ValueError("Ecosystem must be one of: npm, pypi, cargo, go, maven."))
    client = _get_client(api_url)
    try:
        res = client.request(
            "POST",
            "/v1/supply-chain/check",
            json_body={
                "ecosystem": eco,
                "package_name": package_name.strip(),
                "version": version.strip(),
                "previous_version": prev.strip(),
                "force": force,
                "wait_seconds": wait,
            },
            timeout=float(max(30, wait + 20)),
        )
    except WardenAPIError as exc:
        _fail(exc)

    v = res.get("verdict")
    if not isinstance(v, dict):
        console.print(
            f"[{EMERALD_DARK}]● Supply-chain audit queued[/{EMERALD_DARK}] "
            f"for {eco}:{package_name}@{version} (job {res.get('job_id') or '-'}). "
            "Re-run `warden supply-chain list --all` shortly."
        )
        return

    analyzers = ["static+structural"]
    if v.get("used_fast_llm"):
        analyzers.append("fast-llm")
    if v.get("used_deep_llm"):
        analyzers.append("deep-llm")
    if v.get("detonated"):
        analyzers.append("airgapped-detonation")

    prev_v = str(v.get("previous_version") or "").strip()
    trans = f"{prev_v} -> {v.get('version')}" if prev_v else str(v.get("version"))
    lines = [
        f"Verdict: {_format_supply_chain_verdict(v.get('verdict'))}  "
        f"(Risk: [bold]{int(v.get('risk_score') or 0)}/100[/bold] · "
        f"Confidence: {v.get('confidence') or '-'} · Source: {res.get('status', '-')})",
        f"Package: [bold]{v.get('ecosystem')}:{v.get('package_name')}[/bold]  ({trans})",
        f"Analyzers: {', '.join(analyzers)}",
    ]
    if v.get("advisory_external_id"):
        lines.append(f"Advisory ID: [bold {CLAY}]{v['advisory_external_id']}[/bold {CLAY}]")
    if v.get("summary"):
        lines.append(f"\n[bold]Summary:[/bold]\n{v['summary']}")
    if v.get("reasoning"):
        lines.append(f"\n[bold]Forensic Reasoning:[/bold]\n{str(v['reasoning'])[:1400]}")

    sigs = list(v.get("structural_signals") or []) + list(v.get("static_signals") or [])
    if sigs:
        sig_lines = "\n".join(
            f"  • [{s.get('severity', 'HIGH')}] `{s.get('rule_id', '')}` "
            f"({s.get('file_path', '')}:{s.get('line_number', 0)}): {s.get('title', '')}"
            for s in sigs[:10]
        )
        lines.append(f"\n[bold]Deterministic Signals ({len(sigs)}):[/bold]\n{sig_lines}")

    det = v.get("detonation") or {}
    if det.get("executed"):
        lines.append(
            f"\n[bold]Air-Gapped Sandbox Detonation:[/bold] "
            f"canary_reads={len(det.get('canary_secret_reads') or [])} · "
            f"network_attempts={len(det.get('network_attempts') or [])} · "
            f"process_execs={len(det.get('process_execs') or [])} · "
            f"duration={det.get('duration_ms', 0)}ms"
        )

    console.print(
        ledger_panel(
            "\n".join(lines),
            title="Supply-Chain Version Guard",
            subtitle=f"{v.get('ecosystem')}:{v.get('package_name')}@{v.get('version')}",
        )
    )


@vp_app.callback()
def cmd_vp_root(
    ctx: typer.Context,
    status: str | None = typer.Option(None, "--status", help="Filter by status (SHADOW, ACTIVE_BLOCK, PENDING_APPROVAL, RETIRED, etc.)."),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List workspace surgical virtual patches when invoked without a subcommand."""
    if ctx.invoked_subcommand is None:
        cmd_vp_list(status=status, json_out=json_out, api_url=api_url)


@vp_app.command("list")
def cmd_vp_list(
    status: str | None = typer.Option(None, "--status", help="Filter by status."),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """List surgical virtual patches, shadow/block telemetry, and target status."""
    client = _get_client(api_url)
    params: dict[str, object] = {}
    if status:
        params["status"] = status.strip().upper()
    try:
        res = client.request("GET", "/v1/virtual-patches", params=params)
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    rows = res.get("virtual_patches") or []
    if not rows:
        console.print("[dim]No surgical virtual patches found.[/dim]")
        return
    tbl = ledger_table(
        "ID", "Status", "Target", "Primitive", "Route", "Shadow (hits/req)", "Block (hits/req)", "Title"
    )
    for vp in rows:
        spec = vp.get("spec") or {}
        route = spec.get("route_exact") or spec.get("route_prefix") or "-"
        tbl.add_row(
            str(vp.get("id") or "")[:12],
            str(vp.get("status") or ""),
            f"{vp.get('enforcement_target') or ''}:{vp.get('target_key') or '-'}",
            str(spec.get("primitive") or ""),
            str(route),
            f"{vp.get('shadow_matched_benign', 0)}/{vp.get('shadow_requests_total', 0)}",
            f"{vp.get('block_matched_count', 0)}/{vp.get('block_requests_total', 0)}",
            str(vp.get("title") or "")[:44],
        )
    console.print(tbl)


@vp_app.command("show")
def cmd_vp_show(
    patch_id: str = typer.Argument(..., help="Virtual patch UUID or prefix."),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON."),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Inspect a surgical virtual patch spec, compiled artifact, and telemetry."""
    client = _get_client(api_url)
    try:
        listing = client.request("GET", "/v1/virtual-patches", params={"limit": 250})
        matches = [
            vp
            for vp in (listing.get("virtual_patches") or [])
            if str(vp.get("id") or "").startswith(patch_id.strip())
        ]
        if not matches:
            raise WardenAPIError(f"Virtual patch {patch_id!r} not found.")
        full_id = matches[0]["id"]
        res = client.request("GET", f"/v1/virtual-patches/{full_id}")
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    vp = res.get("virtual_patch") or {}
    console.print(
        ledger_panel(
            json.dumps(vp, indent=2),
            title="Surgical Virtual Patch",
            subtitle=f"{str(vp.get('id') or '')[:12]} · {vp.get('status')}",
        )
    )


@vp_app.command("create")
def cmd_vp_create(
    title: str = typer.Option(..., "--title", help="Short descriptive title."),
    primitive: str = typer.Option(..., "--primitive", help="Typed primitive (deny_header_present, deny_path_traversal, enforce_param_charset, deny_ssrf_post_dns, restrict_route_cidr, require_auth_header, deny_query_or_body_pattern, surgical_route_disable)."),
    enforcement_target: str = typer.Option("app_middleware", "--enforcement-target", help="app_middleware | cloudflare_waf | k8s_cilium_l7"),
    target: str | None = typer.Option(None, "--target", help="Target key, name, or UUID."),
    route_exact: str = typer.Option("", "--route-exact", help="Exact HTTP route path."),
    route_prefix: str = typer.Option("", "--route-prefix", help="HTTP route prefix."),
    methods: str = typer.Option("", "--methods", help="Comma-separated HTTP methods."),
    header_name: str = typer.Option("", "--header-name", help="Header name."),
    param_name: str = typer.Option("", "--param-name", help="Query or JSON param name."),
    match_value: str = typer.Option("", "--match-value", help="Optional header value substring."),
    allowed_charset: str = typer.Option("", "--allowed-charset", help="Safe charset preset for enforce_param_charset."),
    allowed_pattern: str = typer.Option("", "--allowed-pattern", help="Linear ReDoS-free regex pattern."),
    allowed_cidrs: str = typer.Option("", "--allowed-cidrs", help="Comma-separated allowed CIDRs."),
    literal_tokens: str = typer.Option("", "--literal-tokens", help="Comma-separated exploit literal tokens."),
    shadow_seconds: int = typer.Option(60, "--shadow-seconds", min=5, max=3600, help="Shadow LOG observation window in seconds."),
    ttl_seconds: int = typer.Option(86400, "--ttl", min=60, max=604800, help="Auto-expiry TTL in seconds."),
    start_shadow: bool = typer.Option(False, "--start-shadow", help="Deploy immediately into SHADOW (LOG-only) mode."),
    auto_promote: bool = typer.Option(False, "--auto-promote", help="Auto-promote to ACTIVE_BLOCK after clean shadow window (requires auto_contain target)."),
    namespace: str = typer.Option("", "--namespace", help="K8s namespace for k8s_cilium_l7."),
    pod_selector: list[str] = typer.Option([], "--pod-selector", help="K8s pod selector key=val (repeatable)."),
    service_port: int = typer.Option(8000, "--service-port", min=1, max=65535),
    host_lock: str = typer.Option("", "--host-lock", help="Cloudflare WAF host lock."),
    json_out: bool = typer.Option(False, "--json"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Create & compile a validated surgical virtual patch."""
    spec: dict[str, object] = {
        "primitive": primitive.strip().lower(),
        "shadow_duration_seconds": shadow_seconds,
        "ttl_seconds": ttl_seconds,
    }
    if route_exact.strip():
        spec["route_exact"] = route_exact.strip()
    if route_prefix.strip():
        spec["route_prefix"] = route_prefix.strip()
    if methods.strip():
        spec["methods"] = [m.strip().upper() for m in methods.split(",") if m.strip()]
    if header_name.strip():
        spec["header_name"] = header_name.strip()
    if param_name.strip():
        spec["param_name"] = param_name.strip()
    if match_value.strip():
        spec["match_value"] = match_value.strip()
    if allowed_charset.strip():
        spec["allowed_charset"] = allowed_charset.strip()
    if allowed_pattern.strip():
        spec["allowed_pattern"] = allowed_pattern.strip()
    if allowed_cidrs.strip():
        spec["allowed_cidrs"] = [c.strip() for c in allowed_cidrs.split(",") if c.strip()]
    if literal_tokens.strip():
        spec["literal_tokens"] = [t.strip() for t in literal_tokens.split(",") if t.strip()]

    sel_map: dict[str, str] = {}
    for item in pod_selector:
        if "=" not in item:
            _fail(ValueError(f"Invalid --pod-selector {item!r}; expected key=val."))
        k, v = item.split("=", 1)
        sel_map[k.strip()] = v.strip()

    client = _get_client(api_url)
    try:
        tid = client.resolve_infra_target_id(target) if target else None
        payload: dict[str, object] = {
            "title": title,
            "enforcement_target": enforcement_target.strip().lower(),
            "spec": spec,
            "start_shadow": start_shadow,
            "auto_promote": auto_promote,
            "namespace": namespace.strip(),
            "pod_selector_labels": sel_map,
            "service_port": service_port,
            "host_lock": host_lock.strip(),
        }
        if tid:
            payload["target_id"] = tid
        res = client.request("POST", "/v1/virtual-patches", json_body=payload)
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    vp = res.get("virtual_patch") or {}
    console.print(
        ledger_panel(
            f"ID: [bold]{vp.get('id')}[/bold]\nStatus: [bold]{vp.get('status')}[/bold]\n"
            f"Target: {vp.get('enforcement_target')}\nPrimitive: {(vp.get('spec') or {}).get('primitive')}",
            title="Surgical Virtual Patch Created",
            subtitle=str(vp.get("id") or "")[:12],
        )
    )


@vp_app.command("promote")
def cmd_vp_promote(
    patch_id: str = typer.Argument(..., help="Virtual patch UUID or prefix."),
    force: bool = typer.Option(False, "--force", help="Override shadow benign-hit fail-closed check."),
    json_out: bool = typer.Option(False, "--json"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Promote a shadow-tested surgical virtual patch to ACTIVE_BLOCK."""
    client = _get_client(api_url)
    try:
        listing = client.request("GET", "/v1/virtual-patches", params={"limit": 250})
        matches = [
            vp
            for vp in (listing.get("virtual_patches") or [])
            if str(vp.get("id") or "").startswith(patch_id.strip())
        ]
        if not matches:
            raise WardenAPIError(f"Virtual patch {patch_id!r} not found.")
        res = client.request(
            "POST",
            f"/v1/virtual-patches/{matches[0]['id']}/promote",
            json_body={"force": force},
        )
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    console.print(f"[bold {EMERALD_DARK}]Promoted:[/bold {EMERALD_DARK}] {res.get('detail')}")


@vp_app.command("retire")
def cmd_vp_retire(
    patch_id: str = typer.Argument(..., help="Virtual patch UUID or prefix."),
    reason: str = typer.Option("retired_by_operator", "--reason"),
    json_out: bool = typer.Option(False, "--json"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Retire and cleanly remove a surgical virtual patch from Middleware, Cloudflare WAF, or Cilium L7."""
    client = _get_client(api_url)
    try:
        listing = client.request("GET", "/v1/virtual-patches", params={"limit": 250})
        matches = [
            vp
            for vp in (listing.get("virtual_patches") or [])
            if str(vp.get("id") or "").startswith(patch_id.strip())
        ]
        if not matches:
            raise WardenAPIError(f"Virtual patch {patch_id!r} not found.")
        res = client.request(
            "POST",
            f"/v1/virtual-patches/{matches[0]['id']}/retire",
            json_body={"reason": reason},
        )
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    console.print(f"[bold]Retired:[/bold] {res.get('detail')}")


@vp_app.command("evaluate")
def cmd_vp_evaluate(
    json_out: bool = typer.Option(False, "--json"),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Trigger immediate shadow-gate, TTL-expiry, and merged-fix auto-retire evaluation."""
    client = _get_client(api_url)
    try:
        res = client.request("POST", "/v1/virtual-patches/evaluate")
    except WardenAPIError as exc:
        _fail(exc)
    if json_out:
        typer.echo(json.dumps(res, indent=2))
        return
    console.print(f"Evaluated virtual patches: {res.get('evaluated')}")


@app.command("tui")
def cmd_tui(
    dark: bool | None = typer.Option(
        None,
        "--dark/--light",
        help="Start in dark or light Mineral Editorial mode (toggle anytime with `t`).",
    ),
    api_url: str | None = typer.Option(None, "--api-url"),
) -> None:
    """Launch the thin remote Textual TUI backed live by api.freneticsecurity.com."""
    from warden_platform.cli.tui import WardenRemoteTUI

    client = _get_client(api_url)
    WardenRemoteTUI(client, dark=dark).run()


def main() -> None:
    app()
