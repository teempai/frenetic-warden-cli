"""`B · Ledger` (Mineral Editorial v2.0) remote Textual TUI for Frenetic Warden Cloud.

Thin stateless terminal console backed strictly by the Frenetic Warden Control Plane API
(`api.freneticsecurity.com`). Provides four numbered views — Repos, Infra, Threats
(all workspace threats + live AI triage + optional global intel feed), and unified Actions
(containment orders, virtual patches, verified fixes & PRs) — with live split detail panes,
full AI "why" observability, and interactive approvals.
"""

from __future__ import annotations

import asyncio
import json
import webbrowser
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rich.text import Text
from textual import events, on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.timer import Timer
from textual.widgets import Button, ContentSwitcher, DataTable, Input, Static
from textual.worker import Worker

from warden_platform.cli.client import WardenAPIClient
from warden_platform.cli.ledger_theme import (
    CLAY,
    DARK_PALETTE,
    EMERALD_DARK,
    INV_MUTED,
    INV_TEXT,
    LIGHT_PALETTE,
    OCHRE_DARK,
    SEVERITY_ORDER,
    LedgerPalette,
    classify_triage_pipeline,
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
    format_root_cause_class,
    format_severity_chip,
    format_shield_status,
    format_stack_match,
    format_threat_flags,
    format_track_label,
    format_triage_state,
    format_triage_target,
    get_palette,
    relative_time,
    render_unified_diff,
)

LEDGER_LIGHT_THEME = Theme(
    name="frenetic-ledger-light",
    primary=LIGHT_PALETTE.emerald,
    secondary=LIGHT_PALETTE.ochre,
    accent=LIGHT_PALETTE.emerald,
    foreground=LIGHT_PALETTE.ink,
    background=LIGHT_PALETTE.canvas,
    surface=LIGHT_PALETTE.surface,
    panel=LIGHT_PALETTE.subtle,
    warning=LIGHT_PALETTE.ochre,
    error=LIGHT_PALETTE.clay,
    success=LIGHT_PALETTE.emerald,
    dark=False,
    variables=LIGHT_PALETTE.css_variables(),
)

LEDGER_DARK_THEME = Theme(
    name="frenetic-ledger-dark",
    primary=DARK_PALETTE.emerald,
    secondary=DARK_PALETTE.ochre,
    accent=DARK_PALETTE.emerald,
    foreground=DARK_PALETTE.ink,
    background=DARK_PALETTE.canvas,
    surface=DARK_PALETTE.surface,
    panel=DARK_PALETTE.subtle,
    warning=DARK_PALETTE.ochre,
    error=DARK_PALETTE.clay,
    success=DARK_PALETTE.emerald,
    dark=True,
    variables=DARK_PALETTE.css_variables(),
)

_UI_PREFS_PATH = Path.home() / ".config" / "frenetic-warden" / "ui.json"
_UI_ONLY_FILTER_TOKENS = frozenset({"manual", "pipeline", "in"})


def _load_ui_dark_pref() -> bool:
    try:
        if _UI_PREFS_PATH.is_file():
            data = json.loads(_UI_PREFS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return str(data.get("theme") or "").lower() == "dark"
    except OSError:
        pass
    except ValueError:
        pass
    return False


def _save_ui_dark_pref(dark: bool) -> None:
    try:
        _UI_PREFS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _UI_PREFS_PATH.write_text(
            json.dumps({"theme": "dark" if dark else "light"}, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass

_TAB_META: list[tuple[str, str, str]] = [
    ("repos", "1", "Repos"),
    ("infra", "2", "Infra"),
    ("triage", "3", "Threats"),
    ("prs", "4", "Actions"),
]

_TAB_TABLE_IDS = {
    "repos": "#tbl-repos",
    "infra": "#tbl-infra",
    "triage": "#tbl-triage",
    "prs": "#tbl-prs",
}

_NON_THREAT_JOB_TYPES = frozenset(
    {"REPO_SNAPSHOT", "TIER1_AUDIT", "CODE_AUDIT", "BASELINE_CHECK", "ROLLOUT_PR"}
)

# Fixed-width column schemas `(key, label, width)` so columns NEVER jump or corrupt across
# 12s auto-refreshes, filter edits, state transitions, or empty/error states.
_TABLE_COLUMNS: dict[str, tuple[tuple[str, str, int], ...]] = {
    "repos": (
        ("repo", "REPOSITORY", 30),
        ("branch", "BRANCH", 12),
        ("auto_pr", "AUTO-PR (CLICK)", 24),
        ("baseline", "BASELINE", 22),
        ("updated", "UPDATED", 10),
    ),
    "infra": (
        ("status", "STATUS", 14),
        ("kind", "KIND", 12),
        ("name", "TARGET", 26),
        ("policy", "POLICY (CLICK)", 18),
        ("repo", "LINKED REPO", 22),
        ("checked", "CHECKED", 10),
    ),
    "triage": (
        ("state", "STATE / VERDICT", 15),
        ("stage", "SOURCE", 12),
        ("sev", "SEV", 10),
        ("repo", "TARGET / REPO", 22),
        ("target", "THREAT / PACKAGE", 26),
        ("fix", "TRIAGE / FIX", 17),
        ("age", "AGE", 8),
    ),
    "prs": (
        ("urgency", "URGENCY", 9),
        ("kind", "TYPE", 11),
        ("status", "STATE", 15),
        ("action", "PROCEDURE", 26),
        ("target", "TARGET / REPO", 22),
        ("why", "WHY / SUMMARY", 29),
        ("age", "AGE", 9),
    ),
}


def _parse_iso_epoch(iso_ts: Any) -> float:
    """Parse an ISO-8601 timestamp into UTC epoch seconds (0.0 if missing/unparseable)."""
    raw = str(iso_ts or "").strip()
    if not raw:
        return 0.0
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return 0.0


def _latest_iso_ts(*candidates: Any) -> tuple[str, float]:
    """Return `(raw_iso, utc_epoch)` for the most recent valid timestamp among `candidates`."""
    best_raw = ""
    best_epoch = 0.0
    fallback_raw = ""
    for cand in candidates:
        raw = str(cand or "").strip()
        if not raw:
            continue
        if not fallback_raw:
            fallback_raw = raw
        ep = _parse_iso_epoch(raw)
        if ep > best_epoch:
            best_epoch = ep
            best_raw = raw
    return (best_raw or fallback_raw), best_epoch


def _format_action_urgency(label: str, pal: LedgerPalette) -> tuple[str, str]:
    """Return `(badge_text, style)` for an Actions urgency tier (`NOW`/`REVIEW`/`OPEN`/`DONE`)."""
    u = label.upper()
    if u == "NOW":
        return "▲ NOW", f"bold {pal.clay}"
    if u == "REVIEW":
        return "● REVIEW", f"bold {pal.ochre}"
    if u == "OPEN":
        return "○ OPEN", pal.emerald
    return "· DONE", pal.ink_muted


def _cell_text(value: Any, max_width: int, *, style: str = "") -> Text:
    """Return a single-line, markup-safe, cleanly ellipsized Rich Text cell within `max_width`."""
    cleaned = " ".join(str(value if value is not None else "-").split()) or "-"
    if len(cleaned) > max_width:
        cleaned = cleaned[: max(1, max_width - 1)] + "…"
    return Text(cleaned, style=style, no_wrap=True, overflow="ellipsis")


class LedgerDataTable(DataTable):
    """Cache-safe DataTable immune to Textual 8.x deferred-width stale render caches.

    Upstream `DataTable.clear()` does not clear `_new_rows` or `_updated_cells`, and
    `_update_dimensions()` expands column widths on idle without invalidating
    `_cell_render_cache` or bumping `_update_count`, leaving headers and untouched rows
    stuck at clipped widths if a repaint occurs before `_on_idle`.
    """

    def clear(self, columns: bool = False):  # type: ignore[override]
        self._new_rows.clear()
        self._updated_cells.clear()
        self._update_count += 1
        return super().clear(columns=columns)

    def _update_dimensions(self, new_rows: Any) -> None:  # type: ignore[override]
        prev_widths = {k: col.content_width for k, col in self.columns.items()}
        super()._update_dimensions(new_rows)
        new_widths = {k: col.content_width for k, col in self.columns.items()}
        if new_widths != prev_widths:
            self._update_count += 1
            self._clear_caches()
            self.refresh()

    async def _on_click(self, event: events.Click) -> None:
        meta = event.style.meta
        clicked_row = meta.get("row")
        clicked_col = meta.get("column")
        if (
            self.id == "tbl-repos"
            and isinstance(clicked_row, int)
            and isinstance(clicked_col, int)
            and clicked_row >= 0
            and 0 <= clicked_col < len(self.ordered_columns)
            and self.ordered_columns[clicked_col].key.value == "auto_pr"
        ):
            self.move_cursor(row=clicked_row, animate=False)
            event.stop()
            app = self.app
            if isinstance(app, WardenRemoteTUI):
                app.open_auto_pr_for_row(clicked_row)
            return
        if (
            self.id == "tbl-infra"
            and isinstance(clicked_row, int)
            and isinstance(clicked_col, int)
            and clicked_row >= 0
            and 0 <= clicked_col < len(self.ordered_columns)
            and self.ordered_columns[clicked_col].key.value == "policy"
        ):
            self.move_cursor(row=clicked_row, animate=False)
            event.stop()
            app = self.app
            if isinstance(app, WardenRemoteTUI):
                app.open_infra_policy_for_row(clicked_row)
            return
        await super()._on_click(event)


class NavTab(Static):
    """Clickable numbered tab inside the obsidian Ledger top bar."""

    def __init__(self, tab_key: str, number: str, label: str, *, id: str) -> None:
        super().__init__("", id=id, classes="nav-tab")
        self.tab_key = tab_key
        self.number = number
        self.label = label
        self.count = 0
        self.is_active = False

    def set_state(
        self,
        *,
        count: int | None = None,
        active: bool | None = None,
        dark: bool = False,
    ) -> None:
        if count is not None:
            self.count = count
        if active is not None:
            self.is_active = active
            self.set_class(active, "active")
        pal = get_palette(dark)
        t = Text()
        if self.is_active:
            t.append(f" {self.number} ", style=f"bold {pal.emerald}")
            t.append(f"{self.label} ", style=f"bold {pal.ink}")
            t.append(f"{self.count} ", style=pal.emerald)
        else:
            t.append(f" {self.number} ", style=f"bold {pal.topbar_ink}")
            t.append(f"{self.label} ", style=pal.topbar_muted)
            t.append(f"{self.count} ", style=pal.ink_faint)
        self.update(t)

    def on_click(self, event: events.Click) -> None:
        event.stop()
        app = self.app
        if isinstance(app, WardenRemoteTUI):
            app.switch_tab(self.tab_key)


class ActionChip(Static):
    """Clickable F-key shortcut pill inside the bottom Ledger action bar."""

    def __init__(
        self,
        key_label: str,
        action_label: str,
        action_name: str,
        *,
        primary: bool = False,
        id: str | None = None,
    ) -> None:
        classes = "action-chip primary" if primary else "action-chip"
        super().__init__("", id=id, classes=classes)
        self.key_label = key_label
        self.action_label = action_label
        self.action_name = action_name
        self.primary = primary
        self.refresh_theme(dark=False)

    def refresh_theme(self, *, dark: bool = False) -> None:
        pal = get_palette(dark)
        t = Text()
        if self.primary:
            t.append(f" {self.key_label} ", style="bold #FFFFFF")
            t.append(f"{self.action_label} ", style="bold #FFFFFF")
        else:
            t.append(f" {self.key_label} ", style=f"bold {pal.ink}")
            t.append(f"{self.action_label} ", style=pal.ink_muted)
        self.update(t)

    def on_click(self, event: events.Click) -> None:
        event.stop()
        handler = getattr(self.app, f"action_{self.action_name}", None)
        if callable(handler):
            handler()


class HelpModal(ModalScreen[None]):
    """Mineral Editorial keyboard shortcut & architecture reference dialog (`F1` / `?`)."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close", priority=True),
        Binding("f1", "dismiss", "Close", priority=True),
        Binding("q", "dismiss", "Close"),
    ]

    DEFAULT_CSS = """
    HelpModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #help-dialog {
        width: 76;
        height: auto;
        max-height: 85%;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #help-close {
        margin-top: 1;
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: none;
    }
    """

    def compose(self) -> ComposeResult:
        box = Vertical(id="help-dialog")
        box.border_title = "■ Frenetic Warden · Keyboard & Navigation"
        box.border_subtitle = "Esc to close"
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        with box:
            yield Static(self._build_help_text(pal))
            yield Button("Close (Esc)", id="help-close")

    @staticmethod
    def _build_help_text(pal: LedgerPalette = LIGHT_PALETTE) -> Text:
        t = Text()
        rows = [
            ("1 – 4", "Switch views: 1 Repos · 2 Infra · 3 Threats · 4 Actions"),
            ("↑ / ↓ / j / k", "Move row cursor and inspect live split detail panes"),
            ("F1  or  ?", "Toggle this keyboard shortcut reference"),
            ("F2  or  s", "Scan repo (1 Repos / matched Threat), Probe (2 Infra), AI Triage (3 Threats) · s toggles sort on 4 Actions"),
            ("F3  or  Enter", "Open full-screen detail inspector (why necessary, reasoning, evidence, diff)"),
            ("F4  or  a", "Contain / Approve fix (3 Threats) · Approve order, promote v-patch, or Approve & Open PR (4 Actions)"),
            ("F5  or  o", "Open Pull Request / Remediate incident → PR (3 Threats) · View PR (4 Actions)"),
            ("F6  or  x", "Release incident / Reject fix (3 Threats) · Release order, retire v-patch, or reject patch (4 Actions)"),
            ("F7  or  /", "Toggle live filter bar (Esc clears & closes filter)"),
            ("F8  or  e", "Export SARIF 2.1.0 report for selected repository to local file"),
            ("Click POLICY / p", "Configure Auto-PR rules (1 Repos) OR Containment ladder (2 Infra)"),
            ("c   or  +", "Connect GitHub repos (1 Repos) OR Infrastructure target (2 Infra)"),
            ("b", "Enable workspace Shield telemetry & GitHub App check (observe mode) on 2 Infra"),
            ("g", "Cycle filter: 3 Threats (ALL/TRIAGING/CONFIRMED/LIVE/DRIFT/CODE/GLOBAL INTEL) · 4 Actions (ALL/APPROVAL/CONTAIN/PATCHES)"),
            ("K   (Shift+K)", "Pause / resume untrusted sandbox execution (fail-closed kill switch)"),
            ("P   (Shift+P)", "Inspect data handling & toggle anonymized vulnerability corpus opt-out"),
            ("-   or  Del", "Remove selected repo (1 Repos) OR infrastructure target (2 Infra)"),
            ("t", "Toggle Mineral Editorial Light / Dark mode (saved automatically)"),
            ("r", "Refresh all views immediately (auto-refreshes every 12s)"),
            ("F10 or  q", "Quit Frenetic Warden Ledger console"),
        ]
        for idx, (key, desc) in enumerate(rows):
            if idx:
                t.append("\n")
            t.append(f"{key:<18}", style=f"bold {pal.emerald}")
            t.append(desc, style=pal.ink)
        t.append("\n\n")
        t.append("Workflow: ", style=f"bold {pal.ink}")
        t.append(
            "1 Repos (connect & Auto-PR) → 2 Infra (Live Shield posture, air-gap canary, eBPF) "
            "→ 3 Threats (all workspace runtime, drift, code & matched CVE threats + live AI triage; g for Global Intel) "
            "→ 4 Actions (Containment Orders, Virtual Patches & Verified Code/IaC Patches/PRs).",
            style=pal.ink_muted,
        )
        return t

    @on(Button.Pressed, "#help-close")
    def _close(self) -> None:
        self.dismiss(None)


class DetailModal(ModalScreen[None]):
    """Full-screen scrollable Ledger inspector (`F3` / `Enter`)."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close", priority=True),
        Binding("f3", "dismiss", "Close", priority=True),
        Binding("q", "dismiss", "Close"),
    ]

    DEFAULT_CSS = """
    DetailModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #detail-modal-card {
        width: 90%;
        height: 86%;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #detail-modal-scroll {
        height: 1fr;
        background: $ledger-surface;
    }
    #detail-modal-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #detail-modal-close {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: none;
    }
    """

    def __init__(self, title: str, subtitle: str, body: Text) -> None:
        super().__init__()
        self._title = title
        self._subtitle = subtitle
        self._body = body

    def compose(self) -> ComposeResult:
        card = Vertical(id="detail-modal-card")
        card.border_title = f"■ {self._title}"
        card.border_subtitle = self._subtitle
        with card:
            with VerticalScroll(id="detail-modal-scroll"):
                yield Static(self._body)
            with Horizontal(id="detail-modal-footer"):
                yield Button("Close (Esc)", id="detail-modal-close")

    @on(Button.Pressed, "#detail-modal-close")
    def _close(self) -> None:
        self.dismiss(None)


class ConfirmPRModal(ModalScreen[str | None]):
    """Safe confirmation modal before pushing an Auto-PR Pull Request (`F5` / `o`)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    ConfirmPRModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #pr-dialog {
        width: 68;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #pr-buttons {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-pr-live {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-pr-dry {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
    }
    #btn-pr-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    """

    def __init__(self, fix: dict[str, Any], repo_slug: str) -> None:
        super().__init__()
        self._fix = fix
        self._repo_slug = repo_slug

    def compose(self) -> ComposeResult:
        dark = bool(getattr(self.app, "_dark_mode", False))
        pal = get_palette(dark)
        card = Vertical(id="pr-dialog")
        card.border_title = "■ Open Pull Request"
        card.border_subtitle = str(self._fix.get("id") or "")[:12]
        t = Text()
        t.append("Repository:  ", style=pal.ink_muted)
        t.append(f"{self._repo_slug}\n", style=f"bold {pal.ink}")
        t.append("Fix:         ", style=pal.ink_muted)
        t.append(f"{self._fix.get('title') or '-'}\n", style=pal.ink)
        t.append("Validation:  ", style=pal.ink_muted)
        t.append_text(format_fix_progress(self._fix.get("validation_status"), on_dark=dark))
        t.append("\nReview:      ", style=pal.ink_muted)
        t.append_text(format_review_status(self._fix.get("review_status"), on_dark=dark))
        t.append(
            "\n\nChoose Open PR (Live) to push a Pull Request via the Frenetic Warden Auto-PR App, "
            "or run a dry-run check first.",
            style=pal.ink_muted,
        )
        with card:
            yield Static(t)
            with Horizontal(id="pr-buttons"):
                yield Button("Open PR (Live)", id="btn-pr-live")
                yield Button("Dry Run", id="btn-pr-dry")
                yield Button("Cancel", id="btn-pr-cancel")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-pr-live")
    def _live(self) -> None:
        self.dismiss("live")

    @on(Button.Pressed, "#btn-pr-dry")
    def _dry(self) -> None:
        self.dismiss("dry_run")

    @on(Button.Pressed, "#btn-pr-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)


class RepoPolicyModal(ModalScreen[dict[str, Any] | None]):
    """Guided in-list Auto-PR wizard: Step 1 GitHub Auto-PR setup (if needed) → Step 2 Auto-PR rules."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    RepoPolicyModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #policy-dialog {
        width: 78;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #step-setup, #step-rules {
        height: auto;
    }
    #setup-url-box {
        margin-top: 1;
        padding: 1;
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-line;
        height: auto;
    }
    #setup-status {
        margin-top: 1;
        color: $ledger-ochre;
        height: auto;
    }
    #setup-primary-row {
        height: auto;
        margin-top: 1;
    }
    #btn-setup-browser {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-setup-continue {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: none;
    }
    #setup-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-setup-skip {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
    }
    #btn-setup-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    #rules-status-row {
        height: auto;
        align-vertical: middle;
    }
    #rules-github-status {
        width: 1fr;
    }
    #btn-rules-back-setup {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    .policy-section {
        margin-top: 1;
        color: $ledger-ink-muted;
        text-style: bold;
    }
    .policy-row {
        height: auto;
        margin-top: 0;
    }
    .policy-opt {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
        min-width: 18;
    }
    .policy-opt.selected {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: solid $ledger-btn-inv-bg;
        text-style: bold;
    }
    #policy-warn {
        margin-top: 1;
        color: $ledger-ochre;
    }
    #policy-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-policy-save {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-policy-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    """

    def __init__(self, repo: dict[str, Any], *, api: WardenAPIClient | None = None) -> None:
        super().__init__()
        self._repo = repo
        self._api = api
        self._repo_id: str = str(repo.get("id") or "")
        self._slug: str = str(repo.get("github_slug") or "-")
        self._mode: str = str(repo.get("auto_pr_mode") or "observe").lower()
        if self._mode not in {"observe", "safe_deps", "full"}:
            self._mode = "observe"
        self._draft: bool = bool(repo.get("auto_pr_draft", True))
        self._enabled: bool = bool(repo.get("enabled", True))
        self._has_auto_pr_app: bool = bool(repo.get("rollout_installation_id"))
        self._came_from_setup: bool = not self._has_auto_pr_app
        self._step: str = "rules" if self._has_auto_pr_app else "setup"
        self._install_url: str = ""
        self._setup_requested: bool = False

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        card = Vertical(id="policy-dialog")
        card.border_title = "■ Auto-PR Setup · Step 1 of 2" if self._step == "setup" else "■ Auto-PR Rules"
        card.border_subtitle = self._slug

        setup_intro = Text()
        setup_intro.append("Connect GitHub Auto-PR for ", style=pal.ink)
        setup_intro.append(self._slug, style=f"bold {pal.ink}")
        setup_intro.append(".\n", style=pal.ink)
        setup_intro.append(
            "Your read-only Core App handles scanning. Install the separate opt-in Auto-PR GitHub App "
            "on this repository so Warden can push verified fix branches and open Pull Requests.",
            style=pal.ink_muted,
        )

        with card:
            with Vertical(id="step-setup"):
                yield Static(setup_intro)
                yield Static(
                    Text("Generating signed GitHub Auto-PR setup link…", style=pal.ink_muted),
                    id="setup-url-box",
                )
                with Horizontal(id="setup-primary-row"):
                    yield Button("Open GitHub Setup in Browser", id="btn-setup-browser", disabled=True)
                    yield Button("I've Connected It — Continue →", id="btn-setup-continue")
                yield Static("", id="setup-status")
                with Horizontal(id="setup-footer"):
                    yield Button("Configure Rules Anyway →", id="btn-setup-skip")
                    yield Button("Cancel (Esc)", id="btn-setup-cancel")

            with Vertical(id="step-rules"):
                with Horizontal(id="rules-status-row"):
                    yield Static("", id="rules-github-status")
                    yield Button("← Connect GitHub", id="btn-rules-back-setup")
                yield Static("Auto-PR mode", classes="policy-section")
                with Horizontal(classes="policy-row"):
                    yield Button("Off (observe)", id="btn-mode-observe", classes="policy-opt")
                    yield Button("Safe deps", id="btn-mode-safe_deps", classes="policy-opt")
                    yield Button("Full fixes", id="btn-mode-full", classes="policy-opt")
                yield Static("Pull request state", classes="policy-section")
                with Horizontal(classes="policy-row"):
                    yield Button("Draft PRs", id="btn-draft-true", classes="policy-opt")
                    yield Button("Ready for review", id="btn-draft-false", classes="policy-opt")
                yield Static("Repository monitoring", classes="policy-section")
                with Horizontal(classes="policy-row"):
                    yield Button("Enabled", id="btn-enabled-true", classes="policy-opt")
                    yield Button("Paused", id="btn-enabled-false", classes="policy-opt")
                yield Static("", id="policy-warn")
                with Horizontal(id="policy-footer"):
                    yield Button("Save Rules", id="btn-policy-save")
                    yield Button("Cancel (Esc)", id="btn-policy-cancel")

    def on_mount(self) -> None:
        self._sync_step_visibility()
        self._sync_buttons()
        if self._step == "setup":
            self._ensure_setup_link()

    def _sync_step_visibility(self) -> None:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        card = self.query_one("#policy-dialog", Vertical)
        self.query_one("#step-setup", Vertical).display = self._step == "setup"
        self.query_one("#step-rules", Vertical).display = self._step == "rules"
        if self._step == "setup":
            card.border_title = "■ Auto-PR Setup · Step 1 of 2"
        elif self._came_from_setup:
            card.border_title = "■ Auto-PR Setup · Step 2 of 2 (Choose Rules)"
        else:
            card.border_title = "■ Auto-PR Rules"

        status_line = Text()
        status_line.append("GitHub Auto-PR:  ", style=pal.ink_muted)
        if self._has_auto_pr_app:
            status_line.append("● Connected (ready to open PRs)", style=pal.emerald)
        else:
            status_line.append("○ Not connected yet (read-only)", style=pal.ochre)
        self.query_one("#rules-github-status", Static).update(status_line)
        self.query_one("#btn-rules-back-setup", Button).display = not self._has_auto_pr_app

    def _ensure_setup_link(self) -> None:
        if self._setup_requested or self._api is None:
            if self._api is None:
                pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
                self.query_one("#setup-url-box", Static).update(
                    Text("Run `warden connect --app rollout` to connect GitHub Auto-PR.", style=pal.ink_muted)
                )
            return
        self._setup_requested = True
        self.run_worker(self._fetch_auto_pr_install_url())

    async def _fetch_auto_pr_install_url(self) -> None:
        assert self._api is not None
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        box = self.query_one("#setup-url-box", Static)
        open_btn = self.query_one("#btn-setup-browser", Button)
        try:
            res = await asyncio.to_thread(
                self._api.request,
                "POST",
                "/v1/github/connect",
                json_body={"app_kind": "rollout_write"},
            )
            url = str(res.get("install_url") or "")
            expires = str(res.get("expires_at") or "")
            if not url:
                raise RuntimeError("API did not return a GitHub setup URL.")
            self._install_url = url
            open_btn.disabled = False
            t = Text()
            t.append("1. Click ", style=pal.ink)
            t.append("Open GitHub Setup in Browser", style=f"bold {pal.emerald}")
            t.append(" and select ", style=pal.ink)
            t.append(self._slug, style=f"bold {pal.ink}")
            t.append(".\n2. Return here and click ", style=pal.ink)
            t.append("I've Connected It — Continue →", style=f"bold {pal.ink}")
            t.append(" to choose your Auto-PR rules.\n\n", style=pal.ink)
            t.append("URL: ", style=pal.ink_muted)
            t.append(url, style=f"bold {pal.emerald}")
            if expires:
                t.append(f"\nExpires: {expires}", style=pal.ink_muted)
            box.update(t)
        except Exception as exc:
            self._install_url = ""
            open_btn.disabled = True
            self._setup_requested = False
            box.update(Text(f"✗ Failed to generate GitHub setup link: {exc}", style=f"bold {pal.clay}"))

    async def _verify_connected_and_continue(self) -> None:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        status_box = self.query_one("#setup-status", Static)
        if self._api is None:
            self._step = "rules"
            self._sync_step_visibility()
            self._sync_buttons()
            return
        status_box.update(Text("Checking GitHub Auto-PR connection…", style=pal.ink_muted))
        try:
            data = await asyncio.to_thread(self._api.request, "GET", "/v1/repos")
            repos = (data.get("repos") or []) if isinstance(data, dict) else []
            matched = next(
                (
                    r
                    for r in repos
                    if str(r.get("id") or "") == self._repo_id
                    or str(r.get("github_slug") or "").lower() == self._slug.lower()
                ),
                None,
            )
            if matched and matched.get("rollout_installation_id"):
                self._has_auto_pr_app = True
                if self._mode == "observe":
                    self._mode = "safe_deps"
                self._step = "rules"
                self._sync_step_visibility()
                self._sync_buttons()
                return
            status_box.update(
                Text(
                    "Not detected on GitHub yet — finish installing the Auto-PR app on this repo, "
                    "then click Continue again (or click 'Configure Rules Anyway →').",
                    style=pal.ochre,
                )
            )
        except Exception as exc:
            status_box.update(Text(f"✗ Connection check failed: {exc}", style=f"bold {pal.clay}"))

    def _sync_buttons(self) -> None:
        for m in ("observe", "safe_deps", "full"):
            self.query_one(f"#btn-mode-{m}", Button).set_class(self._mode == m, "selected")
        self.query_one("#btn-draft-true", Button).set_class(self._draft, "selected")
        self.query_one("#btn-draft-false", Button).set_class(not self._draft, "selected")
        self.query_one("#btn-enabled-true", Button).set_class(self._enabled, "selected")
        self.query_one("#btn-enabled-false", Button).set_class(not self._enabled, "selected")

        warn = self.query_one("#policy-warn", Static)
        if self._mode != "observe" and not self._has_auto_pr_app:
            warn.update(
                "GitHub Auto-PR is not connected yet — click '← Connect GitHub' above so Warden can open PRs."
            )
        elif self._mode == "safe_deps":
            warn.update("Safe deps: automatically opens PRs for dependency/lockfile bumps only (blocks code, CI & scripts).")
        elif self._mode == "full":
            warn.update("Full fixes: automatically opens PRs for both dependency updates and verified code/IaC patches.")
        else:
            warn.update("Off (observe): read-only scanning & triage only — never pushes branches or opens PRs.")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-setup-browser")
    def _open_setup_browser(self) -> None:
        if self._install_url:
            webbrowser.open(self._install_url)

    @on(Button.Pressed, "#btn-setup-continue")
    def _continue_from_setup(self) -> None:
        self.run_worker(self._verify_connected_and_continue())

    @on(Button.Pressed, "#btn-setup-skip")
    def _skip_to_rules(self) -> None:
        self._step = "rules"
        self._sync_step_visibility()
        self._sync_buttons()

    @on(Button.Pressed, "#btn-rules-back-setup")
    def _back_to_setup(self) -> None:
        self._step = "setup"
        self._sync_step_visibility()
        self._ensure_setup_link()

    @on(Button.Pressed, "#btn-setup-cancel")
    def _cancel_setup(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-mode-observe")
    def _set_observe(self) -> None:
        self._mode = "observe"
        self._sync_buttons()

    @on(Button.Pressed, "#btn-mode-safe_deps")
    def _set_safe_deps(self) -> None:
        self._mode = "safe_deps"
        self._sync_buttons()

    @on(Button.Pressed, "#btn-mode-full")
    def _set_full(self) -> None:
        self._mode = "full"
        self._sync_buttons()

    @on(Button.Pressed, "#btn-draft-true")
    def _set_draft_true(self) -> None:
        self._draft = True
        self._sync_buttons()

    @on(Button.Pressed, "#btn-draft-false")
    def _set_draft_false(self) -> None:
        self._draft = False
        self._sync_buttons()

    @on(Button.Pressed, "#btn-enabled-true")
    def _set_enabled_true(self) -> None:
        self._enabled = True
        self._sync_buttons()

    @on(Button.Pressed, "#btn-enabled-false")
    def _set_enabled_false(self) -> None:
        self._enabled = False
        self._sync_buttons()

    @on(Button.Pressed, "#btn-policy-save")
    def _save(self) -> None:
        self.dismiss(
            {
                "auto_pr_mode": self._mode,
                "auto_pr_draft": self._draft,
                "enabled": self._enabled,
            }
        )

    @on(Button.Pressed, "#btn-policy-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)


class RemoveRepoModal(ModalScreen[bool]):
    """Safe confirmation modal before removing a repository from the active workspace (`-` / `Del`)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    RemoveRepoModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #remove-repo-dialog {
        width: 74;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #remove-repo-note {
        margin-top: 1;
        padding: 1;
        background: $ledger-subtle;
        color: $ledger-ink-muted;
        border: solid $ledger-line;
        height: auto;
    }
    #remove-repo-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-remove-confirm {
        background: #A83226;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-remove-cancel {
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    """

    def __init__(
        self,
        repo: dict[str, Any],
        *,
        quota: tuple[int, int | None] = (0, None),
    ) -> None:
        super().__init__()
        self._repo = repo
        self._slug = str(repo.get("github_slug") or repo.get("id") or "-")
        self._quota = quota

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        used, max_r = self._quota
        card = Vertical(id="remove-repo-dialog")
        card.border_title = "■ Remove Repository"
        card.border_subtitle = self._slug

        body = Text()
        body.append("Remove ", style=pal.ink)
        body.append(self._slug, style=f"bold {pal.ink}")
        body.append(" from this workspace?\n\n", style=pal.ink)
        body.append("• Deletes ", style=f"bold {pal.clay}")
        body.append(
            "stored dependencies, triage findings, verified fixes, and baseline history for this repository.\n",
            style=pal.ink,
        )
        if max_r is not None:
            new_used = max(0, used - 1)
            body.append("• Frees a workspace slot ", style=f"bold {pal.emerald}")
            body.append(f"({new_used} / {max_r} repos after removal).\n", style=pal.ink)
        body.append("• Opts out of auto-sync: ", style=f"bold {pal.ink}")
        body.append(
            "future Connect / installation syncs will skip this repo automatically. "
            "You can restore it anytime from Add repo (c) or `warden repos restore`.",
            style=pal.ink_muted,
        )

        note = Text()
        note.append("GitHub permissions note: ", style=f"bold {pal.ink}")
        note.append(
            "Pushes stop scanning immediately. To also revoke GitHub-side permissions, "
            "deselect this repository in your GitHub App installation settings.",
            style=pal.ink_muted,
        )

        with card:
            yield Static(body)
            yield Static(note, id="remove-repo-note")
            with Horizontal(id="remove-repo-footer"):
                yield Button("Remove Repository", id="btn-remove-confirm")
                yield Button("Cancel (Esc)", id="btn-remove-cancel")

    def on_mount(self) -> None:
        self.query_one("#btn-remove-cancel", Button).focus()

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-remove-confirm")
    def _confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#btn-remove-cancel")
    def _cancel(self) -> None:
        self.dismiss(False)


class ConnectRepoModal(ModalScreen[bool]):
    """Connect / add GitHub repositories via the signed Two-App installation handshake (`c` / `+`)."""

    BINDINGS = [Binding("escape", "close_modal", "Close", priority=True)]

    DEFAULT_CSS = """
    ConnectRepoModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #connect-dialog {
        width: 82;
        height: auto;
        max-height: 94%;
        overflow-y: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #connect-actions {
        height: auto;
        margin-top: 1;
    }
    #btn-connect-core {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-connect-rollout {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    #connect-url-box {
        margin-top: 1;
        padding: 1;
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-line;
        height: auto;
    }
    #connect-ignored-section {
        margin-top: 1;
        padding: 1;
        background: $ledger-subtle;
        border: solid $ledger-line;
        height: auto;
    }
    .ignored-repo-row {
        height: auto;
        align-vertical: middle;
        margin-top: 0;
    }
    .ignored-repo-slug {
        width: 1fr;
        color: $ledger-ink;
    }
    .btn-restore-ignored {
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        min-width: 12;
    }
    #connect-ignored-status {
        margin-top: 1;
        color: $ledger-ink-muted;
        height: auto;
    }
    #connect-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-connect-browser {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: none;
        margin-right: 1;
    }
    #btn-connect-done {
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    """

    def __init__(
        self,
        api: WardenAPIClient,
        *,
        workspace_label: str,
        quota_label: str,
        auto_start: str | None = None,
        ignored_repos: list[dict[str, Any]] | None = None,
        contribute_corpus: bool | None = None,
    ) -> None:
        super().__init__()
        self._api = api
        self._workspace_label = workspace_label
        self._quota_label = quota_label
        self._auto_start = auto_start
        self._ignored_repos: list[dict[str, Any]] = list(ignored_repos or [])
        self._contribute_corpus = contribute_corpus
        self._restore_map: dict[str, str] = {}
        self._install_url: str = ""
        self._did_connect: bool = False

    def on_mount(self) -> None:
        if self._auto_start in {"core_readonly", "rollout_write"}:
            self._start_handshake(self._auto_start)

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        card = Vertical(id="connect-dialog")
        card.border_title = "■ Connect GitHub Repositories"
        card.border_subtitle = f"{self._workspace_label} · {self._quota_label}"
        intro = Text()
        intro.append("Add repositories by installing or updating the GitHub App for ", style=pal.ink)
        intro.append(self._workspace_label, style=f"bold {pal.ink}")
        intro.append(".\n", style=pal.ink)
        intro.append("• Core App ", style=f"bold {pal.emerald}")
        intro.append("(read-only): select repositories to monitor, scan, and triage.\n", style=pal.ink_muted)
        intro.append("• Auto-PR App ", style=f"bold {pal.ink}")
        intro.append("(opt-in writes): required only for repositories where you enable Auto-PR.\n", style=pal.ink_muted)
        intro.append("• Privacy: ", style=f"bold {pal.ink}")
        corpus_txt = (
            "OFF (opted out)"
            if self._contribute_corpus is False
            else "ON (Shift+P to opt out)"
        )
        intro.append(
            f"Ephemeral EU (Helsinki) analysis only; corpus {corpus_txt}.",
            style=pal.ink_muted,
        )
        with card:
            yield Static(intro)
            with Horizontal(id="connect-actions"):
                yield Button("Add / Select Repos (Core App)", id="btn-connect-core")
                yield Button("Connect Auto-PR App (GitHub)", id="btn-connect-rollout")
            yield Static(
                Text("Choose an app above to generate a signed one-time GitHub install link.", style=pal.ink_muted),
                id="connect-url-box",
            )
            if self._ignored_repos:
                with Vertical(id="connect-ignored-section"):
                    hdr = Text()
                    hdr.append("Opted-out repositories ", style=f"bold {pal.ink}")
                    hdr.append(
                        f"({len(self._ignored_repos)} skipped by auto-sync)",
                        style=pal.ink_muted,
                    )
                    yield Static(hdr)
                    shown_ignored = self._ignored_repos[:6]
                    for idx, item in enumerate(shown_ignored):
                        slug = str(item.get("display_slug") or item.get("github_slug") or "").strip()
                        if not slug:
                            continue
                        btn_id = f"btn-restore-ignored-{idx}"
                        self._restore_map[btn_id] = slug
                        with Horizontal(classes="ignored-repo-row"):
                            yield Static(slug, classes="ignored-repo-slug")
                            yield Button("Restore", id=btn_id, classes="btn-restore-ignored")
                    if len(self._ignored_repos) > len(shown_ignored):
                        more = len(self._ignored_repos) - len(shown_ignored)
                        yield Static(
                            Text(
                                f"+{more} more opted-out repo(s) — run `warden repos ignored` to list all.",
                                style=pal.ink_muted,
                            )
                        )
                    yield Static("", id="connect-ignored-status")
            with Horizontal(id="connect-footer"):
                yield Button("Open in Browser", id="btn-connect-browser", disabled=True)
                yield Button("Done & Refresh (Esc)", id="btn-connect-done")

    def action_close_modal(self) -> None:
        self.dismiss(self._did_connect)

    @on(Button.Pressed, "#btn-connect-core")
    def _connect_core(self) -> None:
        self._start_handshake("core_readonly")

    @on(Button.Pressed, "#btn-connect-rollout")
    def _connect_rollout(self) -> None:
        self._start_handshake("rollout_write")

    def _start_handshake(self, app_kind: str) -> None:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        box = self.query_one("#connect-url-box", Static)
        box.update(Text("Generating signed GitHub installation handshake…", style=pal.ink_muted))
        self.run_worker(self._fetch_install_url(app_kind))

    async def _fetch_install_url(self, app_kind: str) -> None:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        box = self.query_one("#connect-url-box", Static)
        open_btn = self.query_one("#btn-connect-browser", Button)
        try:
            res = await asyncio.to_thread(
                self._api.request,
                "POST",
                "/v1/github/connect",
                json_body={"app_kind": app_kind},
            )
            url = str(res.get("install_url") or "")
            slug = str(res.get("app_slug") or app_kind)
            expires = str(res.get("expires_at") or "")
            if not url:
                raise RuntimeError("API did not return an install_url.")
            self._install_url = url
            self._did_connect = True
            open_btn.disabled = False
            t = Text()
            t.append(f"App:      {slug} ({app_kind})\n", style=f"bold {pal.ink}")
            t.append("Open URL: ", style=pal.ink_muted)
            t.append(url, style=f"bold {pal.emerald}")
            if expires:
                t.append(f"\nExpires:  {expires}", style=pal.ink_muted)
            t.append(
                "\n\nOpen this URL in the Chrome profile signed in to your GitHub org, "
                "select repositories, then click Done & Refresh.",
                style=pal.ink_muted,
            )
            box.update(t)
        except Exception as exc:
            self._install_url = ""
            open_btn.disabled = True
            box.update(Text(f"✗ Failed to start GitHub connect: {exc}", style=f"bold {pal.clay}"))

    @on(Button.Pressed, "#btn-connect-browser")
    def _open_browser(self) -> None:
        if self._install_url:
            webbrowser.open(self._install_url)

    @on(Button.Pressed, ".btn-restore-ignored")
    def _on_restore_ignored(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        slug = self._restore_map.get(btn_id)
        if not slug:
            return
        event.button.disabled = True
        event.button.label = "Restoring…"
        self.run_worker(self._do_restore_ignored(btn_id, slug))

    async def _do_restore_ignored(self, btn_id: str, slug: str) -> None:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        status_lbl = self.query_one("#connect-ignored-status", Static)
        btn = self.query_one(f"#{btn_id}", Button)
        try:
            res = await asyncio.to_thread(
                self._api.request,
                "POST",
                "/v1/repos/restore",
                json_body={"github_slug": slug},
            )
            self._did_connect = True
            btn.label = "✓ Restored"
            btn.disabled = True
            if res.get("reconnected"):
                status_lbl.update(
                    Text(f"✓ Restored and reconnected {slug}.", style=f"bold {pal.emerald}")
                )
            else:
                status_lbl.update(
                    Text(
                        f"✓ Cleared opt-out for {slug}. Re-select it in GitHub if needed.",
                        style=f"bold {pal.emerald}",
                    )
                )
        except Exception as exc:
            btn.label = "Restore"
            btn.disabled = False
            status_lbl.update(Text(f"✗ Restore failed for {slug}: {exc}", style=f"bold {pal.clay}"))

    @on(Button.Pressed, "#btn-connect-done")
    def _done(self) -> None:
        self.dismiss(self._did_connect)


class ConnectInfraModal(ModalScreen[dict[str, Any] | None]):
    """Easy multi-tenant infrastructure onboarding (`c` / `+` on 2 Infra).

    Three streamlined flows usable identically by every workspace:
      1. Kubernetes Cluster (1-command outbound agent: posture + optional Tetragon eBPF)
      2. UpCloud Account (1 read-only token auto-discovers all LBs, Managed PG DBs & UKS clusters)
      3. Single Target (HTTPS endpoint / UpCloud LB / UpCloud PG / standalone eBPF / Telemetry / GitHub App)
    """

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    ConnectInfraModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #infra-connect-dialog {
        width: 84;
        height: auto;
        max-height: 92%;
        overflow-y: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    .infra-kind-row {
        height: auto;
        margin-top: 0;
    }
    .infra-kind-btn {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
        min-width: 14;
    }
    .infra-kind-btn.selected {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: solid $ledger-btn-inv-bg;
        text-style: bold;
    }
    .infra-field-label {
        margin-top: 1;
        color: $ledger-ink-muted;
        text-style: bold;
    }
    .infra-help-note {
        margin-top: 1;
        color: $ledger-ink-muted;
    }
    #infra-connect-status {
        margin-top: 1;
        height: auto;
    }
    #infra-connect-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-infra-save {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-infra-bootstrap-modal {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
    }
    #btn-infra-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    """

    _FLOWS: tuple[tuple[str, str], ...] = (
        ("k8s_agent", "K8s Cluster"),
        ("upcloud_auto", "Cloud Auto-Discover"),
        ("pg_agent", "In-VPC PG Agent"),
        ("single", "HTTPS / Single"),
    )

    _CLOUD_PROVIDERS: tuple[tuple[str, str], ...] = (
        ("upcloud", "UpCloud"),
        ("aws", "AWS"),
        ("gcp", "GCP"),
        ("azure", "Azure"),
    )

    _SINGLE_KINDS: tuple[tuple[str, str], ...] = (
        ("upcloud_lb", "HTTPS / LB"),
        ("upcloud_pg", "UpCloud PG"),
        ("ebpf_sensor", "App / eBPF"),
        ("app_telemetry", "Telemetry"),
        ("github_app", "GitHub App"),
    )

    def __init__(self, *, default_repo_id: str | None = None) -> None:
        super().__init__()
        self._flow: str = "k8s_agent"
        self._cloud: str = "upcloud"
        self._kind: str = "upcloud_lb"
        self._mode: str = "observe"
        self._include_ebpf: bool = True
        self._enforce_ebpf: bool = False
        self._default_repo_id = default_repo_id

    def compose(self) -> ComposeResult:
        card = Vertical(id="infra-connect-dialog")
        card.border_title = "■ Connect Live Infrastructure"
        card.border_subtitle = "1-command K8s / PG agents · UpCloud / AWS / GCP / Azure auto-discovery"
        with card:
            yield Static("Setup method", classes="infra-field-label")
            with Horizontal(classes="infra-kind-row"):
                for fid, lbl in self._FLOWS:
                    yield Button(lbl, id=f"btn-flow-{fid}", classes="infra-kind-btn")

            # Flow 1: 1-Command Outbound K8s Agent
            with Vertical(id="pane-flow-k8s_agent"):
                yield Static(
                    "Deploys a read-only outbound agent (zero inbound ports, zero Secrets RBAC). "
                    "Works on UKS, EKS, GKE, AKS, and bare-metal.",
                    classes="infra-help-note",
                )
                yield Static("Cluster name", classes="infra-field-label")
                yield Input(placeholder="e.g. prod-uks or eks-eu-central", id="inp-k8s-name")
                yield Static("Namespaces to watch (blank = auto-discover all app namespaces)", classes="infra-field-label")
                yield Input(placeholder="e.g. production,payments (or leave blank)", id="inp-k8s-ns")
                yield Static("Repo manifest path (optional, for Git-vs-Live drift & Auto-PRs)", classes="infra-field-label")
                yield Input(placeholder="e.g. infra/upcloud/k8s/platform.yaml", id="inp-k8s-manifest")
                yield Static("Runtime eBPF sensor (Cilium Tetragon)", classes="infra-field-label")
                with Horizontal(classes="infra-kind-row"):
                    yield Button("Posture + Tetragon eBPF", id="btn-ebpf-on", classes="infra-kind-btn")
                    yield Button("Posture only", id="btn-ebpf-off", classes="infra-kind-btn")
                yield Static("Tetragon kernel enforcement (zero-FP metadata SSRF / sandbox egress)", classes="infra-field-label")
                with Horizontal(classes="infra-kind-row"):
                    yield Button("Audit only (Default)", id="btn-enf-audit", classes="infra-kind-btn")
                    yield Button("Enforce (Sigkill)", id="btn-enf-enforce", classes="infra-kind-btn")

            # Flow 2: Multi-Cloud Auto-Discovery (UpCloud / AWS / GCP / Azure)
            with Vertical(id="pane-flow-upcloud_auto"):
                yield Static("Cloud provider (strictly read-only discovery, credentials AES-256-GCM encrypted)", classes="infra-field-label")
                with Horizontal(classes="infra-kind-row"):
                    for cid, clbl in self._CLOUD_PROVIDERS:
                        yield Button(clbl, id=f"btn-cloud-{cid}", classes="infra-kind-btn")
                yield Static("Scope (AWS Region / GCP Project ID / Azure Subscription ID — blank for UpCloud)", classes="infra-field-label")
                yield Input(placeholder="e.g. eu-north-1 (AWS) or my-gcp-proj or Azure subscription UUID", id="inp-cloud-scope")
                yield Static("Access Key ID / Client ID (AWS Access Key ID or Azure Client ID — blank for UpCloud/GCP token)", classes="infra-field-label")
                yield Input(placeholder="AKIA... (AWS) or Azure client_id", id="inp-cloud-id")
                yield Static("Read-only API Token / Secret Key (UpCloud token, AWS secret, GCP/Azure token)", classes="infra-field-label")
                yield Input(placeholder="Paste read-only token or secret key", password=True, id="inp-upcloud-token")
                yield Static("Repo manifest path (optional, for Auto-PRs)", classes="infra-field-label")
                yield Input(placeholder="e.g. infra/upcloud/k8s/platform.yaml", id="inp-upcloud-manifest")

            # Flow 3: In-VPC PostgreSQL Catalog Posture Agent
            with Vertical(id="pane-flow-pg_agent"):
                yield Static(
                    "Monitors Forced RLS, non-bypass roles, TLS, and public schema grants from inside your VPC "
                    "(ZERO table SELECTs, ZERO DB credentials ever leave your cluster).",
                    classes="infra-help-note",
                )
                yield Static("PostgreSQL target name", classes="infra-field-label")
                yield Input(placeholder="e.g. prod-pg-rls", id="inp-pg-name")
                yield Static("Local K8s Secret name holding WARDEN_PG_DSN", classes="infra-field-label")
                yield Input(value="warden-pg-posture-dsn", id="inp-pg-secret")
                yield Static("Tenant tables requiring Forced RLS (blank = auto-discover `tenant_id` tables)", classes="infra-field-label")
                yield Input(placeholder="e.g. repos,jobs,fixes (or leave blank)", id="inp-pg-tables")

            # Flow 4: Single Target (HTTPS / LB / PG / Standalone App & eBPF / Telemetry / GitHub App)
            with Vertical(id="pane-flow-single"):
                yield Static("Target type", classes="infra-field-label")
                with Horizontal(classes="infra-kind-row"):
                    for k, lbl in self._SINGLE_KINDS[:3]:
                        yield Button(lbl, id=f"btn-kind-{k}", classes="infra-kind-btn")
                with Horizontal(classes="infra-kind-row"):
                    for k, lbl in self._SINGLE_KINDS[3:]:
                        yield Button(lbl, id=f"btn-kind-{k}", classes="infra-kind-btn")
                yield Static("Target display name", classes="infra-field-label")
                yield Input(placeholder="e.g. prod-https-lb or my-app-events", id="inp-infra-name")
                yield Static("Public HTTPS Endpoint URL (optional for HTTPS / LB)", classes="infra-field-label")
                yield Input(placeholder="https://api.example.com", id="inp-infra-endpoint")
                yield Static("Health check path (default /healthz)", classes="infra-field-label")
                yield Input(value="/healthz", id="inp-infra-health-path")
                yield Static("UpCloud Resource UUID (LB or Managed PG UUID, optional)", classes="infra-field-label")
                yield Input(placeholder="0a1b2c3d-...", id="inp-infra-uuid")
                yield Static("Read-only API token (optional, AES-256-GCM encrypted)", classes="infra-field-label")
                yield Input(placeholder="Leave blank for public HTTPS probe or app/eBPF sensor", password=True, id="inp-infra-token")
                yield Static("Manifest path in linked repo (optional)", classes="infra-field-label")
                yield Input(placeholder="infra/upcloud/k8s/platform.yaml", id="inp-infra-manifest")

            yield Static("Containment policy", classes="infra-field-label")
            with Horizontal(classes="infra-kind-row"):
                yield Button("Observe only", id="btn-imode-observe", classes="infra-kind-btn")
                yield Button("Auto-contain", id="btn-imode-auto_contain", classes="infra-kind-btn")
            yield Static("", id="infra-connect-status")
            with Horizontal(id="infra-connect-footer"):
                yield Button("Enable Workspace Shield", id="btn-infra-bootstrap-modal")
                yield Button("Connect", id="btn-infra-save")
                yield Button("Cancel (Esc)", id="btn-infra-cancel")

    def on_mount(self) -> None:
        self._sync_selection()

    def _sync_selection(self) -> None:
        for fid, _ in self._FLOWS:
            self.query_one(f"#btn-flow-{fid}", Button).set_class(self._flow == fid, "selected")
            self.query_one(f"#pane-flow-{fid}", Vertical).display = self._flow == fid
        for cid, _ in self._CLOUD_PROVIDERS:
            self.query_one(f"#btn-cloud-{cid}", Button).set_class(self._cloud == cid, "selected")
        for k, _ in self._SINGLE_KINDS:
            self.query_one(f"#btn-kind-{k}", Button).set_class(self._kind == k, "selected")
        self.query_one("#btn-ebpf-on", Button).set_class(self._include_ebpf, "selected")
        self.query_one("#btn-ebpf-off", Button).set_class(not self._include_ebpf, "selected")
        self.query_one("#btn-enf-audit", Button).set_class(not self._enforce_ebpf, "selected")
        self.query_one("#btn-enf-enforce", Button).set_class(self._enforce_ebpf, "selected")
        self.query_one("#btn-imode-observe", Button).set_class(self._mode == "observe", "selected")
        self.query_one("#btn-imode-auto_contain", Button).set_class(self._mode == "auto_contain", "selected")
        save_btn = self.query_one("#btn-infra-save", Button)
        if self._flow == "k8s_agent":
            save_btn.label = "Connect Cluster"
        elif self._flow == "upcloud_auto":
            save_btn.label = f"Discover {self._cloud.upper()}"
        elif self._flow == "pg_agent":
            save_btn.label = "Connect PG Agent"
        else:
            save_btn.label = "Connect Target"

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed)
    def _handle_btn(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("btn-flow-"):
            self._flow = bid[len("btn-flow-") :]
            self.query_one("#infra-connect-status", Static).update("")
            self._sync_selection()
        elif bid.startswith("btn-cloud-"):
            self._cloud = bid[len("btn-cloud-") :]
            self.query_one("#infra-connect-status", Static).update("")
            self._sync_selection()
        elif bid.startswith("btn-kind-"):
            self._kind = bid[len("btn-kind-") :]
            self._sync_selection()
        elif bid == "btn-ebpf-on":
            self._include_ebpf = True
            self._sync_selection()
        elif bid == "btn-ebpf-off":
            self._include_ebpf = False
            self._sync_selection()
        elif bid == "btn-enf-audit":
            self._enforce_ebpf = False
            self._sync_selection()
        elif bid == "btn-enf-enforce":
            self._enforce_ebpf = True
            self._sync_selection()
        elif bid == "btn-imode-observe":
            self._mode = "observe"
            self._sync_selection()
        elif bid == "btn-imode-auto_contain":
            self._mode = "auto_contain"
            self._sync_selection()
        elif bid == "btn-infra-bootstrap-modal":
            self.dismiss({"_action": "bootstrap"})
        elif bid == "btn-infra-cancel":
            self.dismiss(None)
        elif bid == "btn-infra-save":
            if self._flow == "k8s_agent":
                name = self.query_one("#inp-k8s-name", Input).value.strip()
                ns_raw = self.query_one("#inp-k8s-ns", Input).value.strip()
                manifest = self.query_one("#inp-k8s-manifest", Input).value.strip()
                if not name:
                    self.query_one("#infra-connect-status", Static).update(
                        Text("Please enter a cluster name.", style=f"bold {CLAY}")
                    )
                    return
                cfg_map: dict[str, Any] = {
                    "connection_mode": "agent",
                    "include_ebpf": self._include_ebpf,
                    "enforcement_mode": "enforce" if self._enforce_ebpf else "audit",
                }
                watch_ns = [n.strip() for n in ns_raw.split(",") if n.strip()]
                if watch_ns:
                    cfg_map["watch_namespaces"] = watch_ns
                body: dict[str, Any] = {
                    "name": name,
                    "target_kind": "k8s_cluster",
                    "containment_mode": self._mode,
                    "manifest_path": manifest,
                    "config": cfg_map,
                    "credentials": {},
                }
                if self._default_repo_id:
                    body["repo_id"] = self._default_repo_id
                self.dismiss({"_action": "create", "payload": body})
                return

            if self._flow == "upcloud_auto":
                scope = self.query_one("#inp-cloud-scope", Input).value.strip()
                cid = self.query_one("#inp-cloud-id", Input).value.strip()
                tok = self.query_one("#inp-upcloud-token", Input).value.strip()
                manifest = self.query_one("#inp-upcloud-manifest", Input).value.strip()
                if len(tok) < 8:
                    self.query_one("#infra-connect-status", Static).update(
                        Text("Please paste a valid read-only cloud token / secret key.", style=f"bold {CLAY}")
                    )
                    return
                payload: dict[str, Any] = {
                    "manifest_path": manifest,
                    "containment_mode": self._mode,
                }
                if self._default_repo_id:
                    payload["repo_id"] = self._default_repo_id
                if self._cloud == "upcloud":
                    payload["upcloud_token"] = tok
                elif self._cloud == "aws":
                    if len(cid) < 8:
                        self.query_one("#infra-connect-status", Static).update(
                            Text("AWS requires Access Key ID and Secret Access Key.", style=f"bold {CLAY}")
                        )
                        return
                    payload["access_key_id"] = cid
                    payload["secret_access_key"] = tok
                    payload["region"] = scope or "eu-north-1"
                elif self._cloud == "gcp":
                    if not scope:
                        self.query_one("#infra-connect-status", Static).update(
                            Text("GCP requires a Project ID in Scope.", style=f"bold {CLAY}")
                        )
                        return
                    payload["project_id"] = scope
                    if tok.startswith("{"):
                        payload["service_account_json"] = tok
                    else:
                        payload["access_token"] = tok
                elif self._cloud == "azure":
                    if not scope:
                        self.query_one("#infra-connect-status", Static).update(
                            Text("Azure requires a Subscription ID in Scope.", style=f"bold {CLAY}")
                        )
                        return
                    payload["subscription_id"] = scope
                    payload["access_token"] = tok
                self.dismiss({"_action": "discover_cloud", "provider": self._cloud, "payload": payload})
                return

            if self._flow == "pg_agent":
                name = self.query_one("#inp-pg-name", Input).value.strip()
                sec = self.query_one("#inp-pg-secret", Input).value.strip() or "warden-pg-posture-dsn"
                tbls_raw = self.query_one("#inp-pg-tables", Input).value.strip()
                if not name:
                    self.query_one("#infra-connect-status", Static).update(
                        Text("Please enter a PostgreSQL target name.", style=f"bold {CLAY}")
                    )
                    return
                cfg_map = {"connection_mode": "agent", "pg_dsn_secret_name": sec}
                tbls = [t.strip() for t in tbls_raw.split(",") if t.strip()]
                if tbls:
                    cfg_map["expected_rls_tables"] = tbls
                body = {
                    "name": name,
                    "target_kind": "pg_posture",
                    "containment_mode": self._mode,
                    "manifest_path": "",
                    "config": cfg_map,
                    "credentials": {},
                }
                if self._default_repo_id:
                    body["repo_id"] = self._default_repo_id
                self.dismiss({"_action": "create", "payload": body})
                return

            # Single target flow
            name = self.query_one("#inp-infra-name", Input).value.strip()
            ep = self.query_one("#inp-infra-endpoint", Input).value.strip()
            hpath = self.query_one("#inp-infra-health-path", Input).value.strip()
            res_uuid = self.query_one("#inp-infra-uuid", Input).value.strip()
            tok = self.query_one("#inp-infra-token", Input).value.strip()
            manifest = self.query_one("#inp-infra-manifest", Input).value.strip()
            if not name:
                self.query_one("#infra-connect-status", Static).update(
                    Text("Please enter a target display name.", style=f"bold {CLAY}")
                )
                return
            cfg_map = {}
            creds_map: dict[str, Any] = {}
            if self._kind == "upcloud_lb":
                if ep:
                    cfg_map["endpoint_url"] = ep
                    if hpath:
                        cfg_map["health_path"] = hpath
                if res_uuid:
                    cfg_map["lb_uuid"] = res_uuid
                if tok:
                    creds_map["upcloud_token"] = tok
            elif self._kind == "upcloud_pg":
                if res_uuid:
                    cfg_map["db_uuid"] = res_uuid
                elif ep:
                    cfg_map["db_uuid"] = ep
                if tok:
                    creds_map["upcloud_token"] = tok
            body = {
                "name": name,
                "target_kind": self._kind,
                "containment_mode": self._mode,
                "manifest_path": manifest,
                "config": cfg_map,
                "credentials": creds_map,
            }
            if self._default_repo_id:
                body["repo_id"] = self._default_repo_id
            self.dismiss({"_action": "create", "payload": body})


class InfraPolicyModal(ModalScreen[dict[str, Any] | None]):
    """Configure containment policy, pause state, or rotate eBPF token (`p` / click POLICY on 2 Infra)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    InfraPolicyModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #infra-policy-dialog {
        width: 72;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    .ipol-section {
        margin-top: 1;
        color: $ledger-ink-muted;
        text-style: bold;
    }
    .ipol-row {
        height: auto;
    }
    .ipol-opt {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
        min-width: 18;
    }
    .ipol-opt.selected {
        background: $ledger-btn-inv-bg;
        color: $ledger-btn-inv-fg;
        border: solid $ledger-btn-inv-bg;
        text-style: bold;
    }
    #ipol-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-ipol-save {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-ipol-rotate {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
        margin-right: 1;
    }
    #btn-ipol-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    """

    def __init__(self, target: dict[str, Any]) -> None:
        super().__init__()
        self._target = target
        self._mode = str(target.get("containment_mode") or "observe").lower()
        if self._mode not in {"observe", "approve", "auto_contain"}:
            self._mode = "observe"
        self._enabled = bool(target.get("enabled", True))
        self._is_ebpf = str(target.get("target_kind") or "") in {
            "ebpf_sensor",
            "k8s_cluster",
            "pg_posture",
            "app_telemetry",
        }

    def compose(self) -> ComposeResult:
        card = Vertical(id="infra-policy-dialog")
        card.border_title = "■ Infrastructure Shield Policy"
        card.border_subtitle = str(self._target.get("target_key") or self._target.get("name") or "-")
        with card:
            yield Static("Containment ladder (observe → approve → auto_contain)", classes="ipol-section")
            with Horizontal(classes="ipol-row"):
                yield Button("Observe only", id="btn-ipol-observe", classes="ipol-opt")
                yield Button("Approve (1-click)", id="btn-ipol-approve", classes="ipol-opt")
                yield Button("Auto-contain", id="btn-ipol-auto_contain", classes="ipol-opt")
            yield Static("Monitoring state", classes="ipol-section")
            with Horizontal(classes="ipol-row"):
                yield Button("Enabled", id="btn-ipol-enabled", classes="ipol-opt")
                yield Button("Paused", id="btn-ipol-paused", classes="ipol-opt")
            with Horizontal(id="ipol-footer"):
                if self._is_ebpf:
                    yield Button("Rotate Sensor Token", id="btn-ipol-rotate")
                yield Button("Save Policy", id="btn-ipol-save")
                yield Button("Cancel (Esc)", id="btn-ipol-cancel")

    def on_mount(self) -> None:
        self._sync()

    def _sync(self) -> None:
        self.query_one("#btn-ipol-observe", Button).set_class(self._mode == "observe", "selected")
        self.query_one("#btn-ipol-approve", Button).set_class(self._mode == "approve", "selected")
        self.query_one("#btn-ipol-auto_contain", Button).set_class(self._mode == "auto_contain", "selected")
        self.query_one("#btn-ipol-enabled", Button).set_class(self._enabled, "selected")
        self.query_one("#btn-ipol-paused", Button).set_class(not self._enabled, "selected")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-ipol-observe":
            self._mode = "observe"
            self._sync()
        elif bid == "btn-ipol-approve":
            self._mode = "approve"
            self._sync()
        elif bid == "btn-ipol-auto_contain":
            self._mode = "auto_contain"
            self._sync()
        elif bid == "btn-ipol-enabled":
            self._enabled = True
            self._sync()
        elif bid == "btn-ipol-paused":
            self._enabled = False
            self._sync()
        elif bid == "btn-ipol-rotate":
            self.dismiss({"containment_mode": self._mode, "enabled": self._enabled, "rotate_sensor_token": True})
        elif bid == "btn-ipol-save":
            self.dismiss({"containment_mode": self._mode, "enabled": self._enabled})
        elif bid == "btn-ipol-cancel":
            self.dismiss(None)


class RemoveInfraModal(ModalScreen[bool]):
    """Safe confirmation modal before removing an infrastructure target (`-` / `Del` on 2 Infra)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    RemoveInfraModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #remove-infra-dialog {
        width: 68;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        padding: 1 2;
    }
    #remove-infra-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-rinfra-confirm {
        background: #A83226;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-rinfra-cancel {
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    """

    def __init__(self, target: dict[str, Any]) -> None:
        super().__init__()
        self._target = target

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        name = str(self._target.get("name") or self._target.get("target_key") or "-")
        card = Vertical(id="remove-infra-dialog")
        card.border_title = "■ Remove Infrastructure Target"
        card.border_subtitle = str(self._target.get("target_kind") or "")
        body = Text()
        body.append("Remove ", style=pal.ink)
        body.append(name, style=f"bold {pal.ink}")
        body.append(" from Live Shield monitoring?\n\n", style=pal.ink)
        body.append(
            "Deletes encrypted target credentials and probe history. Any sensor token for this target is invalidated immediately.",
            style=pal.ink_muted,
        )
        with card:
            yield Static(body)
            with Horizontal(id="remove-infra-footer"):
                yield Button("Remove Target", id="btn-rinfra-confirm")
                yield Button("Cancel (Esc)", id="btn-rinfra-cancel")

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-rinfra-confirm")
    def _confirm(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#btn-rinfra-cancel")
    def _cancel(self) -> None:
        self.dismiss(False)


class PrivacySettingsModal(ModalScreen[bool | None]):
    """Workspace privacy & anonymized vulnerability-pattern corpus opt-out dialog (`Shift+P`)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    PrivacySettingsModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #privacy-dialog {
        width: 78;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        padding: 1 2;
    }
    #privacy-footer {
        height: auto;
        margin-top: 1;
        align: right middle;
    }
    #btn-privacy-toggle {
        background: #1E6B52;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-privacy-toggle.optout {
        background: $ledger-subtle;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    #btn-privacy-close {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
    }
    """

    def __init__(
        self,
        *,
        workspace_label: str,
        role: str,
        contribute_corpus: bool,
    ) -> None:
        super().__init__()
        self._workspace_label = workspace_label
        self._role = role
        self._contribute_corpus = contribute_corpus

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        can_edit = self._role.strip().lower() in {"", "owner", "admin"}
        card = Vertical(id="privacy-dialog")
        card.border_title = "■ Privacy & Data Handling"
        card.border_subtitle = (
            f"{self._workspace_label} ({self._role})" if self._role else self._workspace_label
        )
        body = Text()
        body.append("Code Analysis:      ", style=pal.ink_muted)
        body.append("Ephemeral EU (Helsinki) workers · air-gapped gVisor · zero persistent source storage\n", style=pal.ink)
        body.append("Anonymized Corpus:  ", style=pal.ink_muted)
        if self._contribute_corpus:
            body.append("● ON ", style=f"bold {pal.emerald}")
            body.append("(contributing AST-anonymized vulnerability/fix patterns)\n", style=pal.ink)
        else:
            body.append("○ OFF ", style=f"bold {pal.ink_muted}")
            body.append("(opted out — zero corpus samples emitted for this workspace)\n", style=pal.ink)
        body.append("\n")
        body.append(
            "When enabled, Warden emits only structurally anonymized vulnerability & fix patterns "
            "(never raw source code, secrets, or tenant identifiers). Free opt-out and opt-in for every workspace.\n",
            style=pal.ink_muted,
        )
        body.append("Policy & GDPR/DPA:  ", style=pal.ink_muted)
        body.append("https://freneticsecurity.com/privacy/", style=f"bold {pal.emerald}")
        if not can_edit:
            body.append(
                "\n\nOnly workspace owners or admins can change this setting.",
                style=pal.ochre,
            )
        with card:
            yield Static(body, id="privacy-summary")
            with Horizontal(id="privacy-footer"):
                if can_edit:
                    btn_label = (
                        "Disable Anonymized Corpus (Opt Out)"
                        if self._contribute_corpus
                        else "Enable Anonymized Corpus"
                    )
                    toggle_btn = Button(btn_label, id="btn-privacy-toggle")
                    if self._contribute_corpus:
                        toggle_btn.add_class("optout")
                    yield toggle_btn
                yield Button("Close (Esc)", id="btn-privacy-close")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-privacy-toggle")
    def _toggle(self) -> None:
        self.dismiss(not self._contribute_corpus)

    @on(Button.Pressed, "#btn-privacy-close")
    def _close(self) -> None:
        self.dismiss(None)


class ContainIncidentModal(ModalScreen[dict[str, str] | None]):
    """Reversible containment picker for a runtime/drift incident (`F4` / `a` on 3 Threats)."""

    BINDINGS = [Binding("escape", "cancel", "Cancel", priority=True)]

    DEFAULT_CSS = """
    ContainIncidentModal {
        align: center middle;
        background: rgba(10, 13, 12, 0.62);
    }
    #contain-dialog {
        width: 74;
        height: auto;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        padding: 1 2;
    }
    #contain-buttons, #contain-customer-buttons {
        height: auto;
        margin-top: 1;
    }
    .contain-btn {
        background: #A83226;
        color: #FFFFFF;
        border: none;
        margin-right: 1;
    }
    #btn-contain-cancel {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border: solid $ledger-border;
        margin-top: 1;
    }
    """

    def __init__(self, incident: dict[str, Any], target: dict[str, Any] | None = None) -> None:
        super().__init__()
        self._inc = incident
        self._target = target or {}

    def compose(self) -> ComposeResult:
        pal = get_palette(bool(getattr(self.app, "_dark_mode", False)))
        card = Vertical(id="contain-dialog")
        card.border_title = "■ Contain Runtime Incident"
        card.border_subtitle = str(self._inc.get("rule_id") or "")
        body = Text()
        body.append(f"{self._inc.get('title') or '-'}\n", style=f"bold {pal.ink}")
        rc = str(self._inc.get("root_cause_class") or "").strip().upper()
        rec_act = str(self._inc.get("recommended_action") or "").strip()
        if rc or rec_act:
            body.append(
                f"AI Triage: {rc or 'PENDING'} · Recommended: {rec_act or '-'}\n",
                style=f"bold {pal.ochre}",
            )
        acfg = self._target.get("actuator_config") if isinstance(self._target.get("actuator_config"), dict) else {}
        allowed_actions = [str(a) for a in (acfg.get("allowed_actions") or []) if a]
        if allowed_actions:
            body.append(
                f"Opt-in Target Actuator Actions: {', '.join(allowed_actions)}\n",
                style=f"bold {pal.emerald}",
            )
        body.append(
            "\nChoose a low-blast-radius, reversible containment action (tracked in 4 Actions; undo via F6 Release):",
            style=pal.ink_muted,
        )
        ev = self._inc.get("evidence") or {}
        has_sid = bool(ev.get("session_id"))
        label_map = {
            "k8s_isolate_pod": "Isolate Pod (K8s)",
            "k8s_rollback_deployment": "Rollback Deploy",
            "app_block_ip": "Block IP (Edge)",
            "app_block_actor": "Block Actor (Edge)",
            "webhook_contain": "Signed Webhook",
            "aws_quarantine_sg": "Quarantine SG (AWS)",
            "aws_revoke_iam_sessions": "Revoke IAM (AWS)",
            "aws_lockdown_rds": "Lockdown RDS",
            "upcloud_pg_lockdown": "Lockdown UpCloud PG",
            "gcp_sql_lockdown": "Lockdown Cloud SQL",
            "azure_pg_lockdown": "Lockdown Azure PG",
        }
        with card:
            yield Static(body)
            if allowed_actions:
                with Horizontal(id="contain-customer-buttons"):
                    for act in allowed_actions[:4]:
                        if act in label_map:
                            yield Button(label_map[act], id=f"btn-act-{act}", classes="contain-btn")
            with Horizontal(id="contain-buttons"):
                yield Button("Alert / Escalate", id="btn-act-quarantine_alert_only", classes="contain-btn")
                yield Button("Pause Sandbox", id="btn-act-pause_sandbox", classes="contain-btn")
                yield Button("Rollout Kill Switch", id="btn-act-enable_rollout_kill_switch", classes="contain-btn")
                if has_sid:
                    yield Button("Revoke Session", id="btn-act-revoke_session", classes="contain-btn")
            yield Button("Cancel (Esc)", id="btn-contain-cancel")

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("btn-act-"):
            act = bid[len("btn-act-") :]
            self.dismiss({"action": act, "reason": f"Operator containment via TUI for {self._inc.get('rule_id', '')}"})
        elif bid == "btn-contain-cancel":
            self.dismiss(None)


def _kv_line(
    out: Text,
    label: str,
    value: str | Text,
    *,
    pal: LedgerPalette = LIGHT_PALETTE,
    width: int = 13,
    value_style: str | None = None,
) -> None:
    if len(out):
        out.append("\n")
    out.append(f"{label:<{width}}", style=pal.ink_muted)
    if isinstance(value, Text):
        out.append_text(value)
    else:
        out.append(value or "-", style=value_style or pal.ink)


class WardenRemoteTUI(App[None]):
    """Stateless `B · Ledger` remote TUI talking strictly to the Control Plane API."""

    TITLE = "Frenetic Warden"
    SUB_TITLE = "EU-Sovereign Repository Security"

    BINDINGS = [
        Binding("1", "tab_repos", "Repositories", show=False),
        Binding("2", "tab_infra", "Infra", show=False),
        Binding("3", "tab_triage", "Threats", show=False),
        Binding("4", "tab_prs", "Actions", show=False),
        Binding("f1", "help", "Help", priority=True),
        Binding("question_mark", "help", "Help", show=False),
        Binding("f2", "scan_selected", "Scan", priority=True),
        Binding("s", "scan_or_sort", "Scan / Sort", show=False),
        Binding("f3", "show_detail", "Detail", priority=True),
        Binding("d", "show_detail", "Detail", show=False),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("f4", "approve_selected", "Approve", priority=True),
        Binding("a", "approve_selected", "Approve", show=False),
        Binding("f5", "open_pr_selected", "Open PR", priority=True),
        Binding("o", "open_pr_selected", "Open PR", show=False),
        Binding("f6", "reject_selected", "Reject", priority=True),
        Binding("x", "reject_selected", "Reject", show=False),
        Binding("f7", "toggle_filter", "Filter", priority=True),
        Binding("slash", "toggle_filter", "Filter", show=False),
        Binding("f8", "export_sarif", "SARIF", priority=True),
        Binding("e", "export_sarif", "SARIF", show=False),
        Binding("f9", "policy_selected", "Policy", priority=True),
        Binding("p", "policy_selected", "Policy", show=False),
        Binding("c", "connect_repos", "Connect", show=False),
        Binding("plus", "connect_repos", "Connect", show=False),
        Binding("b", "bootstrap_infra", "Bootstrap Shield", show=False),
        Binding("g", "cycle_triage_source", "Triage source filter", show=False),
        Binding("K", "toggle_sandbox_pause", "Pause/resume sandbox", show=False),
        Binding("P", "open_privacy_modal", "Privacy & corpus", show=False),
        Binding("minus", "remove_repo_selected", "Remove", show=False),
        Binding("delete", "remove_repo_selected", "Remove", show=False),
        Binding("t", "toggle_theme", "Theme", show=False),
        Binding("v", "cycle_audit_severity", "Severity filter", show=False),
        Binding("left_square_bracket", "prev_audits_page", "Prev audits page", show=False),
        Binding("right_square_bracket", "next_audits_page", "Next audits page", show=False),
        Binding("r", "refresh", "Refresh", show=False),
        Binding("f10", "quit", "Quit", priority=True),
        Binding("q", "quit", "Quit", show=False),
        Binding("escape", "clear_filter", "Clear filter", show=False),
    ]

    DEFAULT_CSS = """
    Screen {
        background: $ledger-canvas;
        color: $ledger-ink;
        layout: vertical;
    }

    /* Top obsidian navigation bar */
    #top-bar {
        height: 1;
        dock: top;
        background: $ledger-topbar;
        color: $ledger-topbar-ink;
        padding: 0 1;
        layout: horizontal;
    }
    #brand-chip {
        width: auto;
        padding: 0 2 0 1;
        background: $ledger-topbar;
        color: $ledger-topbar-ink;
    }
    .nav-tab {
        width: auto;
        height: 1;
        margin-right: 1;
        background: $ledger-topbar;
        color: $ledger-topbar-muted;
    }
    .nav-tab:hover {
        background: $ledger-topbar-hover;
        color: $ledger-topbar-ink;
    }
    .nav-tab.active {
        background: $ledger-canvas;
        color: $ledger-ink;
        text-style: bold;
    }
    #top-spacer {
        width: 1fr;
    }
    #top-status {
        width: auto;
        padding: 0 1;
        background: $ledger-topbar;
        color: $ledger-topbar-ink;
    }
    #theme-chip {
        width: auto;
        height: 1;
        padding: 0 1;
        background: $ledger-topbar;
        color: $ledger-topbar-muted;
    }
    #theme-chip:hover {
        background: $ledger-topbar-hover;
        color: $ledger-topbar-ink;
    }

    /* Context summary ribbon */
    #summary-ribbon {
        height: 1;
        margin-top: 1;
        margin-bottom: 0;
        background: $ledger-subtle;
        color: $ledger-ink;
        padding: 0 2;
        layout: horizontal;
    }
    #ribbon-kpis {
        width: 1fr;
        height: 1;
        background: $ledger-subtle;
        color: $ledger-ink;
    }
    #advisory-status {
        width: auto;
        max-width: 38%;
        height: 1;
        padding-left: 2;
        background: $ledger-subtle;
        color: $ledger-ink-muted;
        text-align: right;
        text-overflow: ellipsis;
        overflow: hidden;
    }

    /* Inline filter bar (toggled by F7 / /) */
    #filter-bar {
        display: none;
        height: 3;
        background: $ledger-canvas;
        padding: 0 2;
        layout: horizontal;
        align-vertical: middle;
    }
    #filter-bar.visible {
        display: block;
    }
    #filter-input {
        width: 1fr;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
    }
    #filter-input:focus {
        border: solid $ledger-emerald;
    }

    /* Main workspace paper canvas */
    #workspace-body {
        height: 1fr;
        background: $ledger-canvas;
        padding: 1 2 0 2;
        layout: vertical;
    }

    /* Top bordered Ledger table card */
    #ledger-table-card {
        height: 1fr;
        min-height: 9;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-title-align: left;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        border-subtitle-align: right;
        layout: vertical;
        padding: 0 1;
    }
    #view-switcher {
        height: 1fr;
        background: $ledger-surface;
    }
    DataTable {
        height: 1fr;
        background: $ledger-surface;
        color: $ledger-ink;
        scrollbar-background: $ledger-subtle;
        scrollbar-color: $ledger-border;
        scrollbar-color-hover: $ledger-ink-muted;
        scrollbar-color-active: $ledger-emerald;
    }
    DataTable > .datatable--header {
        background: $ledger-surface;
        color: $ledger-ink-muted;
        text-style: bold;
    }
    DataTable > .datatable--header-hover {
        background: $ledger-subtle;
        color: $ledger-ink;
    }
    DataTable > .datatable--odd-row {
        background: $ledger-surface;
        color: $ledger-ink;
    }
    DataTable > .datatable--even-row {
        background: $ledger-emerald-soft;
        color: $ledger-ink;
    }
    DataTable > .datatable--cursor {
        background: $ledger-cursor-bg;
        color: $ledger-cursor-fg;
        text-style: bold;
    }
    DataTable > .datatable--hover {
        background: $ledger-subtle;
        color: $ledger-ink;
    }
    DataTable:focus > .datatable--cursor {
        background: $ledger-cursor-bg;
        color: $ledger-cursor-fg;
    }

    #table-footer {
        height: 2;
        background: $ledger-surface;
        color: $ledger-ink-muted;
        border-top: solid $ledger-line;
        padding: 0 1;
        layout: horizontal;
    }
    #table-footer-left {
        width: auto;
        color: $ledger-ink-muted;
    }
    #table-footer-right {
        width: 1fr;
        text-align: right;
        color: $ledger-ink-muted;
    }

    /* Bottom split detail cards */
    #detail-split {
        height: 14;
        min-height: 10;
        margin-top: 1;
        margin-bottom: 1;
        layout: horizontal;
    }
    .detail-card {
        height: 1fr;
        background: $ledger-surface;
        color: $ledger-ink;
        border: solid $ledger-border;
        border-title-color: $ledger-ink;
        border-title-style: bold;
        border-title-background: $ledger-surface;
        border-title-align: left;
        border-subtitle-color: $ledger-ink-muted;
        border-subtitle-background: $ledger-surface;
        border-subtitle-align: right;
        padding: 0 1;
        scrollbar-background: $ledger-subtle;
        scrollbar-color: $ledger-border;
    }
    #detail-left {
        width: 44%;
        margin-right: 1;
    }
    #detail-right {
        width: 56%;
    }
    .detail-body {
        width: 1fr;
        color: $ledger-ink;
        background: $ledger-surface;
    }

    /* Bottom F-key action bar */
    #action-bar {
        height: 2;
        dock: bottom;
        background: $ledger-subtle;
        color: $ledger-ink;
        border-top: solid $ledger-line;
        padding: 0 1;
        layout: horizontal;
    }
    .action-chip {
        width: auto;
        height: 1;
        margin-right: 0;
        background: $ledger-subtle;
        color: $ledger-ink;
    }
    .action-chip:hover {
        background: $ledger-line;
    }
    .action-chip.primary {
        background: #1E6B52;
        color: #FFFFFF;
        text-style: bold;
    }
    .action-chip.primary:hover {
        background: $ledger-emerald-hover;
    }
    #action-spacer {
        width: 1fr;
    }
    #action-status {
        width: auto;
        height: 1;
        padding: 0 1;
        color: $ledger-ink-muted;
        text-align: right;
    }
    """

    def __init__(self, client: WardenAPIClient, *, dark: bool | None = None) -> None:
        super().__init__()
        self.api = client
        self._explicit_dark = dark
        self._dark_mode: bool = _load_ui_dark_pref() if dark is None else bool(dark)
        self.register_theme(LEDGER_LIGHT_THEME)
        self.register_theme(LEDGER_DARK_THEME)
        self.theme = LEDGER_DARK_THEME.name if self._dark_mode else LEDGER_LIGHT_THEME.name
        self._refresh_worker: Worker | None = None
        self._active_tab: str = "triage"
        self._filter_query: str = ""
        self._status_toast: tuple[str, str] | None = None

        # Cached API state
        self._session: dict[str, Any] = {}
        self._repos: list[dict[str, Any]] = []
        self._infra_targets: list[dict[str, Any]] = []
        self._incidents: list[dict[str, Any]] = []
        self._shield_summary: dict[str, Any] = {}
        self._triage_source_filter: str | None = None
        self._ignored_repos: list[dict[str, Any]] = []
        self._repo_quota: tuple[int, int | None] = (0, None)
        self._repos_by_id: dict[str, dict[str, Any]] = {}
        self._advisories: list[dict[str, Any]] = []
        self._advisories_counts: dict[str, Any] = {}
        self._audits: list[dict[str, Any]] = []
        self._audits_severity_filter: str | None = None
        self._audits_limit: int = 100
        self._audits_offset: int = 0
        self._audits_total_count: int = 0
        self._audits_truncated: bool = False
        self._triage: list[dict[str, Any]] = []
        self._triage_counts: dict[str, Any] = {}
        self._triage_limit: int = 120
        self._triage_offset: int = 0
        self._triage_total_count: int = 0
        self._triage_truncated: bool = False
        self._search_debounce_timer: Timer | None = None
        self._last_triage_server_q: str = ""
        self._unified_triage: list[dict[str, Any]] = []
        self._workspace_threats_count: int = 0
        self._fixes: list[dict[str, Any]] = []
        self._fixes_by_id: dict[str, dict[str, Any]] = {}
        self._fixes_by_finding: dict[str, dict[str, Any]] = {}
        self._fixes_by_repo_adv: dict[tuple[str, str], dict[str, Any]] = {}
        self._prs: list[dict[str, Any]] = []
        self._action_orders: list[dict[str, Any]] = []
        self._action_virtual_patches: list[dict[str, Any]] = []
        self._actions_source_filter: str | None = None  # None=ALL | NEEDS APPROVAL | CONTAINMENT | PATCHES & PRS
        self._actions_sort_mode: str = "urgency"  # "urgency" | "newest"
        self._advisory_feed: str = ""

        # Currently displayed (filtered + sorted) rows per tab
        self._shown_rows: dict[str, list[dict[str, Any]]] = {
            "repos": [],
            "infra": [],
            "triage": [],
            "prs": [],
        }

        raw_url = str(getattr(client, "api_url", "") or "https://api.freneticsecurity.com")
        parsed = urlparse(raw_url)
        self._api_host = parsed.netloc or raw_url

    @property
    def _pal(self) -> LedgerPalette:
        return get_palette(self._dark_mode)

    def compose(self) -> ComposeResult:
        # 1. Top obsidian navigation bar
        with Horizontal(id="top-bar"):
            brand = Text()
            brand.append("■ ", style=f"bold {EMERALD_DARK}")
            brand.append("FRENETIC ", style=f"bold {INV_TEXT}")
            brand.append("WARDEN", style=INV_MUTED)
            yield Static(brand, id="brand-chip")
            for key, num, label in _TAB_META:
                yield NavTab(key, num, label, id=f"nav-{key}")
            yield Static("", id="top-spacer")
            yield Static("", id="top-status")
            yield ActionChip("t", "Dark", "toggle_theme", id="theme-chip")

        # 2. Context summary ribbon
        with Horizontal(id="summary-ribbon"):
            yield Static("", id="ribbon-kpis")
            yield Static("", id="advisory-status")

        # 3. Collapsible inline filter bar
        with Horizontal(id="filter-bar"):
            yield Input(
                placeholder="Search view / full triage DB by repo, CVE, rule, file, status, verdict… (Enter to apply, Esc to clear)",
                id="filter-input",
            )

        # 4. Mineral paper workspace body
        with Vertical(id="workspace-body"):
            with Vertical(id="ledger-table-card"):
                with ContentSwitcher(initial="tbl-triage", id="view-switcher"):
                    yield LedgerDataTable(id="tbl-repos", cursor_type="row", zebra_stripes=True)
                    yield LedgerDataTable(id="tbl-infra", cursor_type="row", zebra_stripes=True)
                    yield LedgerDataTable(id="tbl-triage", cursor_type="row", zebra_stripes=True)
                    yield LedgerDataTable(id="tbl-prs", cursor_type="row", zebra_stripes=True)
                with Horizontal(id="table-footer"):
                    yield Static("row 0 of 0", id="table-footer-left")
                    yield Static("", id="table-footer-right")

            with Horizontal(id="detail-split"):
                with VerticalScroll(id="detail-left", classes="detail-card"):
                    yield Static("", id="detail-left-body", classes="detail-body")
                with VerticalScroll(id="detail-right", classes="detail-card"):
                    yield Static("", id="detail-right-body", classes="detail-body")

        # 5. Bottom context-aware F-key action bar
        with Horizontal(id="action-bar"):
            yield ActionChip("c", "Add repo", "connect_repos", id="chip-connect")
            yield ActionChip("-", "Remove", "remove_repo_selected", id="chip-remove")
            yield ActionChip("c", "Connect infra", "connect_repos", id="chip-infra-add")
            yield ActionChip("b", "Bootstrap", "bootstrap_infra", id="chip-infra-bootstrap")
            yield ActionChip("F2", "Probe", "scan_selected", primary=True, id="chip-infra-probe")
            yield ActionChip("p", "Policy", "policy_selected", id="chip-infra-policy")
            yield ActionChip("K", "Sandbox", "toggle_sandbox_pause", id="chip-sandbox-pause")
            yield ActionChip("F2", "Scan", "scan_selected", id="chip-scan")
            yield ActionChip("F3", "Detail", "show_detail", id="chip-detail")
            yield ActionChip("F4", "Approve", "approve_selected", id="chip-approve")
            yield ActionChip("F4", "Approve & Open PR", "approve_selected", primary=True, id="chip-approve-open-pr")
            yield ActionChip("F5", "Open PR", "open_pr_selected", primary=True, id="chip-open-pr")
            yield ActionChip("F5", "View PR", "open_pr_selected", id="chip-open-github")
            yield ActionChip("F6", "Reject", "reject_selected", id="chip-reject")
            yield ActionChip("F2", "Triage", "scan_selected", id="chip-inc-triage")
            yield ActionChip("F4", "Contain", "approve_selected", id="chip-inc-contain")
            yield ActionChip("F5", "Remediate", "open_pr_selected", primary=True, id="chip-inc-remediate")
            yield ActionChip("F6", "Release", "reject_selected", id="chip-inc-release")
            yield ActionChip("g", "Source", "cycle_triage_source", id="chip-source")
            yield ActionChip("s", "Sort: Urgency", "toggle_actions_sort", id="chip-actions-sort")
            yield ActionChip("F7", "Filter", "toggle_filter", id="chip-filter")
            yield ActionChip("F8", "SARIF", "export_sarif", id="chip-sarif")
            yield ActionChip("P", "Privacy", "open_privacy_modal", id="chip-privacy")
            yield ActionChip("F1", "Help", "help", id="chip-help")
            yield ActionChip("F10", "Quit", "quit", id="chip-quit")
            yield Static("", id="action-spacer")
            yield Static(self._api_host, id="action-status")

    def on_mount(self) -> None:
        for tab_key in _TABLE_COLUMNS:
            self._prepare_table_for_rows(tab_key)
        self._update_nav_tabs()
        self._update_top_status()
        self._update_action_chips()
        self._sync_action_bar_for_tab()
        self._update_table_chrome()
        self._sync_switcher_to_active_tab()
        self._render_summary_ribbon()
        self._render_detail_panes()
        self.query_one("#tbl-triage", DataTable).focus()
        self.action_refresh()
        self.set_interval(12.0, self._maybe_auto_refresh)

    def _sync_action_bar_for_tab(self) -> None:
        triage_chips = {"chip-detail", "chip-source", "chip-filter", "chip-help", "chip-quit"}
        rec = self._selected_record() if self._active_tab == "triage" else None
        if rec and rec.get("_kind") == "incident":
            triage_chips |= {"chip-inc-triage", "chip-inc-contain", "chip-inc-remediate", "chip-inc-release"}
        elif rec and rec.get("_kind") == "advisory":
            triage_chips.add("chip-scan")
        else:
            triage_chips |= {"chip-approve", "chip-open-pr", "chip-reject"}

        actions_chips = {"chip-detail", "chip-source", "chip-actions-sort", "chip-filter", "chip-help", "chip-quit"}
        act_rec = self._selected_record() if self._active_tab == "prs" else None
        if act_rec:
            ak = act_rec.get("_action_kind")
            if ak == "order":
                st_u = str(act_rec.get("status") or "").upper()
                if st_u == "PENDING_APPROVAL":
                    actions_chips.add("chip-approve")
                if st_u in {"PENDING_APPROVAL", "DISPATCHED", "APPLIED"}:
                    actions_chips.add("chip-inc-release")
            elif ak == "virtual_patch":
                st_u = str(act_rec.get("status") or "").upper()
                if st_u in {"PENDING_APPROVAL", "SHADOW"}:
                    actions_chips.add("chip-approve")
                if st_u in {"PENDING_APPROVAL", "SHADOW", "ACTIVE_BLOCK"}:
                    actions_chips.add("chip-inc-release")
            elif ak == "fix":
                pr_obj = act_rec.get("pull_request") if isinstance(act_rec.get("pull_request"), dict) else None
                pr_st = str((pr_obj or {}).get("status") or "").upper()
                res_st = str(act_rec.get("resolution_status") or "OPEN").upper()
                rev_st = str(act_rec.get("review_status") or "UNREVIEWED").upper()
                has_active_pr = res_st in {"PR_OPEN", "MERGED"} or pr_st in {"OPEN", "DRAFT", "MERGED"}
                if has_active_pr:
                    actions_chips.add("chip-open-github")
                elif res_st != "CLOSED" and rev_st != "REJECTED":
                    actions_chips |= {"chip-approve-open-pr", "chip-reject"}
            elif ak == "pr":
                if act_rec.get("pr_url"):
                    actions_chips.add("chip-open-github")

        visible_by_tab: dict[str, set[str]] = {
            "repos": {"chip-connect", "chip-remove", "chip-scan", "chip-sarif", "chip-privacy", "chip-filter", "chip-help", "chip-quit"},
            "infra": {
                "chip-infra-add",
                "chip-infra-bootstrap",
                "chip-infra-probe",
                "chip-infra-policy",
                "chip-remove",
                "chip-sandbox-pause",
                "chip-detail",
                "chip-filter",
                "chip-help",
                "chip-quit",
            },
            "triage": triage_chips,
            "prs": actions_chips,
        }
        allowed = visible_by_tab.get(self._active_tab, set())
        for chip in self.query("#action-bar ActionChip"):
            if chip.id == "chip-actions-sort":
                chip.action_label = "Sort: Urgency" if self._actions_sort_mode == "urgency" else "Sort: Newest"
                chip.refresh_theme(dark=self._dark_mode)
            if chip.id:
                chip.display = chip.id in allowed

    def _update_action_chips(self) -> None:
        for chip in self.query(ActionChip):
            if chip.id == "theme-chip":
                t = Text()
                t.append("☾ " if not self._dark_mode else "☀ ", style=EMERALD_DARK)
                t.append("Dark" if not self._dark_mode else "Light", style=INV_MUTED)
                chip.update(t)
            else:
                if chip.id == "chip-actions-sort":
                    chip.action_label = "Sort: Urgency" if self._actions_sort_mode == "urgency" else "Sort: Newest"
                chip.refresh_theme(dark=self._dark_mode)

    def action_toggle_theme(self) -> None:
        self._dark_mode = not self._dark_mode
        self.theme = LEDGER_DARK_THEME.name if self._dark_mode else LEDGER_LIGHT_THEME.name
        if self._explicit_dark is None:
            _save_ui_dark_pref(self._dark_mode)
        self._update_nav_tabs()
        self._update_top_status()
        self._update_action_chips()
        self._rerender_all_tables()
        self._set_toast(f"● Switched to {'Dark' if self._dark_mode else 'Light'} mode")

    def _sync_switcher_to_active_tab(self) -> None:
        # ContentSwitcher matches direct child widget IDs (`tbl-repos`, `tbl-infra`, `tbl-triage`, `tbl-prs`)
        target_id = _TAB_TABLE_IDS[self._active_tab].lstrip("#")
        self.query_one("#view-switcher", ContentSwitcher).current = target_id

    def _maybe_auto_refresh(self) -> None:
        if (
            len(self.screen_stack) == 1
            and self._active_tab in {"repos", "infra", "triage", "prs"}
            and (self._refresh_worker is None or self._refresh_worker.is_finished)
        ):
            self.action_refresh()

    # ------------------------------------------------------------------
    # Refresh & Parallel Data Loading
    # ------------------------------------------------------------------

    def action_refresh(self) -> None:
        if self._refresh_worker is None or self._refresh_worker.is_finished:
            self._refresh_worker = self.run_worker(self._refresh_tables())

    async def _refresh_tables(self) -> None:
        await asyncio.gather(
            self._load_session(),
            self._load_repos(),
            self._load_infra(),
            self._load_incidents(),
            self._load_advisories(),
            self._load_audits(),
            self._load_triage(),
            self._load_fixes(),
            self._load_prs(),
        )

    async def _load_session(self) -> None:
        try:
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/auth/whoami")
            if isinstance(data, dict):
                self._session = data
                if isinstance(data.get("shield"), dict):
                    self._shield_summary = data["shield"]
        except Exception:
            pass
        self._update_top_status()
        if self._active_tab in {"repos", "infra"}:
            self._update_table_chrome()

    async def _load_infra(self) -> None:
        try:
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/infra/targets")
            if isinstance(data, dict):
                self._infra_targets = data.get("targets") or []
                if isinstance(data.get("shield"), dict):
                    self._shield_summary = data["shield"]
            else:
                self._infra_targets = []
        except Exception:
            # Older API servers or mocks without Shield endpoints stay silently empty
            self._infra_targets = []
        self._render_infra_table()
        self._update_nav_tabs()
        self._update_top_status()
        self._render_summary_ribbon()
        if self._active_tab == "infra":
            self._render_detail_panes()

    async def _load_incidents(self) -> None:
        try:
            data = await asyncio.to_thread(
                self.api.request, "GET", "/v1/incidents", params={"limit": "100"}
            )
            if isinstance(data, dict):
                self._incidents = data.get("incidents") or []
                if isinstance(data.get("shield"), dict):
                    self._shield_summary = data["shield"]
            else:
                self._incidents = []
        except Exception:
            self._incidents = []
        self._render_triage_table()
        self._update_nav_tabs()
        self._update_top_status()
        self._render_summary_ribbon()
        if self._active_tab == "triage":
            self._sync_action_bar_for_tab()
            self._render_detail_panes()

    async def _load_repos(self) -> None:
        try:
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/repos")
            repos = (data.get("repos") or []) if isinstance(data, dict) else []
            ignored = (data.get("ignored_repos") or []) if isinstance(data, dict) else []
            self._repos = repos
            self._ignored_repos = ignored
            self._repo_quota = (
                int(data.get("repo_count", len(repos))) if isinstance(data, dict) else len(repos),
                data.get("max_repos") if isinstance(data, dict) else None,
            )
            self._repos_by_id = {str(r.get("id")): r for r in repos if r.get("id")}
        except Exception as exc:
            self._render_table_error("repos", str(exc))
            return
        self._render_repos_table()
        # Refresh views that display repo slugs once repos arrive
        if self._triage or self._audits:
            self._render_triage_table()
        if self._fixes or self._prs or self._action_orders or self._action_virtual_patches:
            self._render_prs_table()
        self._update_nav_tabs()
        self._update_top_status()
        self._render_summary_ribbon()
        self._render_detail_panes()

    async def _load_advisories(self) -> None:
        try:
            data = await asyncio.to_thread(
                self.api.request, "GET", "/v1/advisories", params={"limit": "120"}
            )
            if isinstance(data, dict):
                self._advisories = data.get("advisories") or []
                self._advisories_counts = data.get("counts") or {}
                if data.get("advisory_feed"):
                    self._advisory_feed = str(data["advisory_feed"])
                    self.query_one("#advisory-status", Static).update(self._advisory_feed)
            else:
                self._advisories = []
                self._advisories_counts = {}
        except Exception as exc:
            if self._triage_source_filter == "GLOBAL INTEL":
                self._render_table_error("triage", str(exc))
            return
        self._render_triage_table()
        self._update_nav_tabs()
        self._render_summary_ribbon()
        if self._active_tab == "triage":
            self._sync_action_bar_for_tab()
            self._render_detail_panes()

    def _server_search_query(self) -> str:
        """Extract DB-searchable tokens from F7 filter text, omitting UI-only labels."""
        tokens = [
            tok
            for tok in self._filter_query.strip().split()
            if tok.lower() not in _UI_ONLY_FILTER_TOKENS
        ]
        return " ".join(tokens)

    async def _reload_triage_server(self) -> None:
        await asyncio.gather(self._load_triage(), self._load_audits())

    def _trigger_triage_server_reload(self, *, immediate: bool = False) -> None:
        if self._search_debounce_timer is not None:
            self._search_debounce_timer.stop()
            self._search_debounce_timer = None
        if immediate:
            self._last_triage_server_q = self._server_search_query()
            self.run_worker(self._reload_triage_server(), exclusive=True, group="triage-server")
            return

        def _fire() -> None:
            self._search_debounce_timer = None
            self._last_triage_server_q = self._server_search_query()
            self.run_worker(self._reload_triage_server(), exclusive=True, group="triage-server")

        self._search_debounce_timer = self.set_timer(0.2, _fire)

    async def _load_audits(self) -> None:
        try:
            params: dict[str, str] = {
                "status": "OPEN",
                "unlinked_only": "true",
                "limit": str(self._audits_limit),
                "offset": str(self._audits_offset),
            }
            if self._audits_severity_filter:
                params["severity"] = self._audits_severity_filter
            else:
                params["exclude_low"] = "true"
            server_q = self._server_search_query()
            if server_q:
                params["q"] = server_q
            data = await asyncio.to_thread(
                self.api.request, "GET", "/v1/audits", params=params
            )
            if isinstance(data, dict):
                if data.get("advisory_feed") and not self._advisory_feed:
                    self._advisory_feed = str(data["advisory_feed"])
                    self.query_one("#advisory-status", Static).update(self._advisory_feed)
                self._audits = data.get("findings") or []
                self._audits_total_count = (
                    int(data["total_count"])
                    if data.get("total_count") is not None
                    else len(self._audits)
                )
                self._audits_truncated = bool(data.get("truncated", False))
            else:
                self._audits = []
                self._audits_total_count = 0
                self._audits_truncated = False
        except Exception:
            return
        self._render_triage_table()
        self._update_nav_tabs()
        self._render_summary_ribbon()
        if self._active_tab in {"triage", "repos"}:
            self._render_detail_panes()

    async def _load_triage(self) -> None:
        try:
            params: dict[str, str] = {
                "limit": str(self._triage_limit),
                "offset": str(self._triage_offset),
                "threats_only": "true",
            }
            if self._audits_severity_filter == "LOW":
                params["include_all"] = "true"
            server_q = self._server_search_query()
            if server_q:
                params["q"] = server_q
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/triage", params=params)
            if isinstance(data, dict):
                self._triage = data.get("items") or []
                self._triage_counts = data.get("counts") or {}
                self._triage_total_count = (
                    int(data["total_count"])
                    if data.get("total_count") is not None
                    else int(self._triage_counts.get("total") or len(self._triage))
                )
                self._triage_truncated = bool(data.get("truncated", False))
                if data.get("advisory_feed") and not self._advisory_feed:
                    self._advisory_feed = str(data["advisory_feed"])
                    self.query_one("#advisory-status", Static).update(self._advisory_feed)
            else:
                self._triage = []
                self._triage_counts = {}
                self._triage_total_count = 0
                self._triage_truncated = False
        except Exception as exc:
            self._render_table_error("triage", str(exc))
            return
        self._render_triage_table()
        self._update_nav_tabs()
        self._render_summary_ribbon()
        if self._active_tab == "triage":
            self._render_detail_panes()

    async def _load_fixes(self) -> None:
        try:
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/fixes")
            fixes = (data.get("fixes") or []) if isinstance(data, dict) else []
            if fixes or not self._fixes:
                self._fixes = fixes
                self._index_fixes(fixes)
        except Exception:
            return
        self._render_prs_table()
        # Re-render Triage so 4-dot fix badges & right-pane diffs link immediately
        if self._triage or self._audits:
            self._render_triage_table()
        self._update_nav_tabs()
        self._render_summary_ribbon()
        if self._active_tab in {"triage", "prs"}:
            self._sync_action_bar_for_tab()
            self._render_detail_panes()

    async def _load_prs(self) -> None:
        try:
            data = await asyncio.to_thread(self.api.request, "GET", "/v1/actions")
            if isinstance(data, dict) and (
                "containment_orders" in data
                or "pull_requests" in data
                or "virtual_patches" in data
                or "fixes" in data
            ):
                self._action_orders = list(data.get("containment_orders") or [])
                self._action_virtual_patches = list(data.get("virtual_patches") or [])
                self._prs = list(data.get("pull_requests") or [])
                if "fixes" in data and isinstance(data.get("fixes"), list):
                    self._fixes = list(data.get("fixes") or [])
                    self._index_fixes(self._fixes)
            else:
                pr_data = await asyncio.to_thread(self.api.request, "GET", "/v1/rollout/prs")
                self._action_orders = []
                self._action_virtual_patches = []
                self._prs = (pr_data.get("pull_requests") or []) if isinstance(pr_data, dict) else []
        except Exception:
            try:
                pr_data = await asyncio.to_thread(self.api.request, "GET", "/v1/rollout/prs")
                self._action_orders = []
                self._action_virtual_patches = []
                self._prs = (pr_data.get("pull_requests") or []) if isinstance(pr_data, dict) else []
            except Exception as exc:
                self._render_table_error("prs", str(exc))
                return
        self._render_prs_table()
        if self._triage or self._audits:
            self._render_triage_table()
        self._update_nav_tabs()
        self._render_summary_ribbon()
        if self._active_tab == "prs":
            self._sync_action_bar_for_tab()
            self._render_detail_panes()

    def _index_fixes(self, fixes: list[dict[str, Any]]) -> None:
        self._fixes_by_id = {}
        self._fixes_by_finding = {}
        self._fixes_by_repo_adv = {}
        for fx in fixes:
            fx_id = str(fx.get("id") or "")
            if fx_id:
                self._fixes_by_id[fx_id] = fx
            fid = str(fx.get("finding_id") or "")
            if fid and fid not in self._fixes_by_finding:
                self._fixes_by_finding[fid] = fx
            rid = str(fx.get("repo_id") or "")
            adv = str(fx.get("advisory_id") or "")
            if rid and adv and (rid, adv) not in self._fixes_by_repo_adv:
                self._fixes_by_repo_adv[(rid, adv)] = fx

    # ------------------------------------------------------------------
    # Table Rendering
    # ------------------------------------------------------------------

    @staticmethod
    def _row_identity(tab_key: str, rec: dict[str, Any]) -> str:
        if tab_key == "triage":
            kind = str(rec.get("_kind") or "job")
            if kind == "advisory":
                return (
                    f"advisory:{rec.get('id') or rec.get('external_id') or rec.get('advisory_ref') or ''}"
                    f":{rec.get('ecosystem') or ''}:{rec.get('package_name') or ''}"
                )
            return f"{kind}:{rec.get('id') or rec.get('finding_id') or ''}"
        if tab_key == "prs":
            ak = str(rec.get("_action_kind") or "pr")
            return f"{ak}:{rec.get('id') or rec.get('pr_number') or rec.get('branch_name') or ''}"
        return str(rec.get("id") or "")

    def _capture_selection(self, tab_key: str) -> tuple[str | None, int, float, float]:
        tbl = self.query_one(_TAB_TABLE_IDS[tab_key], DataTable)
        prev_row = tbl.cursor_row if tbl.row_count else 0
        prev_scroll_y = float(tbl.scroll_y)
        prev_scroll_x = float(tbl.scroll_x)
        prev_shown = self._shown_rows.get(tab_key) or []
        selected_id: str | None = None
        # When parked on row 0, stay on the head of the live queue/feed; when inspecting
        # a specific item further down (`prev_row > 0`), keep the cursor locked to that item.
        if prev_row > 0 and prev_shown and 0 <= prev_row < len(prev_shown):
            selected_id = self._row_identity(tab_key, prev_shown[prev_row])
        return selected_id, prev_row, prev_scroll_y, prev_scroll_x

    def _prepare_table_for_rows(self, tab_key: str) -> DataTable:
        """Keep fixed-width columns intact across refreshes; clear rows only."""
        tbl = self.query_one(_TAB_TABLE_IDS[tab_key], DataTable)
        spec = _TABLE_COLUMNS[tab_key]
        expected_keys = [k for k, _, _ in spec]
        current_keys = [col.key.value for col in tbl.ordered_columns]
        if current_keys != expected_keys:
            tbl.clear(columns=True)
            for col_key, label, width in spec:
                tbl.add_column(label, width=width, key=col_key)
        else:
            tbl.clear(columns=False)
        return tbl

    def _restore_selection(
        self,
        tab_key: str,
        tbl: DataTable,
        shown: list[dict[str, Any]],
        *,
        selected_id: str | None,
        prev_row: int,
        prev_scroll_y: float,
        prev_scroll_x: float,
    ) -> None:
        self._shown_rows[tab_key] = shown
        if shown:
            target_row = min(max(0, prev_row), len(shown) - 1)
            if selected_id:
                for idx, rec in enumerate(shown):
                    if self._row_identity(tab_key, rec) == selected_id:
                        target_row = idx
                        break
            tbl.move_cursor(row=target_row, animate=False)
            if prev_scroll_y > 0 or prev_scroll_x > 0:
                max_y = max(0, len(shown) - 1)
                tbl.scroll_y = min(prev_scroll_y, float(max_y))
                tbl.scroll_x = prev_scroll_x
                tbl.scroll_target_y = tbl.scroll_y
                tbl.scroll_target_x = tbl.scroll_x
        if self._active_tab == tab_key:
            self._update_table_chrome()

    def _render_table_error(self, tab_key: str, message: str) -> None:
        tbl = self._prepare_table_for_rows(tab_key)
        spec = _TABLE_COLUMNS[tab_key]
        cells: list[Any] = [
            _cell_text("ERR", spec[0][2], style=f"bold {self._pal.clay}"),
            _cell_text(message, spec[1][2], style=self._pal.clay),
        ]
        for _, _, width in spec[2:]:
            cells.append(_cell_text("-", width, style=self._pal.ink_faint))
        tbl.add_row(*cells)
        self._shown_rows[tab_key] = []
        if self._active_tab == tab_key:
            self._update_table_chrome()

    def _matches_filter(self, *fields: Any) -> bool:
        q = self._filter_query.strip().lower()
        if not q:
            return True
        hay = " ".join(str(v or "") for v in fields).lower()
        return all(tok in hay for tok in q.split())

    def _repo_slug_for(self, repo_id: Any) -> str:
        if not repo_id:
            return "-"
        rec = self._repos_by_id.get(str(repo_id))
        return str(rec.get("github_slug")) if rec and rec.get("github_slug") else str(repo_id)[:12]

    def _resolve_fix_for_triage_item(self, item: dict[str, Any]) -> dict[str, Any] | None:
        fx_id = str(item.get("fix_id") or "")
        if fx_id and fx_id in self._fixes_by_id:
            return self._fixes_by_id[fx_id]
        fid = str(item.get("finding_id") or "")
        if fid and fid in self._fixes_by_finding:
            return self._fixes_by_finding[fid]
        rid = str(item.get("repo_id") or "")
        adv = str(item.get("advisory_id") or item.get("rule_id") or "")
        if rid and adv:
            return self._fixes_by_repo_adv.get((rid, adv))
        return None

    def _build_unified_triage_items(self) -> list[dict[str, Any]]:
        """Build unified `3 Threats` rows: workspace incidents + threat triage jobs + open findings + matched CVEs,
        or the full global advisory firehose when `g` is set to `GLOBAL INTEL`."""
        src_filter = self._triage_source_filter  # None | "TRIAGING" | "CONFIRMED" | "LIVE" | "DRIFT" | "CODE" | "GLOBAL INTEL"

        if src_filter == "GLOBAL INTEL":
            global_rows: list[dict[str, Any]] = []
            for adv in self._advisories:
                row = dict(adv)
                row["_kind"] = "advisory"
                global_rows.append(row)
            self._unified_triage = global_rows
            return global_rows

        findings_by_id = {str(f.get("id") or ""): f for f in self._audits if f.get("id")}
        covered_findings: set[str] = set()
        covered_repo_refs: set[tuple[str, str]] = set()
        merged: list[dict[str, Any]] = []

        def _record_repo_ref(repo_id_val: Any, *refs: Any) -> None:
            rid_s = str(repo_id_val or "").strip()
            for r in refs:
                ref_s = str(r or "").strip().upper()
                if ref_s:
                    covered_repo_refs.add((rid_s, ref_s))
                    if rid_s:
                        covered_repo_refs.add(("", ref_s))

        def _meets_triage_threshold(item: dict[str, Any]) -> bool:
            sev = str(item.get("severity") or "").strip().upper()
            if self._audits_severity_filter:
                return sev == self._audits_severity_filter
            if item.get("_kind") == "incident":
                return True
            if item.get("kev_listed") or item.get("is_malware"):
                return True
            if sev in {"CRITICAL", "HIGH", "MEDIUM"}:
                return True
            if sev in {"LOW", "INFO"}:
                return False
            return False

        # 1. Live runtime incidents & infrastructure drift (pinned above code findings)
        if src_filter in {None, "TRIAGING", "CONFIRMED", "LIVE", "DRIFT"}:
            for inc in self._incidents:
                inc_kind = str(inc.get("incident_kind") or "drift").lower()
                inc_st = str(inc.get("status") or "ACTIVE").upper()
                if inc_st in {"RESOLVED", "DISMISSED"} and src_filter in {None, "TRIAGING", "CONFIRMED"}:
                    continue
                if src_filter == "LIVE" and inc_kind == "drift":
                    continue
                if src_filter == "DRIFT" and inc_kind != "drift":
                    continue
                row = dict(inc)
                row["_kind"] = "incident"
                row["advisory_id"] = str(inc.get("rule_id") or "")
                row["repo_slug"] = str(inc.get("repo_slug") or inc.get("target_name") or "-")
                row["fix_id"] = str(inc.get("linked_fix_id") or "")
                row["finding_id"] = str(inc.get("linked_finding_id") or "")
                row["updated_at"] = inc.get("last_seen_at") or inc.get("updated_at")
                if _meets_triage_threshold(row):
                    merged.append(row)

        if src_filter in {None, "TRIAGING", "CONFIRMED", "CODE"}:
            for j in self._triage:
                jtype = str(j.get("job_type") or "").upper()
                if jtype in _NON_THREAT_JOB_TYPES:
                    continue
                row = dict(j)
                row["_kind"] = "job"
                fid = str(row.get("finding_id") or "")
                if fid:
                    covered_findings.add(fid)
                    linked = findings_by_id.get(fid)
                    if linked:
                        row.setdefault("file_path", linked.get("file_path") or "")
                        row.setdefault("line_number", linked.get("line_number") or 0)
                        row.setdefault("source_track", linked.get("source_track") or "")
                        row.setdefault("redacted_snippet", linked.get("redacted_snippet") or "")
                for rel_fid in row.get("related_finding_ids") or []:
                    if rel_fid:
                        covered_findings.add(str(rel_fid))
                _record_repo_ref(row.get("repo_id"), row.get("advisory_id"), row.get("cve_id"))
                if _meets_triage_threshold(row):
                    merged.append(row)

            for f in self._audits:
                fid = str(f.get("id") or "")
                if fid and fid in covered_findings:
                    continue
                rid = str(f.get("repo_id") or "")
                rule = str(f.get("advisory_id") or f.get("rule_id") or "")
                _record_repo_ref(rid, rule, f.get("advisory_id"), f.get("rule_id"))
                candidate = {
                    "_kind": "finding",
                    "id": fid,
                    "finding_id": fid,
                    "job_type": "",
                    "source_track": str(f.get("source_track") or ""),
                    "status": "OPEN",
                    "triage_verdict": "",
                    "severity": str(f.get("severity") or ""),
                    "kev_listed": bool(f.get("kev_listed", False)),
                    "is_malware": bool(f.get("is_malware", False) or rule.upper().startswith("MAL-")),
                    "repo_id": rid,
                    "repo_slug": self._repo_slug_for(rid),
                    "advisory_id": rule,
                    "rule_id": rule,
                    "title": str(f.get("title") or ""),
                    "summary": str(f.get("description") or ""),
                    "file_path": str(f.get("file_path") or ""),
                    "line_number": int(f.get("line_number") or 0),
                    "manifest_path": str(f.get("file_path") or ""),
                    "redacted_snippet": str(f.get("redacted_snippet") or ""),
                    "commit_sha": str(f.get("commit_sha") or ""),
                    "attempts": 0,
                    "max_attempts": 0,
                    "outcome": {},
                    "created_at": f.get("created_at"),
                    "updated_at": f.get("updated_at") or f.get("created_at"),
                }
                if _meets_triage_threshold(candidate):
                    merged.append(candidate)

            # Merge matched global advisories (affecting connected repos) not already covered by a job or finding
            for adv in self._advisories:
                matched_repos = adv.get("matched_repos") or []
                matched_cnt = int(adv.get("matched_count") or len(matched_repos))
                if matched_cnt <= 0:
                    continue
                refs = [
                    str(x or "").strip().upper()
                    for x in (
                        adv.get("advisory_ref"),
                        adv.get("ghsa_id"),
                        adv.get("cve_id"),
                        adv.get("external_id"),
                    )
                    if str(x or "").strip()
                ]
                already_covered = False
                if matched_repos:
                    all_repos_covered = True
                    for mr in matched_repos:
                        m_rid = str(mr.get("repo_id") or "").strip()
                        if not any((m_rid, ref) in covered_repo_refs for ref in refs):
                            all_repos_covered = False
                            break
                    already_covered = all_repos_covered
                else:
                    already_covered = any(("", ref) in covered_repo_refs for ref in refs)
                if already_covered:
                    continue
                adv_row = dict(adv)
                adv_row["_kind"] = "advisory"
                if _meets_triage_threshold(adv_row):
                    merged.append(adv_row)

        if src_filter == "TRIAGING":
            merged = [
                item
                for item in merged
                if (
                    item.get("_kind") == "job"
                    and str(item.get("status") or "").upper() in {"RUNNING", "QUEUED"}
                )
                or (
                    item.get("_kind") == "incident"
                    and str(item.get("status") or "").upper() in {"ACTIVE", "CONTAINED"}
                    and str(item.get("triage_status") or "").upper() in {"", "PENDING", "QUEUED", "RUNNING"}
                )
            ]
        elif src_filter == "CONFIRMED":
            merged = [
                item
                for item in merged
                if (
                    item.get("_kind") == "job"
                    and (
                        str(item.get("triage_verdict") or "").upper() == "AFFECTED"
                        or self._resolve_fix_for_triage_item(item) is not None
                    )
                )
                or item.get("_kind") in {"finding", "advisory"}
                or (
                    item.get("_kind") == "incident"
                    and str(item.get("status") or "").upper() in {"ACTIVE", "CONTAINED"}
                    and str(item.get("root_cause_class") or "").upper()
                    not in {"BENIGN_OPERATIONAL", "FALSE_POSITIVE", "NOT_AFFECTED"}
                )
            ]

        def _sort_key(item: dict[str, Any]) -> tuple[int, int, int, str, str]:
            st = str(item.get("status") or "").upper()
            vd = str(item.get("triage_verdict") or "").upper()
            has_fx = self._resolve_fix_for_triage_item(item) is not None
            emergency_rank = 0 if (item.get("is_malware") or item.get("kev_listed")) else 1
            sev_rank = SEVERITY_ORDER.get(str(item.get("severity") or "").upper(), 9)
            if item.get("_kind") == "incident":
                inc_kind = str(item.get("incident_kind") or "drift").lower()
                if st in {"ACTIVE", "CONTAINED"}:
                    bucket = -2 if inc_kind != "drift" else -1
                else:
                    bucket = 7
            elif item.get("_kind") == "advisory":
                bucket = 1 if (item.get("is_malware") or item.get("kev_listed")) else 4
            elif st == "RUNNING":
                bucket = 0
            elif st == "QUEUED":
                bucket = 1
            elif vd == "AFFECTED" or has_fx:
                bucket = 2
            elif st in {"FAILED", "DEAD_LETTER"}:
                bucket = 3
            elif st == "OPEN":
                bucket = 4
            elif vd == "NOT_AFFECTED":
                bucket = 5
            else:
                bucket = 6
            return (
                bucket,
                emergency_rank,
                sev_rank,
                str(item.get("updated_at") or item.get("published_at") or ""),
                str(item.get("id") or ""),
            )

        merged.sort(key=_sort_key)
        self._unified_triage = merged
        if src_filter is None:
            self._workspace_threats_count = len(merged)
        return merged

    def _render_infra_table(self) -> None:
        selected_id, prev_row, prev_scroll_y, prev_scroll_x = self._capture_selection("infra")
        tbl = self._prepare_table_for_rows("infra")
        pal = self._pal
        shown: list[dict[str, Any]] = []
        for t in self._infra_targets:
            kind_lbl = format_infra_kind(t.get("target_kind"))
            pol = str(t.get("containment_mode") or "observe")
            if not self._matches_filter(
                t.get("name"),
                t.get("target_key"),
                t.get("target_kind"),
                kind_lbl,
                t.get("status"),
                pol,
                t.get("repo_slug"),
                t.get("last_summary"),
            ):
                continue
            shown.append(t)
            if not t.get("enabled", True):
                pol_cell = _cell_text("○ Paused ▸", 18, style=pal.ink_muted)
            elif pol == "auto_contain":
                pol_cell = _cell_text("● Auto-contain ▸", 18, style=pal.emerald)
            else:
                pol_cell = _cell_text("○ Observe ▸", 18, style=pal.ochre)
            tbl.add_row(
                format_shield_status(t.get("status"), on_dark=self._dark_mode),
                _cell_text(kind_lbl, 12),
                _cell_text(t.get("name") or t.get("target_key") or "-", 26),
                pol_cell,
                _cell_text(t.get("repo_slug") or "-", 22),
                _cell_text(relative_time(t.get("last_checked_at")), 10),
            )

        self._restore_selection(
            "infra",
            tbl,
            shown,
            selected_id=selected_id,
            prev_row=prev_row,
            prev_scroll_y=prev_scroll_y,
            prev_scroll_x=prev_scroll_x,
        )

    def _render_repos_table(self) -> None:
        selected_id, prev_row, prev_scroll_y, prev_scroll_x = self._capture_selection("repos")
        tbl = self._prepare_table_for_rows("repos")

        pal = self._pal
        shown: list[dict[str, Any]] = []
        for r in self._repos:
            bl = r.get("latest_baseline") or {}
            if not self._matches_filter(
                r.get("github_slug"), r.get("default_branch"), r.get("auto_pr_mode"), bl.get("status")
            ):
                continue
            shown.append(r)
            has_auto_pr_app = bool(r.get("rollout_installation_id"))
            mode = str(r.get("auto_pr_mode") or "observe").lower()
            if not has_auto_pr_app:
                if mode == "observe":
                    auto_pr_cell = _cell_text("○ Set up Auto-PR ▸", 24, style=pal.ochre)
                else:
                    auto_pr_cell = _cell_text("⚠ Connect GitHub ▸", 24, style=f"bold {pal.ochre}")
            elif mode == "safe_deps":
                auto_pr_cell = _cell_text("● Safe deps ▸", 24, style=pal.emerald)
            elif mode == "full":
                auto_pr_cell = _cell_text("● Full fixes ▸", 24, style=pal.emerald)
            else:
                auto_pr_cell = _cell_text("○ Off (observe) ▸", 24, style=pal.ink_muted)
            if bl:
                st = str(bl.get("status") or "").upper()
                bl_style = pal.emerald if st in {"PASSED", "OK", "TESTS_PASSED"} else (pal.clay if "FAIL" in st else pal.ochre)
                bl_cell = _cell_text(f"{bl.get('status')} ({bl.get('duration_ms', 0)}ms)", 22, style=bl_style)
            else:
                bl_cell = _cell_text("Unchecked", 22, style=pal.ink_muted)
            tbl.add_row(
                _cell_text(r.get("github_slug") or "-", 30),
                _cell_text(r.get("default_branch") or "-", 12),
                auto_pr_cell,
                bl_cell,
                _cell_text(relative_time(r.get("updated_at") or r.get("created_at")), 10),
            )

        self._restore_selection(
            "repos",
            tbl,
            shown,
            selected_id=selected_id,
            prev_row=prev_row,
            prev_scroll_y=prev_scroll_y,
            prev_scroll_x=prev_scroll_x,
        )

    def _render_triage_table(self) -> None:
        selected_id, prev_row, prev_scroll_y, prev_scroll_x = self._capture_selection("triage")
        tbl = self._prepare_table_for_rows("triage")

        items = self._build_unified_triage_items()
        shown: list[dict[str, Any]] = []
        for item in items:
            if item.get("_kind") == "advisory":
                ref = str(item.get("advisory_ref") or item.get("ghsa_id") or item.get("cve_id") or item.get("external_id") or "-")
                pkg = f"{item.get('ecosystem')}:{item.get('package_name')}" if item.get("ecosystem") else str(item.get("package_name") or "-")
                matched_repos = item.get("matched_repos") or []
                matched_cnt = int(item.get("matched_count") or len(matched_repos))
                matched_slugs = " ".join(m.get("repo_slug", "") for m in matched_repos)
                if not self._matches_filter(
                    item.get("severity"),
                    item.get("source"),
                    "kev" if item.get("kev_listed") else "",
                    "malware" if item.get("is_malware") else "",
                    ref,
                    item.get("cve_id"),
                    pkg,
                    item.get("title"),
                    item.get("stack_status"),
                    matched_slugs,
                ):
                    continue
                shown.append(item)
                repo_lbl = str(matched_repos[0].get("repo_slug") or "-") if matched_repos else "Global intel"
                if len(matched_repos) > 1:
                    repo_lbl = f"{repo_lbl} +{len(matched_repos) - 1}"
                target_cell = Text(no_wrap=True, overflow="ellipsis")
                flags = format_threat_flags(
                    kev_listed=bool(item.get("kev_listed")),
                    is_malware=bool(item.get("is_malware")),
                )
                if len(flags) > 0:
                    target_cell.append_text(flags)
                    target_cell.append(" ")
                    avail = max(4, 26 - len(flags.plain) - 1)
                else:
                    avail = 26
                target_raw = f"{ref} · {pkg}"
                target_cell.append(target_raw if len(target_raw) <= avail else target_raw[: max(1, avail - 1)] + "…")
                fix_txt = f"fix {item['fixed_version']}" if item.get("fixed_version") else str(item.get("affected_range") or "-")
                tbl.add_row(
                    format_stack_match(matched_cnt, on_dark=self._dark_mode),
                    format_advisory_source(
                        item.get("source"),
                        kev_listed=bool(item.get("kev_listed")),
                        is_malware=bool(item.get("is_malware")),
                        on_dark=self._dark_mode,
                    ),
                    format_severity_chip(item.get("severity"), on_dark=self._dark_mode),
                    _cell_text(repo_lbl, 22, style=self._pal.ink if matched_repos else self._pal.ink_muted),
                    target_cell,
                    _cell_text(fix_txt, 17, style=self._pal.emerald if item.get("fixed_version") else self._pal.ink_muted),
                    _cell_text(relative_time(item.get("updated_at") or item.get("published_at")), 8),
                )
                continue

            if item.get("_kind") == "incident":
                inc_kind = str(item.get("incident_kind") or "drift")
                target = str(item.get("title") or item.get("rule_id") or "-")
                fx = self._resolve_fix_for_triage_item(item)
                if not self._matches_filter(
                    item.get("status"),
                    inc_kind,
                    item.get("rule_id"),
                    item.get("severity"),
                    item.get("root_cause_class"),
                    item.get("triage_status"),
                    item.get("recommended_action"),
                    item.get("triage_reasoning"),
                    item.get("target_name"),
                    item.get("repo_slug"),
                    target,
                    item.get("summary"),
                ):
                    continue
                shown.append(item)
                if fx:
                    fix_cell = format_fix_progress(fx.get("validation_status"), has_fix=True, on_dark=self._dark_mode)
                elif item.get("status") == "CONTAINED":
                    fix_cell = _cell_text("■ Contained", 17, style=f"bold {self._pal.clay}")
                elif item.get("linked_finding_id"):
                    fix_cell = _cell_text("● Remediating", 17, style=self._pal.emerald)
                elif str(item.get("triage_status") or "").upper() in {"TRIAGED", "RUNNING", "FAILED"}:
                    fix_cell = format_incident_triage_status(
                        item.get("triage_status"),
                        item.get("root_cause_class"),
                        on_dark=self._dark_mode,
                    )
                else:
                    fix_cell = _cell_text("F2 Triage · F5 Fix", 18, style=self._pal.ochre)
                tbl.add_row(
                    format_incident_state(item.get("status"), on_dark=self._dark_mode),
                    format_incident_kind(inc_kind),
                    format_severity_chip(item.get("severity"), on_dark=self._dark_mode),
                    _cell_text(item.get("target_name") or item.get("repo_slug") or "-", 22),
                    _cell_text(target, 26),
                    fix_cell,
                    _cell_text(relative_time(item.get("last_seen_at") or item.get("updated_at")), 8),
                )
                continue

            target = " ".join(format_triage_target(item).split())
            stage_lbl = (
                format_job_stage(str(item.get("job_type") or ""))
                if item.get("job_type")
                else format_track_label(str(item.get("source_track") or ""))
            )
            fx = self._resolve_fix_for_triage_item(item)
            in_pipe, pipe_lbl, _pipe_reason = classify_triage_pipeline(item, has_fix=bool(fx))
            if not self._matches_filter(
                item.get("status"),
                item.get("triage_verdict"),
                item.get("job_type"),
                item.get("source_track"),
                stage_lbl,
                "in pipeline" if in_pipe else "manual",
                pipe_lbl,
                item.get("severity"),
                "kev" if item.get("kev_listed") else "",
                "malware" if item.get("is_malware") else "",
                item.get("repo_slug"),
                target,
                item.get("file_path"),
                item.get("triage_reasoning"),
                item.get("last_error"),
                fx.get("validation_status") if fx else "",
            ):
                continue
            shown.append(item)
            if fx:
                fix_cell = format_fix_progress(fx.get("validation_status"), has_fix=True, on_dark=self._dark_mode)
            elif in_pipe:
                st_up = str(item.get("status") or "").upper()
                pipe_style = (
                    f"bold {self._pal.clay}"
                    if st_up in {"FAILED", "DEAD_LETTER"}
                    else (f"bold {self._pal.ochre}" if st_up == "RUNNING" else self._pal.emerald)
                )
                fix_cell = _cell_text(pipe_lbl, 17, style=pipe_style)
            elif item.get("_kind") == "finding":
                fix_cell = _cell_text(pipe_lbl, 17, style=self._pal.ink_muted)
            else:
                fix_cell = _cell_text(pipe_lbl, 17, style=self._pal.ink_faint)
            target_cell = Text(no_wrap=True, overflow="ellipsis")
            flags = format_threat_flags(
                kev_listed=bool(item.get("kev_listed")),
                is_malware=bool(item.get("is_malware")),
            )
            if len(flags) > 0:
                target_cell.append_text(flags)
                target_cell.append(" ")
                avail = max(4, 26 - len(flags.plain) - 1)
            else:
                avail = 26
            target_part = target if len(target) <= avail else target[: max(1, avail - 1)] + "…"
            target_cell.append(target_part)
            tbl.add_row(
                format_triage_state(
                    item.get("status"),
                    item.get("triage_verdict"),
                    in_pipeline=in_pipe,
                    has_fix=bool(fx),
                    on_dark=self._dark_mode,
                ),
                _cell_text(stage_lbl, 12),
                format_severity_chip(item.get("severity"), on_dark=self._dark_mode),
                _cell_text(item.get("repo_slug") or "-", 22),
                target_cell,
                fix_cell,
                _cell_text(relative_time(item.get("updated_at") or item.get("created_at")), 8),
            )

        self._restore_selection(
            "triage",
            tbl,
            shown,
            selected_id=selected_id,
            prev_row=prev_row,
            prev_scroll_y=prev_scroll_y,
            prev_scroll_x=prev_scroll_x,
        )

    def _build_unified_action_rows(self) -> list[dict[str, Any]]:
        """Merge containment orders, virtual patches, verified fixes (linked with PRs), and standalone PRs.

        Every row is assigned a visible urgency tier (`NOW`, `REVIEW`, `OPEN`, `DONE`) and latest
        event timestamp (`_event_ts`). In default `urgency` mode, tiers render in order
        `NOW → REVIEW → OPEN → DONE` and strictly newest-first within each tier (all resolved
        `DONE` history shares one chronological timeline). In `newest` mode, all rows sort purely
        newest-first while retaining their visible urgency badges.
        """
        rows_with_key: list[tuple[tuple[int, int, float], dict[str, Any]]] = []

        # Map PRs by included_fix_id / fix_id so fixes and their PRs render as ONE unified row
        pr_by_fix_id: dict[str, dict[str, Any]] = {}
        for pr in self._prs:
            fids = [str(x) for x in (pr.get("included_fix_ids") or []) if x]
            if pr.get("fix_id"):
                fids.append(str(pr["fix_id"]))
            for fid in fids:
                prev = pr_by_fix_id.get(fid)
                if prev is None or (
                    str(prev.get("status") or "").upper() == "CLOSED"
                    and str(pr.get("status") or "").upper() != "CLOSED"
                ):
                    pr_by_fix_id[fid] = pr

        linked_pr_keys: set[str] = set()

        def _pr_key(pr_obj: dict[str, Any]) -> str:
            return str(
                pr_obj.get("id")
                or f"{pr_obj.get('repo_id') or pr_obj.get('repo_slug')}:{pr_obj.get('pr_number')}:{pr_obj.get('branch_name')}"
            )

        # 1. Containment orders (live infra / app-edge / control-plane)
        for o in self._action_orders:
            st = str(o.get("status") or "").upper()
            if st == "PENDING_APPROVAL":
                urg_rank, sub_rank, urg_label = 0, 0, "NOW"
            elif st in {"DISPATCHED", "APPLIED", "RELEASE_PENDING"}:
                urg_rank, sub_rank, urg_label = 0, 1, "NOW"
            else:
                urg_rank, sub_rank, urg_label = 3, 0, "DONE"
            event_ts, event_ep = _latest_iso_ts(
                o.get("updated_at"),
                o.get("released_at"),
                o.get("applied_at"),
                o.get("dispatched_at"),
                o.get("created_at"),
            )
            row_obj = {
                "_action_kind": "order",
                "_urgency_rank": urg_rank,
                "_urgency_label": urg_label,
                "_event_ts": event_ts,
                **o,
            }
            rows_with_key.append(((urg_rank, sub_rank, event_ep), row_obj))

        # 2. Virtual patches (edge / Cilium L7 / Cloudflare WAF)
        for vp in self._action_virtual_patches:
            st = str(vp.get("status") or "").upper()
            if st == "PENDING_APPROVAL":
                urg_rank, sub_rank, urg_label = 0, 0, "NOW"
            elif st == "ACTIVE_BLOCK":
                urg_rank, sub_rank, urg_label = 0, 1, "NOW"
            elif st == "SHADOW":
                urg_rank, sub_rank, urg_label = 1, 0, "REVIEW"
            else:
                urg_rank, sub_rank, urg_label = 3, 0, "DONE"
            event_ts, event_ep = _latest_iso_ts(
                vp.get("updated_at"),
                vp.get("promoted_at"),
                vp.get("shadow_started_at"),
                vp.get("created_at"),
            )
            row_obj = {
                "_action_kind": "virtual_patch",
                "_urgency_rank": urg_rank,
                "_urgency_label": urg_label,
                "_event_ts": event_ts,
                **vp,
            }
            rows_with_key.append(((urg_rank, sub_rank, event_ep), row_obj))

        # 3. Verified code / IaC patches (seamlessly merged with linked PR if opened)
        for fx in self._fixes:
            fx_id = str(fx.get("id") or "")
            linked_pr = fx.get("pull_request") if isinstance(fx.get("pull_request"), dict) else pr_by_fix_id.get(fx_id)
            if isinstance(linked_pr, dict):
                linked_pr_keys.add(_pr_key(linked_pr))
            pr_st = str((linked_pr or {}).get("status") or "").upper() if isinstance(linked_pr, dict) else ""
            rev_st = str(fx.get("review_status") or "UNREVIEWED").upper()
            res_st = str(fx.get("resolution_status") or "OPEN").upper()
            if pr_st in {"OPEN", "DRAFT"} or res_st == "PR_OPEN":
                urg_rank, sub_rank, urg_label = 2, 0, "OPEN"
            elif pr_st == "MERGED" or res_st in {"MERGED", "CLOSED"} or rev_st == "REJECTED":
                urg_rank, sub_rank, urg_label = 3, 0, "DONE"
            else:
                urg_rank, sub_rank, urg_label = 1, 0, "REVIEW"
            event_ts, event_ep = _latest_iso_ts(
                fx.get("updated_at"),
                fx.get("created_at"),
                (linked_pr or {}).get("updated_at") if isinstance(linked_pr, dict) else "",
                (linked_pr or {}).get("created_at") if isinstance(linked_pr, dict) else "",
            )
            row_obj = {
                "_action_kind": "fix",
                "_urgency_rank": urg_rank,
                "_urgency_label": urg_label,
                "_event_ts": event_ts,
                **fx,
            }
            if isinstance(linked_pr, dict):
                row_obj["pull_request"] = linked_pr
            rows_with_key.append(((urg_rank, sub_rank, event_ep), row_obj))

        # 4. Standalone PRs not already linked to any fix row
        for pr in self._prs:
            if _pr_key(pr) in linked_pr_keys:
                continue
            pr_st = str(pr.get("status") or "").upper()
            if pr_st in {"OPEN", "DRAFT"}:
                urg_rank, sub_rank, urg_label = 2, 0, "OPEN"
            else:
                urg_rank, sub_rank, urg_label = 3, 0, "DONE"
            event_ts, event_ep = _latest_iso_ts(pr.get("updated_at"), pr.get("created_at"))
            row_obj = {
                "_action_kind": "pr",
                "_urgency_rank": urg_rank,
                "_urgency_label": urg_label,
                "_event_ts": event_ts,
                **pr,
            }
            rows_with_key.append(((urg_rank, sub_rank, event_ep), row_obj))

        if self._actions_sort_mode == "newest":
            rows_with_key.sort(key=lambda item: (-item[0][2], item[0][0], item[0][1]))
        else:
            rows_with_key.sort(key=lambda item: (item[0][0], item[0][1], -item[0][2]))
        return [r for _k, r in rows_with_key]

    def _render_prs_table(self) -> None:
        selected_id, prev_row, prev_scroll_y, prev_scroll_x = self._capture_selection("prs")
        tbl = self._prepare_table_for_rows("prs")

        shown: list[dict[str, Any]] = []
        src_filter = self._actions_source_filter
        unified = self._build_unified_action_rows()

        for row_obj in unified:
            ak = str(row_obj.get("_action_kind") or "")
            urg_lbl = str(row_obj.get("_urgency_label") or "DONE")
            urg_txt, urg_style = _format_action_urgency(urg_lbl, self._pal)
            is_done = urg_lbl == "DONE"
            muted = self._pal.ink_muted
            row_ts = row_obj.get("_event_ts") or row_obj.get("updated_at") or row_obj.get("created_at")

            if ak == "order":
                st = str(row_obj.get("status") or "-").upper()
                if src_filter == "PATCHES & PRS":
                    continue
                if src_filter == "NEEDS APPROVAL" and st != "PENDING_APPROVAL":
                    continue
                target_lbl = str(row_obj.get("target_key") or row_obj.get("target_name") or "-")
                why_lbl = str(
                    row_obj.get("incident_title")
                    or row_obj.get("why_necessary")
                    or row_obj.get("reason")
                    or "-"
                )
                if not self._matches_filter(
                    urg_lbl,
                    row_obj.get("id"),
                    row_obj.get("tier"),
                    st,
                    row_obj.get("action"),
                    target_lbl,
                    why_lbl,
                    row_obj.get("incident_rule_id"),
                ):
                    continue
                shown.append(row_obj)
                if st == "PENDING_APPROVAL":
                    st_txt, st_style = "● Approve?", f"bold {self._pal.ochre}"
                elif st == "RELEASE_PENDING":
                    st_txt, st_style = "◐ Releasing", self._pal.ochre
                elif st == "DISPATCHED":
                    st_txt, st_style = "◐ Dispatched", self._pal.ochre
                elif st == "APPLIED":
                    st_txt, st_style = "■ Applied", f"bold {self._pal.clay}"
                elif st in {"RELEASED", "EXPIRED", "CANCELLED"}:
                    st_txt, st_style = f"✓ {st.title()}", muted
                else:
                    st_txt, st_style = f"✗ {st.title()}", self._pal.clay if not is_done else muted
                tier_lbl = (
                    str(row_obj.get("tier") or "contain")
                    .replace("tier1_", "K8s ")
                    .replace("tier2_", "")
                    .replace("tier3_", "Cloud ")
                    .replace("control_plane", "Control")
                )
                tbl.add_row(
                    _cell_text(urg_txt, 9, style=urg_style),
                    _cell_text(tier_lbl, 11, style=muted if is_done else f"bold {self._pal.ink}"),
                    _cell_text(st_txt, 15, style=st_style),
                    _cell_text(str(row_obj.get("action") or "-"), 26, style=muted if is_done else ""),
                    _cell_text(target_lbl, 22, style=muted if is_done else ""),
                    _cell_text(why_lbl, 29, style=muted),
                    _cell_text(relative_time(row_ts), 9, style=muted),
                )
            elif ak == "virtual_patch":
                st = str(row_obj.get("status") or "-").upper()
                if src_filter == "PATCHES & PRS":
                    continue
                if src_filter == "NEEDS APPROVAL" and st not in {"PENDING_APPROVAL", "SHADOW"}:
                    continue
                target_lbl = str(
                    row_obj.get("target_key")
                    or row_obj.get("target_name")
                    or row_obj.get("repo_slug")
                    or "-"
                )
                why_lbl = str(row_obj.get("why_necessary") or row_obj.get("summary") or row_obj.get("title") or "-")
                if not self._matches_filter(
                    urg_lbl,
                    row_obj.get("id"),
                    "virtual_patch",
                    st,
                    row_obj.get("title"),
                    row_obj.get("enforcement_target"),
                    target_lbl,
                    why_lbl,
                ):
                    continue
                shown.append(row_obj)
                if st == "PENDING_APPROVAL":
                    st_txt, st_style = "● Approve?", f"bold {self._pal.ochre}"
                elif st == "SHADOW":
                    st_txt, st_style = "◐ Shadow", self._pal.ochre
                elif st == "ACTIVE_BLOCK":
                    st_txt, st_style = "■ Blocking", f"bold {self._pal.clay}"
                else:
                    st_txt, st_style = f"✓ {st.replace('_', ' ').title()}", muted
                tbl.add_row(
                    _cell_text(urg_txt, 9, style=urg_style),
                    _cell_text("Virt Patch", 11, style=muted if is_done else f"bold {self._pal.ochre}"),
                    _cell_text(st_txt, 15, style=st_style),
                    _cell_text(str(row_obj.get("title") or row_obj.get("rule_id") or "-"), 26, style=muted if is_done else ""),
                    _cell_text(target_lbl, 22, style=muted if is_done else ""),
                    _cell_text(why_lbl, 29, style=muted),
                    _cell_text(relative_time(row_ts), 9, style=muted),
                )
            elif ak == "fix":
                if src_filter == "CONTAINMENT":
                    continue
                pr_obj = row_obj.get("pull_request") if isinstance(row_obj.get("pull_request"), dict) else None
                pr_st = str((pr_obj or {}).get("status") or "").upper()
                rev_st = str(row_obj.get("review_status") or "UNREVIEWED").upper()
                res_st = str(row_obj.get("resolution_status") or "OPEN").upper()
                needs_action = res_st == "OPEN" and rev_st in {"UNREVIEWED", "APPROVED"} and pr_st not in {"OPEN", "DRAFT", "MERGED"}
                if src_filter == "NEEDS APPROVAL" and not needs_action:
                    continue
                slug = str(row_obj.get("repo_slug") or self._repo_slug_for(row_obj.get("repo_id")))
                repo_mode = str(
                    row_obj.get("repo_auto_pr_mode")
                    or (self._repos_by_id.get(str(row_obj.get("repo_id") or "")) or {}).get("auto_pr_mode")
                    or "observe"
                ).lower()
                why_lbl = str(
                    row_obj.get("why_necessary")
                    or row_obj.get("triage_reasoning")
                    or row_obj.get("summary")
                    or row_obj.get("advisory_id")
                    or "-"
                )
                if not self._matches_filter(
                    urg_lbl,
                    row_obj.get("id"),
                    row_obj.get("severity"),
                    row_obj.get("validation_status"),
                    rev_st,
                    res_st,
                    slug,
                    row_obj.get("title"),
                    row_obj.get("advisory_id"),
                    why_lbl,
                    (pr_obj or {}).get("pr_number"),
                ):
                    continue
                shown.append(row_obj)
                val_st = str(row_obj.get("validation_status") or "").upper()
                if pr_obj and pr_st in {"OPEN", "DRAFT"}:
                    st_txt, st_style = f"✓ PR #{pr_obj.get('pr_number', '-')}", self._pal.emerald
                elif res_st == "PR_OPEN":
                    st_txt, st_style = "✓ PR Open", self._pal.emerald
                elif (pr_obj and pr_st == "MERGED") or res_st == "MERGED":
                    pr_num = pr_obj.get("pr_number", "-") if pr_obj else "-"
                    st_txt, st_style = f"✓ Merged #{pr_num}", self._pal.emerald
                elif rev_st == "REJECTED":
                    st_txt, st_style = "✗ Rejected", muted
                elif res_st == "CLOSED":
                    st_txt, st_style = "✓ Closed", muted
                elif rev_st == "APPROVED":
                    st_txt, st_style = "● Ready for PR", f"bold {self._pal.emerald}"
                elif val_st in {"PENDING", "DIFF_APPLIES"}:
                    st_txt, st_style = "▲ Manual check", f"bold {self._pal.ochre}"
                elif repo_mode == "observe":
                    st_txt, st_style = "○ Proposed", self._pal.ochre
                else:
                    st_txt, st_style = "● Approve?", f"bold {self._pal.ochre}"
                sev_u = str(row_obj.get("severity") or "").upper()
                sev_short = "MED" if sev_u == "MEDIUM" else sev_u[:4]
                type_lbl = f"Patch {sev_short}" if sev_short else "Code Patch"
                type_style = (
                    muted
                    if is_done
                    else (self._pal.clay if sev_u == "CRITICAL" else (self._pal.ochre if sev_u == "HIGH" else self._pal.emerald))
                )
                tbl.add_row(
                    _cell_text(urg_txt, 9, style=urg_style),
                    _cell_text(type_lbl, 11, style=type_style),
                    _cell_text(st_txt, 15, style=st_style),
                    _cell_text(str(row_obj.get("title") or "-"), 26, style=muted if is_done else ""),
                    _cell_text(slug, 22, style=muted if is_done else ""),
                    _cell_text(why_lbl, 29, style=muted),
                    _cell_text(relative_time(row_ts), 9, style=muted),
                )
            else:
                if src_filter in {"CONTAINMENT", "NEEDS APPROVAL"}:
                    continue
                slug = str(row_obj.get("repo_slug") or self._repo_slug_for(row_obj.get("repo_id")))
                why_lbl = str(
                    row_obj.get("why_necessary")
                    or (", ".join(row_obj.get("linked_fix_titles") or []) if row_obj.get("linked_fix_titles") else "")
                    or row_obj.get("pr_url")
                    or "-"
                )
                if not self._matches_filter(
                    urg_lbl,
                    row_obj.get("pr_number"),
                    slug,
                    row_obj.get("branch_name"),
                    row_obj.get("status"),
                    row_obj.get("pr_url"),
                    why_lbl,
                ):
                    continue
                shown.append(row_obj)
                st = str(row_obj.get("status") or "-")
                st_style = self._pal.emerald if st.lower() in {"open", "merged"} else muted
                tbl.add_row(
                    _cell_text(urg_txt, 9, style=urg_style),
                    _cell_text("GitHub PR", 11, style=muted if is_done else self._pal.emerald),
                    _cell_text(st.upper(), 15, style=st_style),
                    _cell_text(f"PR #{row_obj.get('pr_number', '-')} {row_obj.get('branch_name') or ''}", 26, style=muted if is_done else ""),
                    _cell_text(slug, 22, style=muted if is_done else ""),
                    _cell_text(why_lbl, 29, style=muted),
                    _cell_text(relative_time(row_ts), 9, style=muted),
                )

        self._restore_selection(
            "prs",
            tbl,
            shown,
            selected_id=selected_id,
            prev_row=prev_row,
            prev_scroll_y=prev_scroll_y,
            prev_scroll_x=prev_scroll_x,
        )

    # ------------------------------------------------------------------
    # Header, Ribbon, Card Chrome & Split Detail Panes
    # ------------------------------------------------------------------

    def _has_triage_pagination(self) -> bool:
        return bool(
            self._triage_truncated
            or self._triage_offset > 0
            or self._audits_truncated
            or self._audits_offset > 0
        )

    def _update_nav_tabs(self) -> None:
        if self._triage_source_filter is None:
            local_threats = len(self._unified_triage)
        else:
            local_threats = self._workspace_threats_count
        threats_badge = (
            max(local_threats, self._triage_total_count + self._audits_total_count)
            if self._has_triage_pagination()
            else local_threats
        )
        counts = {
            "repos": len(self._repos),
            "infra": len(self._infra_targets),
            "triage": threats_badge,
            "prs": len(self._build_unified_action_rows()),
        }
        for key, _num, _label in _TAB_META:
            self.query_one(f"#nav-{key}", NavTab).set_state(
                count=counts[key], active=(key == self._active_tab), dark=self._dark_mode
            )

    def _update_top_status(self) -> None:
        t = Text()
        tenant = self._session.get("tenant") if isinstance(self._session, dict) else None
        if isinstance(tenant, dict) and (tenant.get("name") or tenant.get("slug")):
            ws_name = str(tenant.get("name") or tenant.get("slug"))
            role = self._session.get("role") or ""
            t.append(ws_name, style=f"bold {INV_TEXT}")
            if role:
                t.append(f" ({role})", style=INV_MUTED)
            t.append("  ", style=INV_MUTED)

        # Always-visible Live Shield pill
        sh = self._shield_summary or (
            self._session.get("shield") if isinstance(self._session, dict) and isinstance(self._session.get("shield"), dict) else {}
        )
        sh_st = str(sh.get("status") or "").upper()
        if sh_st == "CONTAINED":
            t.append("■ ", style=f"bold {CLAY}")
            t.append("CONTAINED", style=f"bold {CLAY}")
            t.append("  ", style=INV_MUTED)
        elif sh_st == "BREACH":
            t.append("■ ", style=f"bold {CLAY}")
            t.append("BREACH", style=f"bold {CLAY}")
            t.append("  ", style=INV_MUTED)
        elif sh_st == "DRIFT":
            n_drift = int(sh.get("drift_targets") or sh.get("active_incidents") or 1)
            t.append("▲ ", style=f"bold {OCHRE_DARK}")
            t.append(f"{n_drift} drift", style=f"bold {OCHRE_DARK}")
            t.append("  ", style=INV_MUTED)
        elif sh_st == "OK":
            t.append("● ", style=EMERALD_DARK)
            t.append("Shield OK", style=INV_TEXT)
            t.append("  ", style=INV_MUTED)

        killed = bool(self._session.get("rollout_kill_switch_effective")) if isinstance(self._session, dict) else False
        session_rollout_connected = (
            self._session.get("rollout_app_connected") if isinstance(self._session, dict) else None
        )
        session_rollout_repos = (
            self._session.get("rollout_repos_count") if isinstance(self._session, dict) else None
        )
        if session_rollout_connected is not None:
            rollout_app_connected = bool(session_rollout_connected)
            rollout_repos_count = int(session_rollout_repos or 0)
        else:
            rollout_repos_count = sum(1 for r in self._repos if r.get("rollout_installation_id"))
            rollout_app_connected = rollout_repos_count > 0

        if isinstance(tenant, dict) and tenant.get("contribute_anonymized_corpus") is False:
            t.append("○ ", style=INV_MUTED)
            t.append("Corpus OFF", style=INV_MUTED)
            t.append("  ", style=INV_MUTED)

        if killed:
            t.append("● ", style=CLAY)
            t.append("Auto-PR paused", style=CLAY)
        elif not rollout_app_connected:
            t.append("○ ", style=INV_MUTED)
            t.append("Auto-PR not connected", style=INV_MUTED)
        elif rollout_repos_count == 0:
            t.append("○ ", style=INV_MUTED)
            t.append("Auto-PR off (0 repos)", style=INV_MUTED)
        else:
            t.append("● ", style=EMERALD_DARK)
            t.append("Auto-PR live", style=INV_TEXT)
        self.query_one("#top-status", Static).update(t)

    def _render_summary_ribbon(self) -> None:
        pal = self._pal
        t = Text()
        tab = self._active_tab
        if tab == "infra":
            sh = self._shield_summary or {}
            tot = len(self._infra_targets)
            hlth = sum(1 for x in self._infra_targets if str(x.get("status") or "").upper() == "HEALTHY")
            drft = sum(1 for x in self._infra_targets if str(x.get("status") or "").upper() == "DRIFT")
            brch = sum(1 for x in self._infra_targets if str(x.get("status") or "").upper() in {"BREACH", "CONTAINED"})
            t.append(f"{tot} infra targets", style=f"bold {pal.ink}")
            t.append("  ·  ", style=pal.ink_faint)
            t.append("● ", style=pal.emerald if hlth else pal.ink_muted)
            t.append(f"{hlth} healthy", style=pal.emerald if hlth else pal.ink_muted)
            if drft:
                t.append("  ", style=pal.ink_faint)
                t.append(f"▲ {drft} drift", style=f"bold {pal.ochre}")
            if brch:
                t.append("  ", style=pal.ink_faint)
                t.append(f"■ {brch} breach/contained", style=f"bold {pal.clay}")
            if sh.get("sandbox_paused"):
                t.append("  ·  ", style=pal.ink_faint)
                t.append("■ SANDBOX PAUSED (K to resume)", style=f"bold {pal.clay}")
        elif tab == "triage" and self._triage_source_filter == "GLOBAL INTEL":
            c = self._advisories_counts
            total = c.get("total", len(self._advisories))
            matched = c.get("matched", sum(1 for a in self._advisories if a.get("matched_count")))
            crit = c.get("critical", sum(1 for a in self._advisories if a.get("severity") == "CRITICAL"))
            high = c.get("high", sum(1 for a in self._advisories if a.get("severity") == "HIGH"))
            kev_n = c.get("kev", sum(1 for a in self._advisories if a.get("kev_listed")))
            mal_n = c.get("malware", sum(1 for a in self._advisories if a.get("is_malware")))
            t.append(f"{total} global intel", style=f"bold {pal.ink}")
            t.append("  ·  ", style=pal.ink_faint)
            t.append("■ ", style=pal.clay)
            t.append(f"{matched} in stack", style=pal.clay if matched else pal.ink_muted)
            t.append("  ", style=pal.ink_faint)
            t.append("■ ", style=pal.clay)
            t.append(f"{crit} critical", style=pal.clay if crit else pal.ink_muted)
            t.append("  ", style=pal.ink_faint)
            t.append("■ ", style=pal.ochre)
            t.append(f"{high} high", style=pal.ochre if high else pal.ink_muted)
            if kev_n:
                t.append("  ", style=pal.ink_faint)
                t.append(f"■ {kev_n} KEV", style=f"bold {pal.clay}")
            if mal_n:
                t.append("  ", style=pal.ink_faint)
                t.append(f"■ {mal_n} malware", style=f"bold {pal.clay}")
        elif tab == "triage":
            items = self._unified_triage
            if self._has_triage_pagination():
                c = self._triage_counts
                total = max(len(items), self._triage_total_count + self._audits_total_count)
                running = int(c.get("running", 0))
                queued = int(c.get("queued", 0))
                not_aff = int(c.get("not_affected", 0))
                failed = int(c.get("failed", 0)) + int(c.get("dead_letter", 0))
                in_pipe = max(0, self._triage_total_count - not_aff)
                manual_n = self._audits_total_count
            else:
                total = len(items)
                running = sum(1 for i in items if i.get("status") == "RUNNING")
                queued = sum(1 for i in items if i.get("status") == "QUEUED")
                in_pipe = 0
                manual_n = 0
                for i in items:
                    if i.get("_kind") == "advisory":
                        continue
                    has_fx = self._resolve_fix_for_triage_item(i) is not None
                    ip, _, _ = classify_triage_pipeline(i, has_fix=has_fx)
                    if ip:
                        in_pipe += 1
                    elif i.get("_kind") == "finding":
                        manual_n += 1
                not_aff = sum(1 for i in items if i.get("triage_verdict") == "NOT_AFFECTED")
                failed = sum(1 for i in items if i.get("status") in {"FAILED", "DEAD_LETTER"})
            t.append(f"{total} threats", style=f"bold {pal.ink}")
            t.append("  ·  ", style=pal.ink_faint)
            t.append("● ", style=pal.emerald if in_pipe else pal.ink_muted)
            t.append(
                f"{in_pipe} in pipeline",
                style=f"bold {pal.emerald}" if in_pipe else pal.ink_muted,
            )
            if running or queued:
                t.append(f" ({running} running, {queued} queued)", style=pal.ochre if running else pal.ink_muted)
            t.append("  ", style=pal.ink_faint)
            t.append("○ ", style=pal.ochre if manual_n else pal.ink_muted)
            t.append(f"{manual_n} manual", style=pal.ochre if manual_n else pal.ink_muted)
            t.append("  ", style=pal.ink_faint)
            t.append("✓ ", style=pal.emerald)
            t.append(f"{not_aff} not affected", style=pal.emerald if not_aff else pal.ink_muted)
            if failed:
                t.append("  ", style=pal.ink_faint)
                t.append(f"✗ {failed} failed", style=f"bold {pal.clay}")
        elif tab == "repos":
            used, max_r = self._repo_quota
            auto_pr_n = sum(1 for r in self._repos if r.get("rollout_installation_id"))
            quota_str = f"{used} / {max_r} repos" if max_r is not None else f"{len(self._repos)} repos"
            t.append(quota_str, style=f"bold {pal.ink}")
            t.append("   ·   ", style=pal.ink_faint)
            t.append("● ", style=pal.emerald)
            t.append(f"{auto_pr_n} Auto-PR connected", style=pal.emerald if auto_pr_n else pal.ink_muted)
            t.append("   ", style=pal.ink_faint)
            t.append("○ ", style=pal.ink_muted)
            t.append(f"{max(0, len(self._repos) - auto_pr_n)} read-only", style=pal.ink_muted)
        else:
            unified_actions = self._build_unified_action_rows()
            now_n = sum(1 for r in unified_actions if r.get("_urgency_label") == "NOW")
            review_n = sum(1 for r in unified_actions if r.get("_urgency_label") == "REVIEW")
            open_n = sum(1 for r in unified_actions if r.get("_urgency_label") == "OPEN")
            done_n = sum(1 for r in unified_actions if r.get("_urgency_label") == "DONE")
            t.append(f"{len(unified_actions)} action(s)", style=f"bold {pal.ink}")
            t.append("   ·   ", style=pal.ink_faint)
            t.append("▲ ", style=pal.clay if now_n else pal.ink_muted)
            t.append(f"{now_n} now", style=f"bold {pal.clay}" if now_n else pal.ink_muted)
            t.append("   ", style=pal.ink_faint)
            t.append("● ", style=pal.ochre if review_n else pal.ink_muted)
            t.append(f"{review_n} review", style=f"bold {pal.ochre}" if review_n else pal.ink_muted)
            t.append("   ", style=pal.ink_faint)
            t.append("○ ", style=pal.emerald if open_n else pal.ink_muted)
            t.append(f"{open_n} open", style=pal.emerald if open_n else pal.ink_muted)
            t.append("   ·   ", style=pal.ink_faint)
            t.append(f"· {done_n} done", style=pal.ink_muted)

        if self._filter_query.strip():
            t.append("  ·  ", style=pal.ink_faint)
            t.append(f"filter: {self._filter_query.strip()}", style=f"bold {pal.emerald}")

        self.query_one("#ribbon-kpis", Static).update(t)

    def _update_table_chrome(self) -> None:
        card = self.query_one("#ledger-table-card", Vertical)
        tab = self._active_tab
        tenant = self._session.get("tenant") if isinstance(self._session, dict) else None
        ws_sub = "ordered by workspace"
        if isinstance(tenant, dict) and (tenant.get("name") or tenant.get("slug")):
            ws_name = str(tenant.get("name") or tenant.get("slug"))
            ws_slug = str(tenant.get("slug") or "")
            ws_sub = f"workspace: {ws_name} ({ws_slug})" if ws_slug and ws_slug != ws_name else f"workspace: {ws_name}"
        if self._triage_source_filter == "GLOBAL INTEL":
            triage_title = "■ Global threat intel feed (GHSA · Malware · OSV · CISA KEV)"
            triage_sub = "filter: GLOBAL INTEL (g cycle back to workspace threats) · F2 Scan matched repo"
        else:
            triage_title = "■ Threats (runtime + drift + code + matched CVEs)"
            triage_sub = "all workspace threats & live AI triage · g filter (TRIAGING/CONFIRMED/LIVE/DRIFT/CODE/GLOBAL INTEL)"
            if self._triage_source_filter:
                triage_sub = f"filter: {self._triage_source_filter} (g cycle) · {triage_sub}"
            if self._audits_severity_filter:
                triage_sub = f"severity: {self._audits_severity_filter} (v cycle)"
            if self._has_triage_pagination():
                page_no = max(
                    (self._triage_offset // max(1, self._triage_limit)) + 1,
                    (self._audits_offset // max(1, self._audits_limit)) + 1,
                )
                total_pages = max(
                    1,
                    (self._triage_total_count + self._triage_limit - 1) // max(1, self._triage_limit),
                    (self._audits_total_count + self._audits_limit - 1) // max(1, self._audits_limit),
                )
                triage_sub = f"{triage_sub} · page {page_no}/{total_pages} ([ / ])"
        has_more_pages = self._has_triage_pagination() and self._triage_source_filter != "GLOBAL INTEL"
        sort_lbl = "urgency ↓ then newest (s)" if self._actions_sort_mode == "urgency" else "newest ↓ (s)"
        actions_sub = (
            f"filter: {self._actions_source_filter} (g) · sort: {sort_lbl} · containment, virtual patches, patches & PRs"
            if self._actions_source_filter
            else f"sort: {sort_lbl} · F4 approve · F5 PR · F6 release/reject · g filter"
        )
        titles = {
            "repos": ("■ Connected repositories", ws_sub),
            "infra": ("■ Live infrastructure & runtime shield", "K8s posture · opt-in actuators · air-gap canary · cloud · Tetragon eBPF"),
            "triage": (triage_title, triage_sub),
            "prs": ("■ Unified actions (Containment, Virtual Patches, Fixes & PRs)", actions_sub),
        }
        title, sub = titles[tab]
        if self._filter_query.strip():
            sub = f"filter: {self._filter_query.strip()} · {sub}"
        card.border_title = title
        card.border_subtitle = sub

        tbl = self.query_one(_TAB_TABLE_IDS[tab], DataTable)
        rows = self._shown_rows[tab]
        idx = (tbl.cursor_row + 1) if rows and tbl.cursor_row is not None else 0
        footer_left = f"row {idx} of {len(rows)}"
        if tab == "triage" and has_more_pages:
            footer_left = (
                f"{footer_left} · total {self._triage_total_count} jobs, {self._audits_total_count} manual"
            )
        self.query_one("#table-footer-left", Static).update(footer_left)
        self.query_one("#table-footer-right", Static).update(self._build_table_footer_right(tab, rows))

    def _build_table_footer_right(self, tab: str, rows: list[dict[str, Any]]) -> str:
        if tab == "infra":
            kinds: dict[str, int] = {}
            for r in rows:
                k = format_infra_kind(r.get("target_kind"))
                kinds[k] = kinds.get(k, 0) + 1
            return "  ·  ".join(f"{k} {v}" for k, v in kinds.items()) or "press b to bootstrap or c to connect infra"
        if tab == "triage":
            stages: dict[str, int] = {}
            for r in rows:
                if r.get("_kind") == "incident":
                    lbl = "Incidents"
                elif r.get("_kind") == "advisory":
                    lbl = str(r.get("source") or "intel").upper()
                elif r.get("job_type"):
                    lbl = format_job_stage(str(r.get("job_type") or ""))
                else:
                    lbl = format_track_label(str(r.get("source_track") or ""))
                stages[lbl] = stages.get(lbl, 0) + 1
            return "  ·  ".join(f"{k} {v}" for k, v in stages.items()) or "no active threats"
        if tab == "repos":
            modes: dict[str, int] = {}
            for r in rows:
                m = str(r.get("auto_pr_mode") or "observe")
                modes[m] = modes.get(m, 0) + 1
            return "  ·  ".join(f"{k} {v}" for k, v in modes.items()) or "no repositories connected"
        if rows:
            n_ord = sum(1 for r in rows if r.get("_action_kind") == "order")
            n_vp = sum(1 for r in rows if r.get("_action_kind") == "virtual_patch")
            n_fx = sum(1 for r in rows if r.get("_action_kind") == "fix")
            n_pr = sum(1 for r in rows if r.get("_action_kind") == "pr")
            parts = []
            if n_ord:
                parts.append(f"{n_ord} containment")
            if n_vp:
                parts.append(f"{n_vp} virtual patch")
            if n_fx:
                parts.append(f"{n_fx} patch(es)")
            if n_pr:
                parts.append(f"{n_pr} PR(s)")
            return "  ·  ".join(parts) or f"{len(rows)} action(s)"
        return "no proposed or executed actions yet"

    def _selected_record(self) -> dict[str, Any] | None:
        tab = self._active_tab
        rows = self._shown_rows[tab]
        if not rows:
            return None
        tbl = self.query_one(_TAB_TABLE_IDS[tab], DataTable)
        row_idx = tbl.cursor_row if tbl.cursor_row is not None else 0
        if 0 <= row_idx < len(rows):
            return rows[row_idx]
        return rows[0]

    def _render_detail_panes(self) -> None:
        left_card = self.query_one("#detail-left", VerticalScroll)
        right_card = self.query_one("#detail-right", VerticalScroll)
        left_body = self.query_one("#detail-left-body", Static)
        right_body = self.query_one("#detail-right-body", Static)

        rec = self._selected_record()
        tab = self._active_tab
        if not rec:
            empty_titles = {
                "repos": ("■ Repository", "■ Sandbox baseline"),
                "infra": ("■ Infrastructure target", "■ Live posture & probe evidence"),
                "triage": ("■ Threat", "■ AI triage decision, stack impact & verified fix"),
                "prs": ("■ Action & why necessary", "■ Verification proof, evidence & diff"),
            }
            lt, rt = empty_titles[tab]
            left_card.border_title = lt
            left_card.border_subtitle = ""
            right_card.border_title = rt
            right_card.border_subtitle = ""
            if tab == "infra":
                empty_msg = "No live infrastructure targets connected yet. Press b to bootstrap Shield or c to connect your own K8s/UpCloud/eBPF infra."
            elif tab == "triage":
                empty_msg = "No active workspace threats right now. Press g to browse Global Intel, F2 to scan a repo, or 2 to inspect Infra."
            elif tab == "repos":
                empty_msg = "No repositories connected yet. Press c or + to connect GitHub repositories."
            else:
                empty_msg = "No proposed or executed actions yet. Verified patches, virtual patches, containment orders, and PRs appear here."
            left_body.update(Text(empty_msg, style=self._pal.ink_muted))
            right_body.update(Text("No item selected.", style=self._pal.ink_muted))
            return

        if tab == "infra":
            self._render_infra_details(rec, left_card, right_card, left_body, right_body)
        elif tab == "triage":
            if rec.get("_kind") == "incident":
                self._render_incident_details(rec, left_card, right_card, left_body, right_body)
            elif rec.get("_kind") == "advisory":
                self._render_advisory_details(rec, left_card, right_card, left_body, right_body)
            else:
                self._render_triage_details(rec, left_card, right_card, left_body, right_body)
        elif tab == "repos":
            self._render_repo_details(rec, left_card, right_card, left_body, right_body)
        else:
            self._render_pr_details(rec, left_card, right_card, left_body, right_body)

    def _render_infra_details(
        self,
        t: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        dark = self._dark_mode
        left_card.border_title = "■ Infrastructure target"
        left_card.border_subtitle = str(t.get("target_key") or t.get("name") or "-")
        lt = Text()
        _kv_line(lt, "Status", format_shield_status(t.get("status"), on_dark=dark), pal=pal)
        _kv_line(lt, "Kind", format_infra_kind(t.get("target_kind")), pal=pal, value_style=f"bold {pal.ink}")
        _kv_line(lt, "Policy", str(t.get("containment_mode") or "observe"), pal=pal)
        _kv_line(lt, "Enabled", "Yes" if t.get("enabled", True) else "Paused", pal=pal)
        _kv_line(lt, "Linked Repo", str(t.get("repo_slug") or "-"), pal=pal)
        if t.get("manifest_path"):
            _kv_line(lt, "Manifest", str(t["manifest_path"]), pal=pal)
        if t.get("has_sensor_token"):
            _kv_line(lt, "Sensor", "● Outbound read-only agent (wsen_)", pal=pal, value_style=pal.emerald)
        elif t.get("has_credentials"):
            _kv_line(lt, "Credentials", "● AES-256-GCM encrypted (tenant AAD)", pal=pal, value_style=pal.emerald)
        acfg = t.get("actuator_config") if isinstance(t.get("actuator_config"), dict) else {}
        act_actions = acfg.get("allowed_actions") or []
        if t.get("has_actuator_token") or t.get("has_actuator_credentials"):
            hb = relative_time(t.get("actuator_last_seen_at")) if t.get("actuator_last_seen_at") else "ready"
            _kv_line(
                lt,
                "Actuator",
                f"● Opt-in enabled ({', '.join(str(a) for a in act_actions[:3])}) · {hb}",
                pal=pal,
                value_style=f"bold {pal.emerald}",
            )
        else:
            _kv_line(lt, "Actuator", "○ Read-only (opt-in via `warden infra enable-actuator`)", pal=pal, value_style=pal.ink_muted)
        _kv_line(lt, "Last Checked", relative_time(t.get("last_checked_at")), pal=pal)
        if str(t.get("target_kind") or "") in {"k8s_cluster", "pg_posture"} and t.get("has_sensor_token"):
            tkey = str(t.get("target_key") or "")
            lt.append(
                f"\n\nInstall / refresh outbound agent:\n  warden infra install-manifest {tkey} --rotate-token | kubectl apply -f -",
                style=pal.ink_muted,
            )
        if str(t.get("target_kind") or "") in {"k8s_cluster", "app_telemetry"}:
            tkey = str(t.get("target_key") or "")
            lt.append(
                f"\nCustomer app SDK snippet:\n  warden infra app-sdk {tkey} --framework fastapi",
                style=pal.ink_muted,
            )
        elif str(t.get("target_kind") or "") == "ebpf_sensor":
            tkey = str(t.get("target_key") or "")
            lt.append(
                f"\n\nDrop-in customer app SDK snippet:\n  warden infra app-sdk {tkey} --framework fastapi",
                style=pal.ink_muted,
            )
        else:
            lt.append("\n\nPress F2 to probe now, p to edit containment policy, or K to pause/resume sandbox.", style=pal.ink_muted)
        left_body.update(lt)

        right_card.border_title = "■ Live posture & probe evidence"
        right_card.border_subtitle = str(t.get("status") or "PENDING")
        rt = Text()
        summary = str(t.get("last_summary") or "Awaiting first posture/canary probe or eBPF heartbeat.")
        rt.append(f"{summary}\n", style=f"bold {pal.ink}")
        details = t.get("last_details") if isinstance(t.get("last_details"), dict) else {}
        active_findings = details.get("active_findings") if isinstance(details.get("active_findings"), list) else []
        if active_findings:
            rt.append(f"\n■ ACTIVE FINDINGS ({len(active_findings)})\n", style=f"bold {pal.clay}")
            for f in active_findings[:4]:
                rt.append(f"  • [{f.get('severity', 'HIGH')}] {f.get('title', '-')}\n", style=pal.ink)
                if f.get("remediation_hint"):
                    rt.append(f"    → {str(f['remediation_hint'])[:120]}\n", style=pal.ink_muted)
        elif details:
            compact = {k: v for k, v in details.items() if k != "active_findings"}
            if compact:
                rt.append("\nLive Telemetry / Evidence\n", style=f"bold {pal.ink}")
                rt.append(json.dumps(compact, indent=2)[:700], style=pal.ink_muted)
        right_body.update(rt)

    def _render_incident_details(
        self,
        inc: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        dark = self._dark_mode
        short_id = str(inc.get("id") or "")[:8]
        left_card.border_title = "■ Live runtime / drift incident"
        left_card.border_subtitle = f"{inc.get('rule_id') or 'incident'} · {short_id}"
        lt = Text()
        _kv_line(lt, "State", format_incident_state(inc.get("status"), on_dark=dark), pal=pal)
        if inc.get("scope"):
            _kv_line(lt, "Scope", format_incident_scope(inc.get("scope"), on_dark=dark), pal=pal)
        _kv_line(lt, "Kind", format_incident_kind(inc.get("incident_kind")), pal=pal)
        sev_txt = format_severity_chip(inc.get("severity"), on_dark=dark)
        raw_sev = str(inc.get("raw_severity") or "").strip().upper()
        cal_sev = str(inc.get("severity") or "").strip().upper()
        if raw_sev and cal_sev and raw_sev != cal_sev:
            sev_txt = sev_txt + Text(f"  (raw: {raw_sev})", style=pal.ink_muted)
        _kv_line(lt, "Severity", sev_txt, pal=pal)
        t_st = str(inc.get("triage_status") or "PENDING").upper()
        rc_cls = str(inc.get("root_cause_class") or "").upper()
        t_conf = str(inc.get("triage_confidence") or "").upper()
        triage_txt = format_incident_triage_status(t_st, rc_cls, on_dark=dark)
        if t_conf and t_st == "TRIAGED":
            triage_txt = triage_txt + Text(f"  ({t_conf.lower()} conf)", style=pal.ink_muted)
        _kv_line(lt, "AI Triage", triage_txt, pal=pal)
        if inc.get("recommended_action"):
            _kv_line(lt, "Next Action", str(inc["recommended_action"]).replace("_", " "), pal=pal, value_style=pal.ochre)
        corr_ids = inc.get("correlated_incident_ids") if isinstance(inc.get("correlated_incident_ids"), list) else []
        if corr_ids:
            _kv_line(lt, "Correlated", f"{len(corr_ids)} related open incident(s)", pal=pal, value_style=pal.clay)
        _kv_line(lt, "Rule", str(inc.get("rule_id") or "-"), pal=pal, value_style=f"bold {pal.ink}")
        if inc.get("target_name"):
            _kv_line(lt, "Target", str(inc["target_name"]), pal=pal)
        if inc.get("repo_slug"):
            _kv_line(lt, "Repo", str(inc["repo_slug"]), pal=pal)
        ev = inc.get("evidence") if isinstance(inc.get("evidence"), dict) else {}
        if ev.get("manifest_path"):
            _kv_line(lt, "Manifest", str(ev["manifest_path"]), pal=pal)
        if inc.get("linked_fix_id"):
            _kv_line(lt, "Linked Fix", f"fx_{str(inc['linked_fix_id'])[:8]} (see 4 Actions)", pal=pal, value_style=pal.emerald)
        _kv_line(lt, "Seen", f"first {relative_time(inc.get('first_seen_at'))} · last {relative_time(inc.get('last_seen_at'))}", pal=pal)
        left_body.update(lt)

        right_card.border_title = "■ AI triage, evidence & containment"
        right_card.border_subtitle = rc_cls or str(inc.get("status") or "ACTIVE")
        rt = Text()
        rt.append(f"{inc.get('title') or '-'}\n", style=f"bold {pal.ink}")
        if inc.get("triage_reasoning"):
            rt.append("\nAI Triage Assessment\n", style=f"bold {pal.ink}")
            rt.append(f"{str(inc['triage_reasoning'])[:360]}\n", style=pal.ink)
        elif inc.get("summary"):
            rt.append(f"{str(inc['summary'])[:320]}\n", style=pal.ink_muted)
        if inc.get("operator_runbook"):
            rt.append("\nOperator Runbook\n", style=f"bold {pal.emerald}")
            rt.append(f"{str(inc['operator_runbook'])[:380]}\n", style=pal.ink)
        actions = inc.get("containment_actions") if isinstance(inc.get("containment_actions"), list) else []
        if actions:
            rt.append("\nContainment Receipts\n", style=f"bold {pal.clay}")
            for a in actions[-3:]:
                rt.append(
                    f"  • [{a.get('status')}] {a.get('action')} ({'auto' if a.get('auto') else a.get('actor', 'op')}): {a.get('detail', '')}\n",
                    style=pal.ink,
                )
        if ev:
            if "expected" in ev or "actual" in ev:
                rt.append("\nLive vs Expected\n", style=f"bold {pal.ink}")
                rt.append(f"  Expected: {ev.get('expected')}\n", style=pal.emerald)
                rt.append(f"  Actual:   {ev.get('actual')}\n", style=pal.clay)
            elif ev.get("pod") or ev.get("binary") or ev.get("dest_ip"):
                rt.append("\nRuntime Evidence\n", style=f"bold {pal.ink}")
                rt.append(
                    f"  pod={ev.get('namespace', '')}/{ev.get('pod', '')} bin={ev.get('binary', '')} "
                    f"dest={ev.get('dest_ip', '')}:{ev.get('dest_port', '')}\n",
                    style=pal.ink,
                )
        rt.append("\nF2 Triage · F4 Contain · F5 Remediate → PR · F6 Release/Dismiss", style=pal.ink_muted)
        right_body.update(rt)

    def _render_advisory_details(
        self,
        adv: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        dark = self._dark_mode
        ref = str(adv.get("advisory_ref") or adv.get("ghsa_id") or adv.get("cve_id") or adv.get("external_id") or "-")
        matched = adv.get("matched_repos") or []

        left_card.border_title = "■ Threat"
        left_card.border_subtitle = ref
        lt = Text()
        _kv_line(lt, "Severity", format_severity_chip(adv.get("severity"), on_dark=dark), pal=pal)
        _kv_line(lt, "Stack", format_stack_match(len(matched), on_dark=dark), pal=pal)
        _kv_line(
            lt,
            "Source",
            format_advisory_source(
                adv.get("source"),
                kev_listed=bool(adv.get("kev_listed")),
                is_malware=bool(adv.get("is_malware")),
                on_dark=dark,
            ),
            pal=pal,
        )
        if adv.get("cve_id") and adv["cve_id"] != ref:
            _kv_line(lt, "CVE", str(adv["cve_id"]), pal=pal)
        eco = f"{adv['ecosystem']}:" if adv.get("ecosystem") else ""
        _kv_line(lt, "Package", f"{eco}{adv.get('package_name') or '-'}", pal=pal, value_style=f"bold {pal.ink}")
        _kv_line(lt, "Affected", str(adv.get("affected_range") or "-"), pal=pal)
        _kv_line(lt, "Fixed in", str(adv.get("fixed_version") or "see advisory"), pal=pal, value_style=pal.emerald)
        _kv_line(lt, "Updated", relative_time(adv.get("updated_at") or adv.get("published_at")), pal=pal)
        left_body.update(lt)

        right_card.border_title = "■ Stack impact & threat details"
        right_card.border_subtitle = f"{len(matched)} matched" if matched else "not in stack"
        rt = Text()
        if adv.get("is_malware"):
            rt.append("■ CONFIRMED MALICIOUS PACKAGE (SUPPLY-CHAIN MALWARE)\n", style=f"bold {pal.clay}")
        if adv.get("kev_listed"):
            rt.append("■ CISA KEV — ACTIVELY EXPLOITED IN THE WILD (PRIORITY TRIAGE)\n", style=f"bold {pal.clay}")
        if adv.get("is_malware") or adv.get("kev_listed"):
            rt.append("\n")
        if matched:
            rt.append(f"■ AFFECTS {len(matched)} REPOSITORY(IES) IN YOUR WORKSPACE\n", style=f"bold {pal.clay}")
            for m in matched[:5]:
                rt.append(f"  • {m.get('repo_slug', '-')}", style=f"bold {pal.ink}")
                ver = m.get("installed_version") or ""
                mf = m.get("manifest_path") or ""
                if ver:
                    rt.append(f"  ({ver}", style=pal.ink_muted)
                    rt.append(f" in {mf})" if mf else ")", style=pal.ink_muted)
                rt.append("\n")
            rt.append("Press F2 to scan the affected repo or g to switch between workspace threats & Global Intel.\n\n", style=pal.ink_muted)
        else:
            rt.append("○ Not present in your indexed workspace dependencies.\n\n", style=pal.ink_muted)
        if adv.get("title"):
            rt.append(f"{adv['title']}\n", style=f"bold {pal.ink}")
        if adv.get("summary"):
            rt.append(f"\n{str(adv['summary'])[:500]}", style=pal.ink_muted)
        right_body.update(rt)

    def _render_triage_details(
        self,
        item: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        dark = self._dark_mode
        short_id = str(item.get("id") or "")[:8]
        stage = (
            format_job_stage(str(item.get("job_type") or ""))
            if item.get("job_type")
            else format_track_label(str(item.get("source_track") or ""))
        )
        fx = self._resolve_fix_for_triage_item(item)
        in_pipe, pipe_lbl, pipe_reason = classify_triage_pipeline(item, has_fix=bool(fx))
        left_card.border_title = "■ Finding" if item.get("_kind") == "finding" else "■ Triage entry"
        left_card.border_subtitle = f"{stage} · {short_id}"

        lt = Text()
        _kv_line(
            lt,
            "State",
            format_triage_state(
                item.get("status"),
                item.get("triage_verdict"),
                in_pipeline=in_pipe,
                has_fix=bool(fx),
                on_dark=dark,
            ),
            pal=pal,
        )
        _kv_line(
            lt,
            "Pipeline",
            Text(
                f"● In remediation pipeline ({pipe_lbl})" if in_pipe else f"○ Not in pipeline ({pipe_lbl})",
                style=pal.emerald if in_pipe else pal.ink_muted,
            ),
            pal=pal,
        )
        _kv_line(lt, "Repository", str(item.get("repo_slug") or "-"), pal=pal, value_style=f"bold {pal.ink}")
        if item.get("advisory_id"):
            _kv_line(lt, "Advisory", str(item["advisory_id"]), pal=pal)
        flags = format_threat_flags(
            kev_listed=bool(item.get("kev_listed")),
            is_malware=bool(item.get("is_malware")),
        )
        if len(flags) > 0:
            _kv_line(lt, "Alert", flags, pal=pal)
        if item.get("package_name"):
            eco = f"{item['ecosystem']}:" if item.get("ecosystem") else ""
            ver = f"@{item['installed_version']}" if item.get("installed_version") else ""
            rng = f"  ({item['affected_range']})" if item.get("affected_range") else ""
            _kv_line(lt, "Package", f"{eco}{item['package_name']}{ver}{rng}", pal=pal)
        if item.get("fixed_version"):
            _kv_line(lt, "Fixed in", str(item["fixed_version"]), pal=pal, value_style=pal.emerald)
        if item.get("file_path"):
            loc = f"{item['file_path']}:{item['line_number']}" if item.get("line_number") else str(item["file_path"])
            _kv_line(lt, "Location", loc, pal=pal)
        elif item.get("manifest_path"):
            _kv_line(lt, "Manifest", str(item["manifest_path"]), pal=pal)
        if item.get("redacted_snippet"):
            _kv_line(lt, "Snippet", str(item["redacted_snippet"])[:64], pal=pal)
        if item.get("commit_sha"):
            _kv_line(lt, "Commit", str(item["commit_sha"])[:12], pal=pal)
        if item.get("trigger"):
            _kv_line(lt, "Trigger", str(item["trigger"]).replace("_", " "), pal=pal)
        if fx:
            _kv_line(lt, "Review", format_review_status(fx.get("review_status"), on_dark=dark), pal=pal)
        if item.get("_kind") != "finding":
            _kv_line(
                lt,
                "Queue",
                f"prio {item.get('priority', 50)} · try {item.get('attempts', 0)}/{item.get('max_attempts', 3)} · {relative_time(item.get('updated_at'))}",
                pal=pal,
            )
        elif item.get("title"):
            _kv_line(lt, "Title", str(item["title"])[:72], pal=pal)
        left_body.update(lt)

        verdict = str(item.get("triage_verdict") or "").upper()
        status = str(item.get("status") or "").upper()

        if fx:
            right_card.border_title = "■ Verified fix & Stage-1 trace"
            right_card.border_subtitle = f"fx_{str(fx.get('id') or '')[:8]}"
            rt = Text()
            rt.append_text(format_fix_checklist(fx.get("validation_status"), dark=dark))
            if item.get("triage_reasoning"):
                rt.append(f"\nTriage: {str(item['triage_reasoning'])[:180]}", style=pal.ink_muted)
            elif fx.get("summary"):
                rt.append(f"\n{str(fx['summary'])[:180]}", style=pal.ink_muted)
            rt.append("\n\n")
            rt.append_text(render_unified_diff(fx.get("diff_text"), max_lines=9, light_surface=not dark, dark_tui=dark))
            right_body.update(rt)
            return

        right_card.border_title = "■ Stage-1 decision & pipeline trace"
        right_card.border_subtitle = verdict or status

        rt = Text()
        if status == "RUNNING":
            rt.append("● ACTIVE ON EU WORKER  ", style=f"bold {pal.ochre}")
            rt.append("Evaluating reachability / executing air-gapped stage.\n", style=pal.ink_muted)
        elif status == "QUEUED":
            rt.append("○ QUEUED FOR TRIAGE  ", style=f"bold {pal.ink_muted}")
            rt.append("Waiting for next available EU worker slot.\n", style=pal.ink_muted)
        elif status == "OPEN":
            rt.append("○ MANUAL REVIEW (NOT IN PIPELINE)  ", style=f"bold {pal.ochre}")
            rt.append(f"{pipe_reason}\n", style=pal.ink_muted)
        elif verdict == "AFFECTED":
            rt.append("■ VERDICT: AFFECTED  ", style=f"bold {pal.clay}")
            rt.append("Reachable / exploitable — routed into remediation.\n", style=pal.ink)
        elif verdict == "NOT_AFFECTED":
            rt.append("✓ VERDICT: NOT AFFECTED  ", style=f"bold {pal.emerald}")
            rt.append("Dismissed after Stage-1 codebase triage.\n", style=pal.ink)
        elif status in {"FAILED", "DEAD_LETTER"}:
            rt.append(f"✗ {status}  ", style=f"bold {pal.clay}")
            rt.append("Worker reported an error.\n", style=pal.ink_muted)
        else:
            rt.append("✓ STAGE COMPLETED\n", style=f"bold {pal.emerald}")

        if item.get("triage_reasoning"):
            rt.append("\nStage-1 reasoning\n", style=f"bold {pal.ink}")
            rt.append(str(item["triage_reasoning"]), style=pal.ink)
            rt.append("\n")

        if item.get("last_error"):
            rt.append("\nError\n", style=f"bold {pal.clay}")
            rt.append(str(item["last_error"])[:400], style=pal.clay)
            rt.append("\n")

        outcome = item.get("outcome") if isinstance(item.get("outcome"), dict) else {}
        if outcome:
            rt.append("\nOutcome\n", style=f"bold {pal.ink}")
            if outcome.get("fix_id"):
                fx_id = str(outcome["fix_id"])
                fx = self._fixes_by_id.get(fx_id)
                rt.append(f"Fix: fx_{fx_id[:8]}  ", style=f"bold {pal.emerald}")
                rt.append_text(
                    format_fix_progress(
                        outcome.get("validation_status") or (fx.get("validation_status") if fx else None),
                        on_dark=dark,
                    )
                )
                rt.append("\n")
            if outcome.get("dependencies_indexed") is not None:
                ecos = ", ".join(outcome.get("ecosystems") or []) or "none"
                rt.append(
                    f"Indexed {outcome['dependencies_indexed']} dependencies ({ecos}) · "
                    f"fanned out {outcome.get('advisory_matches', 0)} CVE triage job(s)\n",
                    style=pal.ink,
                )
            if outcome.get("tier1_findings") is not None:
                rt.append(f"Detected {outcome['tier1_findings']} Tier-1 proactive finding(s)\n", style=pal.ink)
            if outcome.get("code_audit_findings") is not None:
                rt.append(
                    f"Code audit: {outcome['code_audit_findings']} finding(s) · "
                    f"{outcome.get('remediations_enqueued', 0)} remediation(s) queued\n",
                    style=pal.ink,
                )
            if outcome.get("baseline_status"):
                rt.append(
                    f"Sandbox baseline: {outcome['baseline_status']} ({outcome.get('duration_ms', 0)}ms)\n",
                    style=pal.ink,
                )
            if outcome.get("status") and not outcome.get("fix_id"):
                rt.append(f"Result: {outcome['status']}\n", style=pal.ink_muted)
        elif item.get("summary"):
            rt.append("\nAdvisory summary\n", style=f"bold {pal.ink}")
            rt.append(str(item["summary"])[:320], style=pal.ink_muted)

        right_body.update(rt)

    def _render_repo_details(
        self,
        r: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        slug = str(r.get("github_slug") or "-")
        rid = str(r.get("id") or "")
        left_card.border_title = "■ Repository"
        left_card.border_subtitle = slug
        lt = Text()
        _kv_line(lt, "Slug", slug, pal=pal, value_style=f"bold {pal.ink}")
        _kv_line(lt, "Branch", str(r.get("default_branch") or "-"), pal=pal)
        _kv_line(lt, "Auto-PR", f"{r.get('auto_pr_mode', 'observe')} ({'draft' if r.get('auto_pr_draft') else 'ready'})", pal=pal)
        _kv_line(
            lt,
            "GitHub Auto-PR",
            Text("● Connected", style=pal.emerald)
            if r.get("rollout_installation_id")
            else Text("○ Not connected (read-only)", style=pal.ochre),
            pal=pal,
        )
        open_n = sum(1 for f in self._audits if str(f.get("repo_id") or "") == rid)
        triage_n = sum(1 for t in self._triage if str(t.get("repo_id") or "") == rid)
        fix_n = sum(1 for fx in self._fixes if str(fx.get("repo_id") or "") == rid)
        _kv_line(lt, "Activity", f"{open_n} open findings · {triage_n} triage jobs · {fix_n} fixes", pal=pal)
        lt.append(
            "\n\nClick AUTO-PR in the list above (or press p) to connect GitHub Auto-PR and configure rules.",
            style=pal.ink_muted,
        )
        left_body.update(lt)

        bl = r.get("latest_baseline") or {}
        right_card.border_title = "■ Sandbox baseline & build plan"
        right_card.border_subtitle = str(bl.get("status") or "unchecked")
        rt = Text()
        if bl:
            _kv_line(rt, "Status", str(bl.get("status") or "-"), pal=pal, value_style=f"bold {pal.emerald}")
            _kv_line(rt, "Ecosystem", str(bl.get("ecosystem") or "-"), pal=pal)
            _kv_line(rt, "Duration", f"{bl.get('duration_ms', 0)} ms", pal=pal)
            _kv_line(rt, "Commit", str(bl.get("commit_sha") or "-")[:12], pal=pal)
            if bl.get("summary"):
                rt.append(f"\n{str(bl['summary'])[:280]}", style=pal.ink_muted)
        else:
            rt.append(
                "No offline gVisor sandbox baseline recorded yet.\n"
                "Run `warden baseline <repo>` or press F2 to scan this repository.",
                style=pal.ink_muted,
            )
        right_body.update(rt)

    def _render_pr_details(
        self,
        p: dict[str, Any],
        left_card: VerticalScroll,
        right_card: VerticalScroll,
        left_body: Static,
        right_body: Static,
    ) -> None:
        pal = self._pal
        dark = self._dark_mode
        ak = str(p.get("_action_kind") or "pr")

        if ak == "order":
            oid = str(p.get("id") or "")
            left_card.border_title = "■ Containment procedure · Why necessary"
            left_card.border_subtitle = f"ord_{oid[:8]}"
            lt = Text()
            _kv_line(lt, "Action", str(p.get("action") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            st_u = str(p.get("status") or "-").upper()
            st_col = pal.ochre if st_u in {"PENDING_APPROVAL", "DISPATCHED", "RELEASE_PENDING"} else (pal.clay if st_u == "APPLIED" else pal.emerald)
            _kv_line(lt, "Status", st_u, pal=pal, value_style=f"bold {st_col}")
            tgt_lbl = str(p.get("target_key") or p.get("target_name") or "-")
            if p.get("target_containment_mode"):
                tgt_lbl = f"{tgt_lbl} ({p['target_containment_mode']})"
            _kv_line(lt, "Target", tgt_lbl, pal=pal)
            if p.get("incident_rule_id") or p.get("incident_root_cause_class"):
                rule_rc = " · ".join(
                    x for x in [str(p.get("incident_rule_id") or ""), str(p.get("incident_root_cause_class") or "")] if x
                )
                _kv_line(lt, "Trigger", rule_rc, pal=pal, value_style=pal.clay)
            if p.get("ttl_seconds"):
                _kv_line(lt, "TTL", f"{p['ttl_seconds']}s (expires {relative_time(p.get('expires_at'))})", pal=pal)
            why_txt = str(
                p.get("why_necessary")
                or p.get("incident_triage_reasoning")
                or p.get("incident_summary")
                or p.get("reason")
                or ""
            ).strip()
            if why_txt:
                lt.append("\nWhy this is necessary\n", style=f"bold {pal.ink}")
                lt.append(f"{why_txt[:380]}\n", style=pal.ink)
            if p.get("action_impact"):
                lt.append("\nWhat this will do\n", style=f"bold {pal.emerald}")
                lt.append(f"{str(p['action_impact'])[:240]}\n", style=pal.ink_muted)
            if p.get("reversibility"):
                lt.append(f"Undo: {str(p['reversibility'])[:180]}\n", style=pal.ink_muted)
            if st_u == "PENDING_APPROVAL":
                lt.append("\nPress F4 / a to approve & execute, F3 for full reasoning, or F6 / x to cancel.", style=f"bold {pal.ochre}")
            elif st_u in {"DISPATCHED", "APPLIED"}:
                lt.append("\nPress F6 / x to release & reverse this containment (F3 for full receipt).", style=f"bold {pal.emerald}")
            left_body.update(lt)

            right_card.border_title = "■ Evidence, runbook & execution receipt"
            right_card.border_subtitle = str(p.get("incident_rule_id") or "")
            rt = Text()
            if p.get("incident_title"):
                rt.append(f"{p['incident_title']}\n", style=f"bold {pal.ink}")
            ev = p.get("incident_evidence") if isinstance(p.get("incident_evidence"), dict) else {}
            if ev:
                rt.append("\nTriggering Evidence\n", style=f"bold {pal.ink}")
                rt.append(json.dumps(ev, indent=2)[:420] + "\n", style=pal.ink_muted)
            if p.get("incident_operator_runbook"):
                rt.append("\nRunbook\n", style=f"bold {pal.emerald}")
                rt.append(str(p["incident_operator_runbook"])[:360] + "\n", style=pal.ink_muted)
            if p.get("params"):
                rt.append("\nParameters\n", style=f"bold {pal.ink}")
                rt.append(json.dumps(p["params"], indent=2)[:320] + "\n", style=pal.ink_muted)
            if p.get("result"):
                rt.append("\nExecution / Self-Heal Receipt\n", style=f"bold {pal.ink}")
                rt.append(json.dumps(p["result"], indent=2)[:450], style=pal.ink_muted)
            right_body.update(rt)
            return

        if ak == "virtual_patch":
            vid = str(p.get("id") or "")
            left_card.border_title = "■ Virtual patch · Why necessary"
            left_card.border_subtitle = f"vp_{vid[:8]}"
            lt = Text()
            _kv_line(lt, "Title", str(p.get("title") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            st_u = str(p.get("status") or "-").upper()
            _kv_line(lt, "Status", st_u, pal=pal, value_style=f"bold {pal.ochre if st_u in {'PENDING_APPROVAL', 'SHADOW'} else pal.clay}")
            _kv_line(lt, "Plane", str(p.get("enforcement_target") or "-"), pal=pal)
            _kv_line(lt, "Target", str(p.get("target_key") or p.get("target_name") or p.get("repo_slug") or "-"), pal=pal)
            why_txt = str(p.get("why_necessary") or p.get("summary") or "").strip()
            if why_txt:
                lt.append("\nWhy this is necessary\n", style=f"bold {pal.ink}")
                lt.append(f"{why_txt[:380]}\n", style=pal.ink)
            if p.get("action_impact"):
                lt.append("\nWhat this does\n", style=f"bold {pal.emerald}")
                lt.append(f"{str(p['action_impact'])[:260]}\n", style=pal.ink_muted)
            if st_u == "PENDING_APPROVAL":
                lt.append("\nPress F4 / a to start Shadow validation, or F6 / x to retire.", style=f"bold {pal.ochre}")
            elif st_u == "SHADOW":
                lt.append("\nPress F4 / a to promote to ACTIVE_BLOCK, or F6 / x to retire.", style=f"bold {pal.ochre}")
            elif st_u == "ACTIVE_BLOCK":
                lt.append("\nPress F6 / x to retire this virtual patch immediately.", style=f"bold {pal.emerald}")
            left_body.update(lt)

            right_card.border_title = "■ Telemetry & surgical rule spec"
            right_card.border_subtitle = str(p.get("rule_id") or "")
            rt = Text()
            _kv_line(
                rt,
                "Shadow",
                f"{p.get('shadow_requests_total', 0)} reqs · {p.get('shadow_matched_benign', 0)} benign · {p.get('shadow_matched_exploit', 0)} exploit",
                pal=pal,
            )
            _kv_line(
                rt,
                "Blocking",
                f"{p.get('block_matched_count', 0)} blocked / {p.get('block_requests_total', 0)} reqs · {p.get('block_5xx_count', 0)} 5xx",
                pal=pal,
            )
            if p.get("reversibility"):
                rt.append(f"\n{p['reversibility']}\n", style=pal.ink_muted)
            rt.append("\nRule Spec\n", style=f"bold {pal.ink}")
            rt.append(json.dumps(p.get("spec") or {}, indent=2)[:650], style=pal.ink_muted)
            right_body.update(rt)
            return

        if ak == "fix":
            fx_id = str(p.get("id") or "")
            slug = str(p.get("repo_slug") or self._repo_slug_for(p.get("repo_id")))
            repo_mode = str(
                p.get("repo_auto_pr_mode")
                or (self._repos_by_id.get(str(p.get("repo_id") or "")) or {}).get("auto_pr_mode")
                or "observe"
            )
            pr_obj = p.get("pull_request") if isinstance(p.get("pull_request"), dict) else None
            left_card.border_title = "■ Remediation patch · Why necessary"
            left_card.border_subtitle = f"fx_{fx_id[:8]}"
            lt = Text()
            _kv_line(lt, "Severity", format_severity_chip(p.get("severity"), on_dark=dark), pal=pal)
            _kv_line(lt, "Repository", f"{slug}  (policy: {repo_mode})", pal=pal, value_style=f"bold {pal.ink}")
            ref_parts = [x for x in [str(p.get("advisory_id") or ""), str(p.get("cwe_id") or "")] if x]
            if ref_parts:
                _kv_line(lt, "Finding", " · ".join(ref_parts), pal=pal)
            if p.get("file_path"):
                loc = f"{p['file_path']}:{p['line_number']}" if p.get("line_number") else str(p["file_path"])
                _kv_line(lt, "Location", loc, pal=pal)
            _kv_line(lt, "Review", format_review_status(p.get("review_status"), on_dark=dark), pal=pal)
            if pr_obj:
                _kv_line(
                    lt,
                    "Pull Request",
                    f"#{pr_obj.get('pr_number', '-')} ({pr_obj.get('status', '-')}) {pr_obj.get('pr_url', '')}",
                    pal=pal,
                    value_style=pal.emerald,
                )
            why_txt = str(
                p.get("why_necessary")
                or p.get("triage_reasoning")
                or p.get("finding_description")
                or p.get("summary")
                or ""
            ).strip()
            if why_txt:
                lt.append("\nWhy this fix is necessary\n", style=f"bold {pal.ink}")
                lt.append(f"{why_txt[:420]}\n", style=pal.ink)
            if p.get("action_impact"):
                lt.append(f"\n{str(p['action_impact'])[:220]}\n", style=pal.ink_muted)
            res_st = str(p.get("resolution_status") or "OPEN").upper()
            rev_st = str(p.get("review_status") or "UNREVIEWED").upper()
            val_st = str(p.get("validation_status") or "").upper()
            pr_st = str((pr_obj or {}).get("status") or "").upper()
            has_active_pr = res_st in {"PR_OPEN", "MERGED"} or pr_st in {"OPEN", "DRAFT", "MERGED"}
            if has_active_pr:
                pr_lbl = f"PR #{pr_obj.get('pr_number')}" if pr_obj and pr_obj.get("pr_number") else "Pull request"
                lt.append(
                    f"\n{pr_lbl} is open on GitHub — review and merge there (Warden never auto-merges). Press F5 / o to view PR or F3 for full view.",
                    style=f"bold {pal.emerald}",
                )
            elif res_st != "CLOSED" and rev_st != "REJECTED":
                if val_st in {"PENDING", "DIFF_APPLIES"}:
                    lt.append(
                        "\nHeld from Auto-PR because sandbox verification was incomplete — inspect diff, then press F4 / a to Approve & Open PR, F6 / x to Reject, or F3 for full view.",
                        style=f"bold {pal.ochre}",
                    )
                else:
                    lt.append(
                        "\nPress F4 / a to Approve & Open PR, F6 / x to Reject, or F3 for full view.",
                        style=f"bold {pal.ochre}",
                    )
            left_body.update(lt)

            diff_text = str(p.get("diff_text") or "")
            right_card.border_title = "■ Verification proof & patch diff"
            right_card.border_subtitle = f"{len(diff_text.splitlines())} lines"
            rt = Text()
            rt.append_text(format_fix_checklist(p.get("validation_status"), dark=dark))
            if p.get("validation_summary"):
                rt.append(f"\n{p['validation_summary']}", style=pal.ink_muted)
            rt.append("\n\n")
            rt.append_text(render_unified_diff(diff_text, max_lines=10, light_surface=not dark, dark_tui=dark))
            right_body.update(rt)
            return

        left_card.border_title = "■ GitHub Pull Request · Why opened"
        left_card.border_subtitle = f"PR #{p.get('pr_number', '-')}"
        lt = Text()
        _kv_line(lt, "Repository", str(p.get("repo_slug") or self._repo_slug_for(p.get("repo_id"))), pal=pal, value_style=f"bold {pal.ink}")
        _kv_line(lt, "PR Number", f"#{p.get('pr_number', '-')}", pal=pal, value_style=f"bold {pal.emerald}")
        _kv_line(lt, "Branch", str(p.get("branch_name") or "-"), pal=pal)
        _kv_line(lt, "Status", str(p.get("status") or "-"), pal=pal)
        _kv_line(lt, "URL", str(p.get("pr_url") or "-"), pal=pal)
        if p.get("why_necessary"):
            lt.append("\nWhy this PR was opened\n", style=f"bold {pal.ink}")
            lt.append(str(p["why_necessary"])[:380], style=pal.ink)
        left_body.update(lt)

        fx = self._fixes_by_id.get(str(p.get("fix_id") or ""))
        right_card.border_title = "■ Linked verified fix"
        if fx:
            right_card.border_subtitle = f"fx_{str(fx.get('id') or '')[:8]}"
            rt = Text()
            rt.append(f"{fx.get('title') or '-'}\n", style=f"bold {pal.ink}")
            rt.append_text(format_fix_checklist(fx.get("validation_status"), dark=dark))
            if fx.get("validation_summary"):
                rt.append(f"\n{fx['validation_summary']}", style=pal.ink_muted)
            rt.append("\n\n")
            rt.append_text(render_unified_diff(fx.get("diff_text"), max_lines=8, light_surface=not dark, dark_tui=dark))
            right_body.update(rt)
        else:
            right_card.border_subtitle = ""
            right_body.update(Text("No linked fix metadata loaded for this pull request.", style=pal.ink_muted))

    # ------------------------------------------------------------------
    # Navigation, Selection & Filtering Events
    # ------------------------------------------------------------------

    def switch_tab(self, tab_key: str) -> None:
        if tab_key == "fixes":
            tab_key = "prs"
        elif tab_key == "advisories":
            tab_key = "triage"
        if tab_key not in _TAB_TABLE_IDS:
            return
        self._active_tab = tab_key
        self._update_nav_tabs()
        self._sync_switcher_to_active_tab()
        self._sync_action_bar_for_tab()
        self._render_summary_ribbon()
        self._update_table_chrome()
        self._render_detail_panes()
        if tab_key == "triage" and self._server_search_query() != self._last_triage_server_q:
            self._triage_offset = 0
            self._audits_offset = 0
            self._trigger_triage_server_reload(immediate=True)
        if not isinstance(self.focused, Input):
            self.query_one(_TAB_TABLE_IDS[tab_key], DataTable).focus()

    def action_tab_repos(self) -> None:
        self.switch_tab("repos")

    def action_tab_infra(self) -> None:
        self.switch_tab("infra")

    def action_tab_advisories(self) -> None:
        self.switch_tab("triage")

    def action_tab_triage(self) -> None:
        self.switch_tab("triage")

    def action_tab_fixes(self) -> None:
        self.switch_tab("prs")

    def action_tab_prs(self) -> None:
        self.switch_tab("prs")

    def action_cycle_triage_source(self) -> None:
        if self._active_tab == "prs":
            order_a: tuple[str | None, ...] = (None, "NEEDS APPROVAL", "CONTAINMENT", "PATCHES & PRS")
            idx_a = order_a.index(self._actions_source_filter) if self._actions_source_filter in order_a else 0
            self._actions_source_filter = order_a[(idx_a + 1) % len(order_a)]
            self._render_prs_table()
            self._sync_action_bar_for_tab()
            self._update_table_chrome()
            self._render_detail_panes()
            self._set_toast(
                f"● Actions filter: {self._actions_source_filter or 'ALL (CONTAINMENT + VIRTUAL PATCHES + FIXES + PRS)'}"
            )
            return
        if self._active_tab != "triage":
            return
        order: tuple[str | None, ...] = (None, "TRIAGING", "CONFIRMED", "LIVE", "DRIFT", "CODE", "GLOBAL INTEL")
        idx = order.index(self._triage_source_filter) if self._triage_source_filter in order else 0
        self._triage_source_filter = order[(idx + 1) % len(order)]
        self._render_triage_table()
        self._update_nav_tabs()
        self._sync_action_bar_for_tab()
        self._render_summary_ribbon()
        self._update_table_chrome()
        self._render_detail_panes()
        self._set_toast(
            f"● Threats filter: {self._triage_source_filter or 'ALL WORKSPACE THREATS (LIVE + DRIFT + CODE + MATCHED CVES)'}"
        )

    def action_cursor_down(self) -> None:
        if not isinstance(self.focused, Input):
            self.query_one(_TAB_TABLE_IDS[self._active_tab], DataTable).action_cursor_down()

    def action_cursor_up(self) -> None:
        if not isinstance(self.focused, Input):
            self.query_one(_TAB_TABLE_IDS[self._active_tab], DataTable).action_cursor_up()

    @on(DataTable.RowHighlighted)
    def _on_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        expected_id = _TAB_TABLE_IDS[self._active_tab].lstrip("#")
        if event.data_table.id == expected_id:
            if self._active_tab in {"triage", "prs"}:
                self._sync_action_bar_for_tab()
            self._update_table_chrome()
            self._render_detail_panes()

    @on(DataTable.RowSelected)
    def _on_row_selected(self, event: DataTable.RowSelected) -> None:
        expected_id = _TAB_TABLE_IDS[self._active_tab].lstrip("#")
        if event.data_table.id == expected_id:
            self.action_show_detail()

    def action_toggle_filter(self) -> None:
        bar = self.query_one("#filter-bar", Horizontal)
        inp = self.query_one("#filter-input", Input)
        if bar.has_class("visible") and self.focused is inp:
            self.action_clear_filter()
            return
        bar.add_class("visible")
        inp.focus()

    def action_cycle_audit_severity(self) -> None:
        if self._active_tab != "triage":
            return
        order: tuple[str | None, ...] = (None, "CRITICAL", "HIGH", "MEDIUM", "LOW")
        prev_sev = self._audits_severity_filter
        cur_idx = order.index(prev_sev) if prev_sev in order else 0
        self._audits_severity_filter = order[(cur_idx + 1) % len(order)]
        self._audits_offset = 0
        self._triage_offset = 0
        lbl = self._audits_severity_filter or "ALL (MEDIUM+)"
        self._set_toast(f"● Triage severity filter: {lbl}")
        if prev_sev == "LOW" or self._audits_severity_filter == "LOW":
            self._trigger_triage_server_reload(immediate=True)
        else:
            self.run_worker(self._load_audits(), exclusive=False, group="audits-page")

    def action_next_audits_page(self) -> None:
        if self._active_tab != "triage" or not (self._triage_truncated or self._audits_truncated):
            return
        self._triage_offset += self._triage_limit
        self._audits_offset += self._audits_limit
        self._trigger_triage_server_reload(immediate=True)

    def action_prev_audits_page(self) -> None:
        if self._active_tab != "triage":
            return
        if self._triage_offset <= 0 and self._audits_offset <= 0:
            return
        self._triage_offset = max(0, self._triage_offset - self._triage_limit)
        self._audits_offset = max(0, self._audits_offset - self._audits_limit)
        self._trigger_triage_server_reload(immediate=True)

    def action_clear_filter(self) -> None:
        bar = self.query_one("#filter-bar", Horizontal)
        inp = self.query_one("#filter-input", Input)
        had_filter = bool(self._filter_query or bar.has_class("visible"))
        had_server_state = bool(
            self._audits_severity_filter
            or self._audits_offset > 0
            or self._triage_offset > 0
            or self._last_triage_server_q
        )
        if self._search_debounce_timer is not None:
            self._search_debounce_timer.stop()
            self._search_debounce_timer = None
        self._filter_query = ""
        inp.value = ""
        bar.remove_class("visible")
        if had_server_state:
            self._audits_severity_filter = None
            self._audits_offset = 0
            self._triage_offset = 0
            self._trigger_triage_server_reload(immediate=True)
        if had_filter:
            self._rerender_all_tables()
            self.query_one(_TAB_TABLE_IDS[self._active_tab], DataTable).focus()

    @on(Input.Changed, "#filter-input")
    def _on_filter_changed(self, event: Input.Changed) -> None:
        self._filter_query = event.value
        self._rerender_all_tables()
        if self._active_tab == "triage":
            server_q = self._server_search_query()
            if server_q != self._last_triage_server_q:
                self._triage_offset = 0
                self._audits_offset = 0
                self._trigger_triage_server_reload(immediate=False)

    @on(Input.Submitted, "#filter-input")
    def _on_filter_submitted(self) -> None:
        if self._active_tab == "triage" and self._server_search_query() != self._last_triage_server_q:
            self._triage_offset = 0
            self._audits_offset = 0
            self._trigger_triage_server_reload(immediate=True)
        self.query_one(_TAB_TABLE_IDS[self._active_tab], DataTable).focus()

    def _rerender_all_tables(self) -> None:
        self._render_repos_table()
        self._render_infra_table()
        self._render_triage_table()
        self._render_prs_table()
        self._render_summary_ribbon()
        self._update_table_chrome()
        self._render_detail_panes()

    # ------------------------------------------------------------------
    # Interactive F-Key Actions
    # ------------------------------------------------------------------

    def _set_toast(self, message: str, *, error: bool = False) -> None:
        color = self._pal.clay if error else self._pal.emerald
        self._status_toast = (message, color)
        self.query_one("#action-status", Static).update(Text(message, style=f"bold {color}"))

    def _resolve_selected_repo_id(self) -> tuple[str | None, str]:
        rec = self._selected_record()
        if not rec:
            return None, ""
        if self._active_tab == "repos":
            return str(rec.get("id") or "") or None, str(rec.get("github_slug") or "")
        if rec.get("_kind") == "advisory":
            matched = rec.get("matched_repos") or []
            if matched:
                first = matched[0]
                return str(first.get("repo_id") or "") or None, str(first.get("repo_slug") or "")
            return None, ""
        rid = str(rec.get("repo_id") or "") or None
        slug = str(rec.get("repo_slug") or "") or self._repo_slug_for(rid)
        return rid, slug

    def _resolve_selected_fix(self) -> dict[str, Any] | None:
        rec = self._selected_record()
        if not rec:
            return None
        if self._active_tab == "triage":
            return self._resolve_fix_for_triage_item(rec)
        if self._active_tab == "prs":
            if rec.get("_action_kind") == "fix":
                return rec
            fx_id = str(rec.get("fix_id") or "")
            return self._fixes_by_id.get(fx_id) if fx_id else None
        return None

    def action_help(self) -> None:
        self.push_screen(HelpModal())

    def action_show_detail(self) -> None:
        rec = self._selected_record()
        if not rec:
            self._set_toast("No row selected.", error=True)
            return
        title, subtitle, body = self._build_full_detail_modal_content(self._active_tab, rec)
        self.push_screen(DetailModal(title, subtitle, body))

    def _build_full_detail_modal_content(self, tab: str, rec: dict[str, Any]) -> tuple[str, str, Text]:
        pal = self._pal
        dark = self._dark_mode
        body = Text()
        if tab == "infra":
            _kv_line(body, "Name", str(rec.get("name") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Key", str(rec.get("target_key") or "-"), pal=pal)
            _kv_line(body, "Kind", format_infra_kind(rec.get("target_kind")), pal=pal)
            _kv_line(body, "Status", format_shield_status(rec.get("status"), on_dark=dark), pal=pal)
            _kv_line(body, "Policy", str(rec.get("containment_mode") or "observe"), pal=pal)
            act_cfg = rec.get("actuator_config") or {}
            act_caps = act_cfg.get("allowed_actions") or []
            if rec.get("has_actuator_token") or rec.get("has_actuator_credentials") or act_caps:
                act_txt = "ENABLED"
                if act_caps:
                    act_txt += f" ({', '.join(str(x) for x in act_caps[:6])})"
                _kv_line(body, "Actuator", act_txt, pal=pal, value_style=pal.emerald)
                if rec.get("actuator_last_seen_at"):
                    _kv_line(body, "Actuator Heartbeat", str(rec["actuator_last_seen_at"]), pal=pal)
            else:
                _kv_line(body, "Actuator", "disabled (read-only)", pal=pal, value_style=pal.ink_muted)
            _kv_line(body, "Linked Repo", str(rec.get("repo_slug") or "-"), pal=pal)
            if rec.get("manifest_path"):
                _kv_line(body, "Manifest", str(rec["manifest_path"]), pal=pal)
            if rec.get("last_summary"):
                body.append("\n\nLast Probe Summary\n", style=f"bold {pal.ink}")
                body.append(str(rec["last_summary"]), style=pal.ink)
            if rec.get("last_details"):
                body.append("\n\nLive Posture / Probe Details\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["last_details"], indent=2), style=pal.ink_muted)
            return f"Infra · {rec.get('name') or '-'}", str(rec.get("id") or ""), body

        if tab == "triage" and rec.get("_kind") == "advisory":
            ref = str(rec.get("advisory_ref") or rec.get("external_id") or "-")
            matched = rec.get("matched_repos") or []
            _kv_line(body, "Severity", format_severity_chip(rec.get("severity"), on_dark=dark), pal=pal)
            _kv_line(body, "Stack", format_stack_match(len(matched), on_dark=dark), pal=pal)
            _kv_line(body, "Source", str(rec.get("source") or "-").upper(), pal=pal)
            _kv_line(body, "Package", f"{rec.get('ecosystem', '')}:{rec.get('package_name', '-')}", pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Affected", str(rec.get("affected_range") or "-"), pal=pal)
            _kv_line(body, "Fixed in", str(rec.get("fixed_version") or "-"), pal=pal, value_style=pal.emerald)
            _kv_line(body, "Title", str(rec.get("title") or "-"), pal=pal)
            if matched:
                body.append("\n\nAffected Repositories in Workspace\n", style=f"bold {pal.clay}")
                for m in matched:
                    body.append(
                        f"• {m.get('repo_slug', '-')}  ({m.get('installed_version', '')} in {m.get('manifest_path', '')})\n",
                        style=pal.ink,
                    )
            if rec.get("summary"):
                body.append("\n\nThreat Summary\n", style=f"bold {pal.ink}")
                body.append(str(rec["summary"]), style=pal.ink_muted)
            return f"Threat · {ref}", str(rec.get("cve_id") or rec.get("ghsa_id") or ref), body

        if tab == "triage" and rec.get("_kind") == "incident":
            _kv_line(body, "State", format_incident_state(rec.get("status"), on_dark=dark), pal=pal)
            _kv_line(body, "Kind", format_incident_kind(rec.get("incident_kind")), pal=pal)
            if rec.get("scope"):
                _kv_line(body, "Scope", format_incident_scope(rec.get("scope"), on_dark=dark), pal=pal)
            sev_txt = format_severity_chip(rec.get("severity"), on_dark=dark)
            if rec.get("raw_severity") and rec.get("raw_severity") != rec.get("severity"):
                sev_txt = sev_txt + Text(f"  (raw: {rec['raw_severity']})", style=pal.ink_muted)
            _kv_line(body, "Severity", sev_txt, pal=pal)
            _kv_line(
                body,
                "AI Triage",
                format_incident_triage_status(
                    rec.get("triage_status"), rec.get("root_cause_class"), on_dark=dark
                ),
                pal=pal,
            )
            if rec.get("root_cause_class"):
                _kv_line(body, "Root Cause", format_root_cause_class(rec.get("root_cause_class"), on_dark=dark), pal=pal)
            if rec.get("triage_confidence"):
                _kv_line(body, "Confidence", str(rec["triage_confidence"]), pal=pal)
            if rec.get("recommended_action"):
                _kv_line(body, "Recommended", str(rec["recommended_action"]).replace("_", " "), pal=pal, value_style=pal.ochre)
            _kv_line(body, "Rule", str(rec.get("rule_id") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Title", str(rec.get("title") or "-"), pal=pal)
            if rec.get("target_name"):
                _kv_line(body, "Target", str(rec["target_name"]), pal=pal)
            if rec.get("repo_slug"):
                _kv_line(body, "Repository", str(rec["repo_slug"]), pal=pal)
            if rec.get("correlated_incident_ids"):
                _kv_line(body, "Correlated", ", ".join(str(x)[:10] for x in rec["correlated_incident_ids"][:8]), pal=pal)
            if rec.get("triage_reasoning"):
                body.append("\n\nAI Triage Reasoning\n", style=f"bold {pal.ink}")
                body.append(str(rec["triage_reasoning"]), style=pal.ink)
            if rec.get("operator_runbook"):
                body.append("\n\nOperator Runbook\n", style=f"bold {pal.emerald}")
                body.append(str(rec["operator_runbook"]), style=pal.ink)
            if rec.get("summary"):
                body.append("\n\nSummary\n", style=f"bold {pal.ink}")
                body.append(str(rec["summary"]), style=pal.ink_muted)
            if rec.get("containment_actions"):
                body.append("\n\nContainment Receipts\n", style=f"bold {pal.clay}")
                body.append(json.dumps(rec["containment_actions"], indent=2), style=pal.ink_muted)
            if rec.get("evidence"):
                body.append("\n\nLive Evidence\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["evidence"], indent=2), style=pal.ink_muted)
            return f"Incident · {rec.get('rule_id') or '-'}", str(rec.get("id") or ""), body

        if tab == "triage":
            stage = (
                format_job_stage(str(rec.get("job_type") or ""))
                if rec.get("job_type")
                else format_track_label(str(rec.get("source_track") or ""))
            )
            title = f"Triage Entry · {stage}"
            subtitle = str(rec.get("id") or "")
            fx = self._resolve_fix_for_triage_item(rec)
            _kv_line(body, "State", format_triage_state(rec.get("status"), rec.get("triage_verdict"), on_dark=dark), pal=pal)
            _kv_line(body, "Repository", str(rec.get("repo_slug") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Advisory", str(rec.get("advisory_id") or "-"), pal=pal)
            if rec.get("package_name"):
                _kv_line(body, "Package", f"{rec.get('ecosystem', '')}:{rec.get('package_name', '-')}@{rec.get('installed_version', '')}", pal=pal)
                _kv_line(body, "Range", f"{rec.get('affected_range') or '-'}  (fixed: {rec.get('fixed_version') or '-'})", pal=pal)
            if rec.get("file_path"):
                _kv_line(body, "Location", f"{rec.get('file_path')}:{rec.get('line_number') or ''}", pal=pal)
            elif rec.get("manifest_path"):
                _kv_line(body, "Manifest", str(rec.get("manifest_path") or "-"), pal=pal)
            _kv_line(body, "Commit", str(rec.get("commit_sha") or "-"), pal=pal)
            if rec.get("trigger"):
                _kv_line(body, "Trigger", str(rec.get("trigger") or "-"), pal=pal)
            if rec.get("triage_reasoning"):
                body.append("\n\nStage-1 Triage Reasoning\n", style=f"bold {pal.ink}")
                body.append(str(rec["triage_reasoning"]), style=pal.ink)
            if rec.get("summary"):
                body.append("\n\nSummary\n", style=f"bold {pal.ink}")
                body.append(str(rec["summary"]), style=pal.ink_muted)
            if rec.get("last_error"):
                body.append("\n\nLast Error\n", style=f"bold {pal.clay}")
                body.append(str(rec["last_error"]), style=pal.clay)
            if fx:
                body.append(f"\n\nVerified Fix ({fx.get('id')})\n", style=f"bold {pal.emerald}")
                body.append_text(format_fix_checklist(fx.get("validation_status"), dark=dark))
                body.append("\n\n")
                body.append_text(render_unified_diff(fx.get("diff_text"), max_lines=None, light_surface=not dark, dark_tui=dark))
            elif rec.get("outcome"):
                body.append("\n\nOutcome JSON\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["outcome"], indent=2), style=pal.ink_muted)
            return title, subtitle, body

        if tab == "prs" and rec.get("_action_kind") == "fix":
            slug = str(rec.get("repo_slug") or self._repo_slug_for(rec.get("repo_id")))
            _kv_line(body, "Title", str(rec.get("title") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Severity", format_severity_chip(rec.get("severity"), on_dark=dark), pal=pal)
            _kv_line(body, "Repository", f"{slug}  (policy: {rec.get('repo_auto_pr_mode') or 'observe'})", pal=pal)
            if rec.get("advisory_id") or rec.get("cwe_id"):
                _kv_line(
                    body,
                    "Finding",
                    " · ".join(x for x in [str(rec.get("advisory_id") or ""), str(rec.get("cwe_id") or "")] if x),
                    pal=pal,
                )
            if rec.get("file_path"):
                loc = f"{rec['file_path']}:{rec['line_number']}" if rec.get("line_number") else str(rec["file_path"])
                _kv_line(body, "Location", loc, pal=pal)
            _kv_line(body, "Review", format_review_status(rec.get("review_status"), on_dark=dark), pal=pal)
            _kv_line(body, "Resolution", str(rec.get("resolution_status") or "-"), pal=pal)
            pr_obj = rec.get("pull_request") if isinstance(rec.get("pull_request"), dict) else None
            if pr_obj:
                _kv_line(
                    body,
                    "Pull Request",
                    f"#{pr_obj.get('pr_number', '-')} ({pr_obj.get('status', '-')}) {pr_obj.get('pr_url', '')}",
                    pal=pal,
                    value_style=pal.emerald,
                )
            why_txt = str(
                rec.get("why_necessary")
                or rec.get("triage_reasoning")
                or rec.get("finding_description")
                or rec.get("summary")
                or ""
            ).strip()
            if why_txt:
                body.append("\n\nWhy This Fix Is Necessary\n", style=f"bold {pal.ink}")
                body.append(why_txt, style=pal.ink)
            if rec.get("action_impact"):
                body.append("\n\nWhat This Action Does\n", style=f"bold {pal.emerald}")
                body.append(str(rec["action_impact"]), style=pal.ink_muted)
            body.append("\n\nVerification Proof\n", style=f"bold {pal.ink}")
            body.append_text(format_fix_checklist(rec.get("validation_status"), dark=dark))
            if rec.get("validation_summary"):
                body.append(f"\n{rec['validation_summary']}", style=pal.ink_muted)
            body.append("\n\nFull Patch Diff\n", style=f"bold {pal.ink}")
            body.append_text(render_unified_diff(rec.get("diff_text"), max_lines=None, light_surface=not dark, dark_tui=dark))
            return "Remediation Patch", str(rec.get("id") or ""), body

        if tab == "prs" and rec.get("_action_kind") == "virtual_patch":
            st = str(rec.get("status") or "-")
            _kv_line(body, "Title", str(rec.get("title") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Status", st, pal=pal, value_style=f"bold {pal.ochre if st in {'PENDING_APPROVAL', 'SHADOW'} else pal.clay}")
            _kv_line(body, "Plane", str(rec.get("enforcement_target") or "-"), pal=pal)
            _kv_line(body, "Target", str(rec.get("target_name") or rec.get("target_key") or rec.get("repo_slug") or "-"), pal=pal)
            if rec.get("why_necessary") or rec.get("summary"):
                body.append("\n\nWhy This Virtual Patch Is Necessary\n", style=f"bold {pal.ink}")
                body.append(str(rec.get("why_necessary") or rec.get("summary") or ""), style=pal.ink)
            if rec.get("action_impact"):
                body.append("\n\nWhat This Procedure Does\n", style=f"bold {pal.emerald}")
                body.append(str(rec["action_impact"]), style=pal.ink)
            if rec.get("reversibility"):
                body.append(f"\nReversibility: {rec['reversibility']}", style=pal.ink_muted)
            body.append("\n\nTelemetry\n", style=f"bold {pal.ink}")
            body.append(
                f"Shadow: {rec.get('shadow_requests_total', 0)} reqs "
                f"({rec.get('shadow_matched_benign', 0)} benign, {rec.get('shadow_matched_exploit', 0)} exploit)\n"
                f"Block: {rec.get('block_matched_count', 0)} blocked / {rec.get('block_requests_total', 0)} reqs "
                f"({rec.get('block_5xx_count', 0)} 5xx)",
                style=pal.ink_muted,
            )
            if rec.get("spec"):
                body.append("\n\nRule Spec\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["spec"], indent=2), style=pal.ink_muted)
            return f"Virtual Patch · {rec.get('enforcement_target') or '-'}", str(rec.get("id") or ""), body

        if tab == "prs" and rec.get("_action_kind") == "order":
            st = str(rec.get("status") or "-")
            st_style = (
                pal.ochre
                if st in {"PENDING_APPROVAL", "DISPATCHED", "RELEASE_PENDING"}
                else (pal.clay if st in {"APPLIED", "FAILED", "REJECTED"} else pal.emerald)
            )
            _kv_line(body, "Status", st, pal=pal, value_style=f"bold {st_style}")
            _kv_line(body, "Tier", str(rec.get("tier") or "-"), pal=pal)
            _kv_line(body, "Action", str(rec.get("action") or "-"), pal=pal, value_style=f"bold {pal.ink}")
            _kv_line(body, "Target", str(rec.get("target_name") or rec.get("target_key") or "-"), pal=pal)
            if rec.get("incident_id"):
                _kv_line(body, "Incident", f"{rec['incident_id']} ({rec.get('incident_rule_id') or '-'})", pal=pal)
            if rec.get("incident_root_cause_class"):
                _kv_line(body, "Root Cause", str(rec["incident_root_cause_class"]), pal=pal, value_style=pal.clay)
            _kv_line(body, "Requested By", str(rec.get("requested_by") or "-"), pal=pal)
            if rec.get("approved_by"):
                _kv_line(body, "Approved By", str(rec["approved_by"]), pal=pal)
            if rec.get("ttl_seconds"):
                _kv_line(body, "TTL", f"{rec['ttl_seconds']}s (expires: {rec.get('expires_at') or '-'})", pal=pal)
            why_txt = str(
                rec.get("why_necessary")
                or rec.get("incident_triage_reasoning")
                or rec.get("incident_summary")
                or rec.get("reason")
                or ""
            ).strip()
            if why_txt:
                body.append("\n\nWhy This Procedure Is Necessary\n", style=f"bold {pal.ink}")
                body.append(why_txt, style=pal.ink)
            if rec.get("action_impact"):
                body.append("\n\nWhat This Procedure Does\n", style=f"bold {pal.emerald}")
                body.append(str(rec["action_impact"]), style=pal.ink)
            if rec.get("reversibility"):
                body.append(f"\nReversibility: {rec['reversibility']}", style=pal.ink_muted)
            if rec.get("incident_operator_runbook"):
                body.append("\n\nOperator Runbook\n", style=f"bold {pal.emerald}")
                body.append(str(rec["incident_operator_runbook"]), style=pal.ink)
            if rec.get("incident_evidence"):
                body.append("\n\nTriggering Evidence\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["incident_evidence"], indent=2), style=pal.ink_muted)
            if rec.get("params"):
                body.append("\n\nParameters\n", style=f"bold {pal.ink}")
                body.append(json.dumps(rec["params"], indent=2), style=pal.ink_muted)
            if rec.get("result"):
                body.append("\n\nExecution / Rollback Receipt\n", style=f"bold {pal.emerald}")
                body.append(json.dumps(rec["result"], indent=2), style=pal.ink_muted)
            return f"Containment Order · {rec.get('action') or '-'}", str(rec.get("id") or ""), body

        body.append(json.dumps(rec, indent=2), style=pal.ink)
        return f"Detail · {tab.title()}", str(rec.get("id") or rec.get("pr_number") or ""), body

    def action_scan_or_sort(self) -> None:
        if self._active_tab == "prs":
            self.action_toggle_actions_sort()
            return
        self.action_scan_selected()

    def action_toggle_actions_sort(self) -> None:
        if self._active_tab != "prs":
            return
        self._actions_sort_mode = "newest" if self._actions_sort_mode == "urgency" else "urgency"
        self._render_prs_table()
        self._sync_action_bar_for_tab()
        self._render_summary_ribbon()
        self._update_table_chrome()
        self._render_detail_panes()
        if self._actions_sort_mode == "newest":
            self._set_toast("● Actions sort: NEWEST FIRST (chronological timeline)")
        else:
            self._set_toast("● Actions sort: URGENCY (NOW → REVIEW → OPEN → DONE, newest first)")

    def action_scan_selected(self) -> None:
        if self._active_tab == "triage":
            rec = self._selected_record()
            if rec and rec.get("_kind") == "incident" and rec.get("id"):
                inc_id = str(rec["id"])
                self._set_toast(f"Queuing AI triage & severity calibration for {inc_id[:8]}…")
                self.run_worker(self._do_triage_incident(inc_id))
                return
        if self._active_tab == "infra":
            target = self._selected_record()
            if not target or not target.get("id"):
                self._set_toast("Select an infrastructure target to probe.", error=True)
                return
            tname = str(target.get("name") or target.get("target_key") or target["id"])
            self._set_toast(f"Queuing live Shield probe for {tname}…")
            self.run_worker(self._do_probe_infra(str(target["id"]), tname))
            return
        repo_id, slug = self._resolve_selected_repo_id()
        if not repo_id:
            self._set_toast("Select a repository or repo-scoped row to scan.", error=True)
            return
        self._set_toast(f"Queuing scan for {slug}…")
        self.run_worker(self._do_scan(repo_id, slug))

    async def _do_triage_incident(self, incident_id: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/incidents/{incident_id}/triage"
            )
            st = str(res.get("status") or "queued")
            self._set_toast(f"● AI triage {st} for incident {incident_id[:8]}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Incident triage failed: {exc}", error=True)

    async def _do_probe_infra(self, target_id: str, tname: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/infra/targets/{target_id}/probe"
            )
            self._set_toast(f"● Probe {res.get('status', 'queued')} for {tname}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Probe failed for {tname}: {exc}", error=True)

    async def _do_scan(self, repo_id: str, slug: str) -> None:
        try:
            res = await asyncio.to_thread(self.api.request, "POST", f"/v1/repos/{repo_id}/scan")
            jobs = res.get("queued_job_ids") or []
            self._set_toast(f"● Queued {len(jobs)} scan job(s) for {slug}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Scan failed: {exc}", error=True)

    def action_approve_selected(self) -> None:
        rec = self._selected_record()
        if self._active_tab == "prs" and rec and rec.get("_action_kind") == "order" and rec.get("id"):
            oid = str(rec["id"])
            if str(rec.get("status") or "").upper() != "PENDING_APPROVAL":
                self._set_toast(f"Order {oid[:8]} is already {rec.get('status')}.", error=True)
                return
            self._set_toast(f"Approving containment order {oid[:8]}…")
            self.run_worker(self._do_approve_order(oid))
            return
        if self._active_tab == "prs" and rec and rec.get("_action_kind") == "virtual_patch" and rec.get("id"):
            vid = str(rec["id"])
            st_u = str(rec.get("status") or "").upper()
            if st_u == "PENDING_APPROVAL":
                self._set_toast(f"Starting shadow validation for virtual patch {vid[:8]}…")
                self.run_worker(self._do_virtual_patch_action(vid, "shadow"))
            elif st_u == "SHADOW":
                self._set_toast(f"Promoting virtual patch {vid[:8]} to ACTIVE_BLOCK…")
                self.run_worker(self._do_virtual_patch_action(vid, "promote"))
            else:
                self._set_toast(f"Virtual patch {vid[:8]} is already {st_u}.", error=True)
            return
        if self._active_tab == "triage" and rec and rec.get("_kind") == "incident" and rec.get("id"):
            inc_id = str(rec["id"])
            tid = str(rec.get("target_id") or "")
            target_obj = next((t for t in self._infra_targets if str(t.get("id") or "") == tid), None)

            def _after_contain(choice: dict[str, str] | None) -> None:
                if not choice:
                    return
                self._set_toast(f"Applying containment {choice['action']}…")
                self.run_worker(self._do_contain_incident(inc_id, choice))

            self.push_screen(ContainIncidentModal(rec, target=target_obj), _after_contain)
            return
        fx = self._resolve_selected_fix()
        if not fx or not fx.get("id"):
            self._set_toast("No verified fix associated with selected row.", error=True)
            return
        if self._active_tab == "prs":
            pr_obj = fx.get("pull_request") if isinstance(fx.get("pull_request"), dict) else None
            pr_st = str((pr_obj or {}).get("status") or "").upper()
            res_st = str(fx.get("resolution_status") or "OPEN").upper()
            rev_st = str(fx.get("review_status") or "UNREVIEWED").upper()
            if res_st in {"PR_OPEN", "MERGED"} or pr_st in {"OPEN", "DRAFT", "MERGED"}:
                self._set_toast("PR is already open on GitHub — review & merge on GitHub (Warden never auto-merges).")
                return
            if res_st == "CLOSED" or rev_st == "REJECTED":
                self._set_toast(f"Fix {str(fx['id'])[:8]} is already {res_st if res_st == 'CLOSED' else rev_st}.", error=True)
                return
            self._set_toast(f"Approving & opening PR for fix {str(fx['id'])[:8]}…")
            self.run_worker(self._do_approve_and_open_pr(fx))
            return
        self._set_toast(f"Approving fix {str(fx['id'])[:8]}…")
        self.run_worker(self._do_review(str(fx["id"]), "APPROVED"))

    async def _do_contain_incident(self, incident_id: str, payload: dict[str, str]) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/incidents/{incident_id}/contain",
                json_body=payload,
            )
            rc = res.get("receipt") or {}
            self._set_toast(f"■ Contained incident: {rc.get('action', payload['action'])}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Containment failed: {exc}", error=True)

    async def _do_approve_order(self, order_id: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/actions/orders/{order_id}/approve"
            )
            o = res.get("order") or {}
            self._set_toast(f"● Approved order {order_id[:8]} -> {o.get('status', 'DISPATCHED')}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Approve order failed: {exc}", error=True)

    async def _do_release_order(self, order_id: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/actions/orders/{order_id}/release", json_body={}
            )
            o = res.get("order") or {}
            self._set_toast(f"✓ Order {order_id[:8]} -> {o.get('status', 'RELEASED')}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Release order failed: {exc}", error=True)

    async def _do_virtual_patch_action(self, patch_id: str, action: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/virtual-patches/{patch_id}/{action}", json_body={}
            )
            vp = res.get("virtual_patch") or {}
            self._set_toast(f"✓ Virtual patch {patch_id[:8]} -> {vp.get('status', action.upper())}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Virtual patch {action} failed: {exc}", error=True)

    def action_reject_selected(self) -> None:
        rec = self._selected_record()
        if self._active_tab == "prs" and rec and rec.get("_action_kind") == "order" and rec.get("id"):
            oid = str(rec["id"])
            self._set_toast(f"Releasing / cancelling order {oid[:8]}…")
            self.run_worker(self._do_release_order(oid))
            return
        if self._active_tab == "prs" and rec and rec.get("_action_kind") == "virtual_patch" and rec.get("id"):
            vid = str(rec["id"])
            self._set_toast(f"Retiring virtual patch {vid[:8]}…")
            self.run_worker(self._do_virtual_patch_action(vid, "retire"))
            return
        if self._active_tab == "triage" and rec and rec.get("_kind") == "incident" and rec.get("id"):
            inc_id = str(rec["id"])
            self._set_toast(f"Releasing & resolving incident {inc_id[:8]}…")
            self.run_worker(self._do_release_incident(inc_id))
            return
        fx = self._resolve_selected_fix()
        if not fx or not fx.get("id"):
            self._set_toast("No verified fix associated with selected row.", error=True)
            return
        self._set_toast(f"Rejecting fix {str(fx['id'])[:8]}…")
        self.run_worker(self._do_review(str(fx["id"]), "REJECTED"))

    async def _do_release_incident(self, incident_id: str) -> None:
        try:
            await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/incidents/{incident_id}/release",
                json_body={"dismiss": False},
            )
            self._set_toast(f"✓ Released & resolved incident {incident_id[:8]}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Release failed: {exc}", error=True)

    async def _do_review(self, fix_id: str, status_val: str) -> None:
        try:
            await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/fixes/{fix_id}/review",
                json_body={"review_status": status_val, "notes": ""},
            )
            self._set_toast(f"✓ Fix {fix_id[:8]} -> {status_val}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Review failed: {exc}", error=True)

    async def _do_approve_and_open_pr(self, fx: dict[str, Any]) -> None:
        fix_id = str(fx.get("id") or "")
        repo_id = str(fx.get("repo_id") or "")
        repo_obj = self._repos_by_id.get(repo_id) or {}
        has_rollout_app = bool(repo_obj.get("rollout_installation_id"))
        try:
            await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/fixes/{fix_id}/review",
                json_body={"review_status": "APPROVED", "notes": ""},
            )
            if not has_rollout_app:
                self._set_toast(
                    f"✓ Fix {fix_id[:8]} approved — connect GitHub Auto-PR app on 1 Repos to open PR."
                )
                self.action_refresh()
                return
            res = await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/fixes/{fix_id}/open-pr",
                json_body={"dry_run": False},
            )
            result = res.get("result") or {}
            pr_url = result.get("pr_url") or result.get("branch_name") or fix_id[:8]
            self._set_toast(f"✓ Approved & opened PR: {pr_url}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Approve & Open PR failed: {exc}", error=True)

    def action_open_pr_selected(self) -> None:
        rec = self._selected_record()
        if self._active_tab == "triage" and rec and rec.get("_kind") == "incident" and rec.get("id"):
            inc_id = str(rec["id"])
            self._set_toast(f"Queuing Phase 4 hardening remediation for {inc_id[:8]}…")
            self.run_worker(self._do_remediate_incident(inc_id))
            return
        if self._active_tab == "prs" and rec:
            pr_url = ""
            if rec.get("_action_kind") == "pr":
                pr_url = str(rec.get("pr_url") or "").strip()
            elif rec.get("_action_kind") == "fix":
                pr_obj = rec.get("pull_request") if isinstance(rec.get("pull_request"), dict) else None
                pr_st = str((pr_obj or {}).get("status") or "").upper()
                res_st = str(rec.get("resolution_status") or "").upper()
                if res_st in {"PR_OPEN", "MERGED"} or pr_st in {"OPEN", "DRAFT", "MERGED"}:
                    pr_url = str((pr_obj or {}).get("pr_url") or rec.get("pr_url") or "").strip()
                    if not pr_url:
                        self._set_toast("PR is already open on GitHub — review & merge directly on GitHub.")
                        return
            if pr_url:
                if pr_url.startswith("https://"):
                    try:
                        webbrowser.open(pr_url)
                    except Exception:
                        pass
                self._set_toast(f"● GitHub PR: {pr_url}")
                return
        fx = self._resolve_selected_fix()
        if not fx or not fx.get("id"):
            self._set_toast("No verified fix associated with selected row.", error=True)
            return
        slug = self._repo_slug_for(fx.get("repo_id"))

        def _handle_choice(choice: str | None) -> None:
            if choice in {"live", "dry_run"}:
                dry = choice == "dry_run"
                self._set_toast(f"{'Previewing' if dry else 'Opening'} PR for {slug}…")
                self.run_worker(self._do_open_pr(str(fx["id"]), dry_run=dry))

        self.push_screen(ConfirmPRModal(fx, slug), _handle_choice)

    async def _do_remediate_incident(self, incident_id: str) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/incidents/{incident_id}/remediate"
            )
            self._set_toast(
                f"● Queued hardening PR remediation on {res.get('repo_slug', '')} (job {str(res.get('job_id', ''))[:8]})"
            )
            self.action_refresh()
        except Exception as exc:
            msg = str(exc)
            if "live_drift_only" in msg.lower():
                self._set_toast(
                    "▲ Live drift only — Git IaC is already compliant. Press F3 for Operator Runbook.",
                    error=True,
                )
            else:
                self._set_toast(f"✗ Incident remediation failed: {msg}", error=True)

    async def _do_open_pr(self, fix_id: str, *, dry_run: bool) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request,
                "POST",
                f"/v1/fixes/{fix_id}/open-pr",
                json_body={"dry_run": dry_run},
            )
            result = res.get("result") or {}
            if dry_run:
                self._set_toast(f"✓ Dry run OK for fix {fix_id[:8]}")
            else:
                pr_url = result.get("pr_url") or result.get("branch_name") or fix_id[:8]
                self._set_toast(f"✓ Opened PR: {pr_url}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Open PR failed: {exc}", error=True)

    def action_export_sarif(self) -> None:
        repo_id, slug = self._resolve_selected_repo_id()
        if not repo_id:
            self._set_toast("Select a repository or repo-scoped row to export SARIF.", error=True)
            return
        self._set_toast(f"Exporting SARIF 2.1.0 for {slug}…")
        self.run_worker(self._do_export_sarif(repo_id, slug))

    async def _do_export_sarif(self, repo_id: str, slug: str) -> None:
        try:
            sarif = await asyncio.to_thread(self.api.request, "GET", f"/v1/repos/{repo_id}/sarif")
            safe_name = (slug or repo_id).replace("/", "-")
            out_path = Path.cwd() / f"warden-{safe_name}.sarif.json"
            await asyncio.to_thread(out_path.write_text, json.dumps(sarif, indent=2), encoding="utf-8")
            self._set_toast(f"✓ Exported {out_path.name}")
        except Exception as exc:
            self._set_toast(f"✗ SARIF export failed: {exc}", error=True)

    def open_auto_pr_for_row(self, row_idx: int) -> None:
        rows = self._shown_rows.get("repos") or []
        if not (0 <= row_idx < len(rows)):
            return
        self._open_auto_pr_wizard(rows[row_idx])

    def _open_auto_pr_wizard(self, repo: dict[str, Any]) -> None:
        if not repo or not repo.get("id"):
            self._set_toast("Select a repository to configure Auto-PR.", error=True)
            return
        slug = str(repo.get("github_slug") or repo["id"])

        def _handle_save(payload: dict[str, Any] | None) -> None:
            if payload is None:
                self.action_refresh()
                return
            self._set_toast(f"Updating Auto-PR rules for {slug}…")
            self.run_worker(self._do_update_policy(str(repo["id"]), slug, payload))

        self.push_screen(RepoPolicyModal(repo, api=self.api), _handle_save)

    def open_infra_policy_for_row(self, row_idx: int) -> None:
        rows = self._shown_rows.get("infra") or []
        if not (0 <= row_idx < len(rows)):
            return
        self._open_infra_policy_modal(rows[row_idx])

    def _open_infra_policy_modal(self, target: dict[str, Any]) -> None:
        if not target or not target.get("id"):
            self._set_toast("Select an infrastructure target to configure policy.", error=True)
            return
        tid = str(target["id"])
        tname = str(target.get("name") or target.get("target_key") or tid)

        def _after_policy(payload: dict[str, Any] | None) -> None:
            if not payload:
                return
            self._set_toast(f"Updating Shield policy for {tname}…")
            self.run_worker(self._do_update_infra_policy(tid, tname, payload))

        self.push_screen(InfraPolicyModal(target), _after_policy)

    async def _do_update_infra_policy(
        self, target_id: str, tname: str, payload: dict[str, Any]
    ) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "PATCH", f"/v1/infra/targets/{target_id}", json_body=payload
            )
            if res.get("sensor_token"):
                tok_body = Text()
                tok_body.append(
                    "New one-time X-Warden-Sensor-Token (store in warden-ebpf-bridge-config):\n\n",
                    style=self._pal.ink,
                )
                tok_body.append(str(res["sensor_token"]), style=f"bold {self._pal.emerald}")
                self.push_screen(DetailModal("Sensor Token Rotated", tname, tok_body))
            self._set_toast(f"✓ Updated Shield policy for {tname}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Infra policy update failed: {exc}", error=True)

    def action_policy_selected(self) -> None:
        if self._active_tab == "infra":
            target = self._selected_record()
            if not target or not target.get("id"):
                self._set_toast("Select an infrastructure target to configure policy.", error=True)
                return
            self._open_infra_policy_modal(target)
            return
        repo_id, _slug = self._resolve_selected_repo_id()
        repo = self._repos_by_id.get(repo_id) if repo_id else None
        if not repo and self._active_tab == "repos":
            repo = self._selected_record()
        if not repo or not repo.get("id"):
            self._set_toast("Select a repository or repo-scoped row to configure Auto-PR.", error=True)
            return
        self._open_auto_pr_wizard(repo)

    async def _do_update_policy(self, repo_id: str, slug: str, payload: dict[str, Any]) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request,
                "PATCH",
                f"/v1/repos/{repo_id}/policy",
                json_body=payload,
            )
            updated = res.get("repo") or payload
            mode = updated.get("auto_pr_mode", payload.get("auto_pr_mode"))
            draft_lbl = "draft" if updated.get("auto_pr_draft", payload.get("auto_pr_draft")) else "ready"
            state_lbl = "" if updated.get("enabled", payload.get("enabled", True)) else " · paused"
            self._set_toast(f"✓ Policy updated for {slug}: {mode} ({draft_lbl}{state_lbl})")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Policy update failed: {exc}", error=True)

    def action_bootstrap_infra(self) -> None:
        if self._active_tab != "infra":
            self.switch_tab("infra")
        self._set_toast("Bootstrapping Live Shield infrastructure targets…")
        self.run_worker(self._do_bootstrap_infra())

    async def _do_bootstrap_infra(self) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request,
                "POST",
                "/v1/infra/bootstrap",
                json_body={"containment_mode": "observe"},
            )
            created = res.get("created") or []
            tokens = res.get("sensor_tokens") or {}
            if tokens:
                body = Text()
                body.append("Minted one-time eBPF Sensor Token(s):\n\n", style=self._pal.ink)
                for k, v in tokens.items():
                    body.append(f"{k}:\n", style=f"bold {self._pal.ink}")
                    body.append(f"{v}\n\n", style=f"bold {self._pal.emerald}")
                self.push_screen(DetailModal("Live Shield Bootstrapped", "One-time eBPF token", body))
            self._set_toast(f"● Live Shield bootstrapped ({len(created)} new target(s))")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Shield bootstrap failed: {exc}", error=True)

    def action_open_privacy_modal(self) -> None:
        tenant = self._session.get("tenant") if isinstance(self._session, dict) else None
        ws_label = (
            str(tenant.get("name") or tenant.get("slug"))
            if isinstance(tenant, dict) and (tenant.get("name") or tenant.get("slug"))
            else "active workspace"
        )
        role = str(self._session.get("role") or "") if isinstance(self._session, dict) else ""
        current_corpus = (
            bool(tenant.get("contribute_anonymized_corpus", True))
            if isinstance(tenant, dict)
            else True
        )

        def _after_privacy(new_state: bool | None) -> None:
            if new_state is None:
                return
            self._set_toast(
                "Enabling anonymized vulnerability corpus…"
                if new_state
                else "Disabling anonymized vulnerability corpus…"
            )
            self.run_worker(self._do_update_privacy(new_state))

        self.push_screen(
            PrivacySettingsModal(
                workspace_label=ws_label,
                role=role,
                contribute_corpus=current_corpus,
            ),
            _after_privacy,
        )

    async def _do_update_privacy(self, enabled: bool) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request,
                "PATCH",
                "/v1/tenant/privacy",
                json_body={"contribute_anonymized_corpus": enabled},
            )
            persisted = bool(res.get("contribute_anonymized_corpus", enabled))
            if isinstance(self._session, dict) and isinstance(self._session.get("tenant"), dict):
                self._session["tenant"]["contribute_anonymized_corpus"] = persisted
            self._update_top_status()
            self._set_toast(
                "● Anonymized vulnerability corpus enabled"
                if persisted
                else "○ Anonymized vulnerability corpus disabled (opted out)"
            )
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Privacy update failed: {exc}", error=True)

    def action_toggle_sandbox_pause(self) -> None:
        paused = bool((self._shield_summary or {}).get("sandbox_paused"))
        target_state = not paused
        self._set_toast("Pausing sandbox execution…" if target_state else "Resuming sandbox execution…")
        self.run_worker(self._do_toggle_sandbox_pause(target_state))

    async def _do_toggle_sandbox_pause(self, paused: bool) -> None:
        try:
            await asyncio.to_thread(
                self.api.request,
                "POST",
                "/v1/shield/sandbox-pause",
                json_body={
                    "paused": paused,
                    "reason": "Paused via Warden TUI (Shift+K)" if paused else "",
                },
            )
            self._set_toast(
                "■ Sandbox execution PAUSED (fail-closed)" if paused else "● Sandbox execution RESUMED"
            )
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Sandbox toggle failed: {exc}", error=True)

    def action_connect_repos(self, *, auto_start: str | None = None) -> None:
        if self._active_tab == "infra":
            default_repo = str(self._repos[0]["id"]) if len(self._repos) == 1 and self._repos[0].get("id") else None

            def _after_infra(choice: dict[str, Any] | None) -> None:
                if not choice:
                    return
                if choice.get("_action") == "bootstrap":
                    self.action_bootstrap_infra()
                elif choice.get("_action") == "discover_cloud" and isinstance(choice.get("payload"), dict):
                    prov = str(choice.get("provider") or "upcloud").lower()
                    self._set_toast(f"Discovering {prov.upper()} Load Balancers, Databases & K8s clusters…")
                    self.run_worker(self._do_discover_cloud(prov, choice["payload"]))
                elif choice.get("_action") == "discover_upcloud" and isinstance(choice.get("payload"), dict):
                    self._set_toast("Discovering UpCloud Load Balancers, Databases & UKS clusters…")
                    self.run_worker(self._do_discover_cloud("upcloud", choice["payload"]))
                elif choice.get("_action") == "create" and isinstance(choice.get("payload"), dict):
                    self._set_toast(f"Connecting {choice['payload'].get('name', 'target')}…")
                    self.run_worker(self._do_create_infra_target(choice["payload"]))

            self.push_screen(ConnectInfraModal(default_repo_id=default_repo), _after_infra)
            return

        tenant = self._session.get("tenant") if isinstance(self._session, dict) else None
        ws_label = (
            str(tenant.get("name") or tenant.get("slug"))
            if isinstance(tenant, dict) and (tenant.get("name") or tenant.get("slug"))
            else "active workspace"
        )
        used, max_r = self._repo_quota
        quota_label = f"{used} / {max_r} repos" if max_r is not None else f"{len(self._repos)} repos"

        def _after_connect(did_connect: bool | None) -> None:
            if did_connect:
                self._set_toast("Refreshing connected repositories…")
                self.action_refresh()

        corpus_pref = (
            bool(tenant["contribute_anonymized_corpus"])
            if isinstance(tenant, dict) and "contribute_anonymized_corpus" in tenant
            else None
        )
        self.push_screen(
            ConnectRepoModal(
                self.api,
                workspace_label=ws_label,
                quota_label=quota_label,
                auto_start=auto_start,
                ignored_repos=list(self._ignored_repos),
                contribute_corpus=corpus_pref,
            ),
            _after_connect,
        )

    async def _do_create_infra_target(self, payload: dict[str, Any]) -> None:
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", "/v1/infra/targets", json_body=payload
            )
            t = res.get("target") or {}
            if res.get("install_command"):
                tok_body = Text()
                tok_body.append(
                    "Apply the read-only outbound Shield agent in your cluster (1 command, zero inbound ports, zero Secrets RBAC):\n\n",
                    style=self._pal.ink,
                )
                tok_body.append(str(res["install_command"]) + "\n\n", style=f"bold {self._pal.emerald}")
                if res.get("sensor_token"):
                    tok_body.append("One-time Sensor Token (`X-Warden-Sensor-Token`):\n", style=self._pal.ink_muted)
                    tok_body.append(str(res["sensor_token"]), style=f"bold {self._pal.ink}")
                self.push_screen(DetailModal("Kubernetes Cluster Connected", str(t.get("name") or ""), tok_body))
            elif res.get("sensor_token"):
                tok_body = Text()
                tok_body.append("One-time X-Warden-Sensor-Token:\n\n", style=self._pal.ink)
                tok_body.append(str(res["sensor_token"]), style=f"bold {self._pal.emerald}")
                self.push_screen(DetailModal("Sensor Connected", str(t.get("name") or ""), tok_body))
            self._set_toast(f"✓ Connected infra target {t.get('name', payload.get('name', ''))}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Connect infra failed: {exc}", error=True)

    async def _do_discover_cloud(self, provider: str, payload: dict[str, Any]) -> None:
        prov = (provider or "upcloud").strip().lower()
        try:
            res = await asyncio.to_thread(
                self.api.request, "POST", f"/v1/infra/discover/{prov}", json_body=payload
            )
            lbs = res.get("discovered_load_balancers") or []
            dbs = res.get("discovered_databases") or []
            clusters = res.get("discovered_k8s_clusters") or []
            warnings = res.get("warnings") or []
            body = Text()
            body.append(
                f"Connected {len(lbs)} Load Balancer(s) and {len(dbs)} Managed Database(s) on {prov.upper()}.\n",
                style=f"bold {self._pal.emerald}",
            )
            for lb in lbs:
                body.append(f"  • LB: {lb.get('name', '-')} ({lb.get('region') or lb.get('location') or lb.get('zone') or '-'}) — {lb.get('id') or lb.get('uuid') or '-'}\n", style=self._pal.ink)
            for db in dbs:
                body.append(f"  • DB: {db.get('name', '-')} ({db.get('region') or db.get('location') or db.get('zone') or '-'}) — {db.get('id') or db.get('uuid') or '-'}\n", style=self._pal.ink)
            if clusters:
                body.append(f"\nFound {len(clusters)} Kubernetes cluster(s):\n", style=f"bold {self._pal.ink}")
                for cl in clusters:
                    cl_name = str(cl.get("name") or "my-cluster")
                    body.append(f"  • {cl_name} ({cl.get('region') or cl.get('location') or cl.get('zone') or '-'})\n", style=self._pal.ink)
                first_cl = str(clusters[0].get("name") or "my-cluster")
                body.append(
                    f"\nAttach K8s posture + eBPF agent in 1 command:\n  warden infra connect-k8s {first_cl} --yaml | kubectl apply -f -\n",
                    style=f"bold {self._pal.emerald}",
                )
            for w in warnings:
                body.append(f"\nNote: {w}\n", style=self._pal.ink_muted)
            self.push_screen(DetailModal(f"{prov.upper()} Auto-Discovery Complete", "Read-only credentials encrypted", body))
            self._set_toast(f"✓ {prov.upper()} discovery: {len(lbs)} LB(s), {len(dbs)} DB(s), {len(clusters)} K8s cluster(s)")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ {prov.upper()} discovery failed: {exc}", error=True)

    def action_remove_repo_selected(self) -> None:
        if self._active_tab == "infra":
            target = self._selected_record()
            if not target or not target.get("id"):
                self._set_toast("Select an infrastructure target to remove.", error=True)
                return
            tid = str(target["id"])
            tname = str(target.get("name") or target.get("target_key") or tid)

            def _after_remove_infra(confirmed: bool | None) -> None:
                if not confirmed:
                    return
                self._set_toast(f"Removing {tname}…")
                self.run_worker(self._do_remove_infra(tid, tname))

            self.push_screen(RemoveInfraModal(target), _after_remove_infra)
            return

        if self._active_tab != "repos":
            return
        repo = self._selected_record()
        if not repo or not repo.get("id"):
            self._set_toast("Select a repository to remove.", error=True)
            return
        role = str(self._session.get("role") or "").lower()
        if role and role not in {"owner", "admin"}:
            self._set_toast("Only workspace owners and admins can remove repositories.", error=True)
            return
        repo_id = str(repo["id"])
        slug = str(repo.get("github_slug") or repo_id)

        def _after_confirm(confirmed: bool | None) -> None:
            if not confirmed:
                return
            self._set_toast(f"Removing {slug}…")
            self.run_worker(self._do_remove_repo(repo_id, slug))

        self.push_screen(RemoveRepoModal(repo, quota=self._repo_quota), _after_confirm)

    async def _do_remove_infra(self, target_id: str, tname: str) -> None:
        try:
            await asyncio.to_thread(self.api.request, "DELETE", f"/v1/infra/targets/{target_id}")
            self._set_toast(f"✓ Removed infra target {tname}")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Remove failed for {tname}: {exc}", error=True)

    async def _do_remove_repo(self, repo_id: str, slug: str) -> None:
        try:
            await asyncio.to_thread(self.api.request, "DELETE", f"/v1/repos/{repo_id}")
            self._set_toast(f"✓ Removed {slug} (opted out of auto-sync)")
            self.action_refresh()
        except Exception as exc:
            self._set_toast(f"✗ Remove failed for {slug}: {exc}", error=True)
