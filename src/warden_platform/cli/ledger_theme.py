"""Shared `B · Ledger` (Mineral Editorial v2.0) design tokens and Rich formatters.

Provides one consistent visual language across both the thin `warden` CLI commands
and the full-screen `warden tui` Textual console, aligned with the Ledger reference
design (`#FAF9F6` mineral paper, `#FFFFFF` bordered panels, `#131715` obsidian bar,
`#1E6B52` emerald, `#B55239` clay, `#856220` ochre).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from rich import box
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def strip_terminal_escapes(value: str | None) -> str:
    """Remove ANSI/OSC terminal escape sequences and dangerous control chars from untrusted text."""
    if not value:
        return ""
    cleaned = _ANSI_OSC_RE.sub("", str(value))
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = cleaned.replace("\x1b", "")
    cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    return cleaned


def sanitize_terminal_text(value: str | None) -> str:
    """Strip terminal escape sequences AND escape Rich markup brackets on untrusted remote text."""
    return rich_escape(strip_terminal_escapes(value))

# Mineral Editorial v2.0 — B · Ledger palette
CANVAS = "#FAF9F6"
SURFACE = "#FFFFFF"
SUBTLE = "#F2F1EC"
LINE = "#E3E1D9"
BORDER = "#CECBC0"

OBSIDIAN = "#131715"
INK = "#131715"
INK_MUTED = "#5B635E"
INK_FAINT = "#7C847F"
INV_TEXT = "#F1F2EE"
INV_MUTED = "#9EA8A2"

EMERALD = "#1E6B52"
EMERALD_SOFT = "#EBF3EE"
EMERALD_DARK = "#5EB88E"

CLAY = "#B55239"
CLAY_SOFT = "#F9ECE8"

OCHRE = "#856220"
OCHRE_SOFT = "#F7F1E3"
OCHRE_DARK = "#D9A441"

# Mineral Editorial v2.0 — Dark Mode palette (matches web callbacks.py)
DARK_CANVAS = "#101312"
DARK_SURFACE = "#151917"
DARK_SUBTLE = "#1B201E"
DARK_LINE = "#252D29"
DARK_BORDER = "#34403A"
DARK_TOPBAR = "#0A0D0C"
DARK_TOPBAR_HOVER = "#1C2420"
DARK_INK = "#F1F2EE"
DARK_INK_MUTED = "#9EA8A2"
DARK_INK_FAINT = "#78847E"
DARK_EMERALD_SOFT = "#182620"
DARK_CLAY = "#D87B62"
DARK_CLAY_SOFT = "#2A1D19"
DARK_CURSOR_BG = "#24382F"


@dataclass(frozen=True, slots=True)
class LedgerPalette:
    dark: bool
    canvas: str
    surface: str
    subtle: str
    line: str
    border: str
    topbar: str
    topbar_hover: str
    topbar_ink: str
    topbar_muted: str
    ink: str
    ink_muted: str
    ink_faint: str
    emerald: str
    emerald_soft: str
    emerald_hover: str
    clay: str
    clay_soft: str
    ochre: str
    cursor_bg: str
    cursor_fg: str
    btn_inv_bg: str
    btn_inv_fg: str

    def css_variables(self) -> dict[str, str]:
        return {
            "ledger-canvas": self.canvas,
            "ledger-surface": self.surface,
            "ledger-subtle": self.subtle,
            "ledger-line": self.line,
            "ledger-border": self.border,
            "ledger-topbar": self.topbar,
            "ledger-topbar-hover": self.topbar_hover,
            "ledger-topbar-ink": self.topbar_ink,
            "ledger-topbar-muted": self.topbar_muted,
            "ledger-ink": self.ink,
            "ledger-ink-muted": self.ink_muted,
            "ledger-ink-faint": self.ink_faint,
            "ledger-emerald": self.emerald,
            "ledger-emerald-soft": self.emerald_soft,
            "ledger-emerald-hover": self.emerald_hover,
            "ledger-clay": self.clay,
            "ledger-clay-soft": self.clay_soft,
            "ledger-ochre": self.ochre,
            "ledger-cursor-bg": self.cursor_bg,
            "ledger-cursor-fg": self.cursor_fg,
            "ledger-btn-inv-bg": self.btn_inv_bg,
            "ledger-btn-inv-fg": self.btn_inv_fg,
        }


LIGHT_PALETTE = LedgerPalette(
    dark=False,
    canvas=CANVAS,
    surface=SURFACE,
    subtle=SUBTLE,
    line=LINE,
    border=BORDER,
    topbar=OBSIDIAN,
    topbar_hover="#232A26",
    topbar_ink=INV_TEXT,
    topbar_muted=INV_MUTED,
    ink=INK,
    ink_muted=INK_MUTED,
    ink_faint=INK_FAINT,
    emerald=EMERALD,
    emerald_soft=EMERALD_SOFT,
    emerald_hover="#175440",
    clay=CLAY,
    clay_soft=CLAY_SOFT,
    ochre=OCHRE,
    cursor_bg=OBSIDIAN,
    cursor_fg=INV_TEXT,
    btn_inv_bg=OBSIDIAN,
    btn_inv_fg=INV_TEXT,
)

DARK_PALETTE = LedgerPalette(
    dark=True,
    canvas=DARK_CANVAS,
    surface=DARK_SURFACE,
    subtle=DARK_SUBTLE,
    line=DARK_LINE,
    border=DARK_BORDER,
    topbar=DARK_TOPBAR,
    topbar_hover=DARK_TOPBAR_HOVER,
    topbar_ink=DARK_INK,
    topbar_muted=DARK_INK_MUTED,
    ink=DARK_INK,
    ink_muted=DARK_INK_MUTED,
    ink_faint=DARK_INK_FAINT,
    emerald=EMERALD_DARK,
    emerald_soft=DARK_EMERALD_SOFT,
    emerald_hover="#74C9A1",
    clay=DARK_CLAY,
    clay_soft=DARK_CLAY_SOFT,
    ochre=OCHRE_DARK,
    cursor_bg=DARK_CURSOR_BG,
    cursor_fg=DARK_INK,
    btn_inv_bg=EMERALD_DARK,
    btn_inv_fg=DARK_CANVAS,
)


def get_palette(dark: bool = False) -> LedgerPalette:
    return DARK_PALETTE if dark else LIGHT_PALETTE

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_JOB_STAGE_LABELS = {
    "CVE_TRIAGE": "CVE triage",
    "REMEDIATION": "Remediation",
    "INCIDENT_TRIAGE": "Infra triage",
    "INCIDENT_REMEDIATION": "Incident fix",
    "INFRA_PROBE": "Infra probe",
    "REPO_SNAPSHOT": "Snapshot",
    "TIER1_AUDIT": "Tier-1 audit",
    "CODE_AUDIT": "Code audit",
    "BASELINE_CHECK": "Baseline",
    "ROLLOUT_PR": "Auto-PR",
    "CORPUS_EMIT": "Corpus",
    "PR_SUPPLY_CHAIN_GUARD": "Supply-chain guard",
}

_TRACK_LABELS = {
    "cve_reactive": "CVE",
    "tier1_gitleaks": "Secrets",
    "tier1_zizmor": "Actions",
    "tier1_trivy": "IaC",
    "tier1_checkov": "IaC",
    "tier1_sast": "SAST",
    "tier1_semgrep": "SAST",
    "code_audit": "Code audit",
    "infra_drift": "Infra drift",
    "runtime_incident": "Runtime",
}

_INFRA_KIND_LABELS = {
    "k8s_cluster": "K8s",
    "k8s_canary": "Canary",
    "upcloud_lb": "UpCloud LB",
    "upcloud_pg": "UpCloud PG",
    "pg_posture": "PG Agent",
    "aws_lb": "AWS LB",
    "aws_rds": "AWS RDS",
    "gcp_lb": "GCP LB",
    "gcp_sql": "GCP SQL",
    "azure_lb": "Azure LB",
    "azure_pg": "Azure PG",
    "github_app": "GitHub App",
    "app_telemetry": "Telemetry",
    "ebpf_sensor": "eBPF",
}


def format_infra_kind(kind: str | None) -> str:
    key = (kind or "").strip().lower()
    return _INFRA_KIND_LABELS.get(key, key or "-")


def format_shield_status(status: str | None, *, on_dark: bool = False) -> Text:
    st = (status or "PENDING").strip().upper()
    ok_color = EMERALD_DARK if on_dark else EMERALD
    warn_color = OCHRE_DARK if on_dark else OCHRE
    muted = INV_MUTED if on_dark else INK_MUTED
    if st in {"HEALTHY", "OK"}:
        return Text("● Healthy", style=f"bold {ok_color}")
    if st == "DRIFT":
        return Text("▲ Drift", style=f"bold {warn_color}")
    if st == "BREACH":
        return Text("■ Breach", style=f"bold {CLAY}")
    if st == "CONTAINED":
        return Text("■ Contained", style=f"bold {CLAY}")
    if st == "ERROR":
        return Text("✗ Error", style=f"bold {CLAY}")
    return Text("○ Pending", style=muted)


def format_incident_kind(kind: str | None) -> Text:
    k = (kind or "").strip().lower()
    if k == "ebpf_runtime":
        return Text(" eBPF ", style=f"bold #FFFFFF on {CLAY}")
    if k == "canary":
        return Text(" CANARY ", style=f"bold #FFFFFF on {CLAY}")
    if k == "app_anomaly":
        return Text(" LIVE ", style=f"bold #FFFFFF on {CLAY}")
    if k == "drift":
        return Text(" DRIFT ", style=f"bold #FFFFFF on {OCHRE}")
    return Text(" INCIDENT ", style=f"bold #FFFFFF on {OCHRE}")


def format_incident_scope(scope: str | None, *, on_dark: bool = False) -> Text:
    s = (scope or "").strip().lower()
    muted = INV_MUTED if on_dark else INK_MUTED
    if s == "customer_product":
        return Text("PRODUCT", style=f"bold {CLAY}")
    if s == "customer_infra":
        return Text("INFRA", style=f"bold {OCHRE_DARK if on_dark else OCHRE}")
    if s == "warden_control_plane":
        return Text("WARDEN CP", style=muted)
    return Text("-", style=muted)


def format_incident_state(status: str | None, *, on_dark: bool = False) -> Text:
    st = (status or "ACTIVE").strip().upper()
    ok_color = EMERALD_DARK if on_dark else EMERALD
    muted = INV_MUTED if on_dark else INK_MUTED
    if st == "CONTAINED":
        return Text("■ Contained", style=f"bold {CLAY}")
    if st == "ACTIVE":
        return Text("■ Active", style=f"bold {CLAY}")
    if st == "RESOLVED":
        return Text("✓ Resolved", style=ok_color)
    if st == "DISMISSED":
        return Text("— Dismissed", style=muted)
    return Text(st, style=muted)


_ROOT_CAUSE_LABELS = {
    "IAC_DEFECT": "IaC defect",
    "LIVE_DRIFT_ONLY": "Live drift",
    "ACTIVE_INTRUSION": "Intrusion",
    "BENIGN_OPERATIONAL": "Benign ops",
    "PLATFORM_CONTROL_PLANE": "Control plane",
    "NEEDS_INVESTIGATION": "Investigate",
}


def format_root_cause_class(root_cause: str | None, *, on_dark: bool = False) -> Text:
    rc = (root_cause or "").strip().upper()
    warn_color = OCHRE_DARK if on_dark else OCHRE
    muted = INV_MUTED if on_dark else INK_MUTED
    label = _ROOT_CAUSE_LABELS.get(rc, rc.replace("_", " ").title() if rc else "—")
    if rc == "ACTIVE_INTRUSION":
        return Text(f"■ {label}", style=f"bold {CLAY}")
    if rc == "PLATFORM_CONTROL_PLANE":
        return Text(f"■ {label}", style=f"bold {CLAY}")
    if rc == "IAC_DEFECT":
        return Text(f"● {label}", style=f"bold {warn_color}")
    if rc == "LIVE_DRIFT_ONLY":
        return Text(f"▲ {label}", style=f"bold {warn_color}")
    if rc == "BENIGN_OPERATIONAL":
        return Text(f"○ {label}", style=muted)
    if rc == "NEEDS_INVESTIGATION":
        return Text(f"● {label}", style=warn_color)
    return Text(label, style=muted)


def format_incident_triage_status(
    triage_status: str | None,
    root_cause: str | None = None,
    *,
    on_dark: bool = False,
) -> Text:
    st = (triage_status or "PENDING").strip().upper()
    warn_color = OCHRE_DARK if on_dark else OCHRE
    muted = INV_MUTED if on_dark else INK_MUTED
    if st == "TRIAGED" and root_cause:
        return format_root_cause_class(root_cause, on_dark=on_dark)
    if st == "RUNNING":
        return Text("● Triaging…", style=f"bold {warn_color}")
    if st == "TRIAGED":
        return Text("✓ Triaged", style=EMERALD_DARK if on_dark else EMERALD)
    if st == "FAILED":
        return Text("✗ Triage err", style=f"bold {CLAY}")
    return Text("○ Untriaged", style=muted)


def format_job_stage(job_type: str) -> str:
    key = (job_type or "").strip().upper()
    return _JOB_STAGE_LABELS.get(key, key.replace("_", " ").title() if key else "-")


def format_track_label(source_track: str) -> str:
    key = (source_track or "").strip().lower()
    return _TRACK_LABELS.get(key, source_track or "-")


def format_severity_chip(severity: str | None, *, on_dark: bool = False) -> Text:
    sev = (severity or "").strip().upper()
    if sev == "CRITICAL":
        return Text(" CRITICAL ", style=f"bold #FFFFFF on {CLAY}")
    if sev == "HIGH":
        return Text("   HIGH   ", style=f"bold #FFFFFF on {OCHRE}")
    if sev == "MEDIUM":
        if on_dark:
            return Text("  MEDIUM  ", style=f"bold {DARK_INK} on {DARK_BORDER}")
        return Text("  MEDIUM  ", style=f"bold {INK} on {BORDER}")
    if sev == "LOW":
        return Text("   LOW    ", style=INV_MUTED if on_dark else INK_MUTED)
    return Text("    —     ", style=INV_MUTED if on_dark else INK_FAINT)


def format_severity_compact(severity: str | None) -> Text:
    sev = (severity or "").strip().upper()
    if sev == "CRITICAL":
        return Text(" CRITICAL ", style=f"bold #FFFFFF on {CLAY}")
    if sev == "HIGH":
        return Text(" HIGH ", style=f"bold #FFFFFF on {OCHRE}")
    if sev == "MEDIUM":
        return Text(" MEDIUM ", style=f"bold {INK} on {BORDER}")
    if sev == "LOW":
        return Text(" LOW ", style=INK_MUTED)
    return Text("-", style=INK_FAINT)


def format_advisory_source(
    source: str | None,
    *,
    kev_listed: bool = False,
    is_malware: bool = False,
    on_dark: bool = False,
) -> Text:
    """Render advisory feed source badge with inline MALWARE / CISA KEV callouts."""
    src = (source or "").strip().lower()
    t = Text()
    if is_malware or src == "ghsa_malware":
        t.append(" MALWARE ", style=f"bold #FFFFFF on {CLAY}")
    elif src == "warden_supply_chain":
        t.append(" SUPPLY-CHAIN ", style=f"bold #FFFFFF on {OCHRE}")
    elif src == "ghsa":
        t.append("GHSA", style=DARK_INK if on_dark else INK)
    elif src == "osv":
        t.append("OSV", style=DARK_INK if on_dark else INK)
    else:
        t.append((source or "-").upper(), style=INV_MUTED if on_dark else INK_MUTED)
    if kev_listed:
        t.append(" ")
        t.append(" KEV ", style=f"bold #FFFFFF on {CLAY}")
    return t


def format_threat_flags(*, kev_listed: bool = False, is_malware: bool = False) -> Text:
    """Render inline emergency threat flags for detail cards and triage rows."""
    t = Text()
    if is_malware:
        t.append(" MALWARE ", style=f"bold #FFFFFF on {CLAY}")
    if kev_listed:
        if len(t) > 0:
            t.append(" ")
        t.append(" CISA KEV ", style=f"bold #FFFFFF on {CLAY}")
    return t


def format_fix_progress(
    validation_status: str | None,
    *,
    has_fix: bool = True,
    on_dark: bool = False,
) -> Text:
    """Render the 4-dot Ledger verification meter (`●●●● Tested` .. `○○○○ Pending`)."""
    muted = INV_MUTED if on_dark else INK_MUTED
    faint = INV_MUTED if on_dark else BORDER
    ok_color = EMERALD_DARK if on_dark else EMERALD
    if not has_fix or not validation_status:
        return Text("No auto-fix", style=muted)

    st = validation_status.strip().upper()
    if st == "STATIC_VERIFIED":
        t = Text()
        t.append("●●●", style=ok_color)
        t.append(" Static verified", style=ok_color)
        return t
    stages = {
        "TESTS_PASSED": (4, "Tested"),
        "BUILD_PASSED": (3, "Built"),
        "LOCKFILE_VERIFIED": (2, "Lockfile"),
        "DIFF_APPLIES": (1, "Applies"),
        "PENDING": (0, "Manual check"),
    }
    if st == "FAILED":
        return Text("✗ Failed", style=f"bold {CLAY}")
    if st in stages:
        filled, label = stages[st]
        t = Text()
        if filled:
            t.append("●" * filled, style=ok_color)
        if filled < 4:
            t.append("○" * (4 - filled), style=faint)
        t.append(f" {label}", style=ok_color if filled == 4 else muted)
        return t
    return Text(st, style=muted)


def format_fix_checklist(validation_status: str | None, *, dark: bool = False) -> Text:
    """Render the horizontal check bar shown inside the Verified Fix pane."""
    pal = get_palette(dark)
    st = (validation_status or "PENDING").strip().upper()
    out = Text()
    if st == "FAILED":
        out.append("✗ Verification failed", style=f"bold {pal.clay}")
        return out
    if st == "STATIC_VERIFIED":
        for idx, label in enumerate(("Diff applies", "Syntax/Schema", "Scanner re-scan clean")):
            if idx > 0:
                out.append("  ")
            out.append("✓ ", style=f"bold {pal.emerald}")
            out.append(label, style=pal.ink)
        return out
    rank_map = {
        "PENDING": 0,
        "DIFF_APPLIES": 1,
        "LOCKFILE_VERIFIED": 2,
        "BUILD_PASSED": 3,
        "TESTS_PASSED": 4,
    }
    checks = [
        (1, "Diff applies"),
        (2, "Lockfile"),
        (3, "Build"),
        (4, "Tests passed"),
    ]
    rank = rank_map.get(st, 0)
    for idx, (req, label) in enumerate(checks):
        if idx > 0:
            out.append("  ")
        if rank >= req:
            out.append("✓ ", style=f"bold {pal.emerald}")
            out.append(label, style=pal.ink)
        else:
            out.append("○ ", style=pal.ink_faint)
            out.append(label, style=pal.ink_muted)
    if st == "PENDING":
        out.append("  (manual verification required)", style=f"bold {pal.ochre}")
    elif st == "LOCKFILE_VERIFIED":
        out.append("  (verify build in repo CI)", style=pal.ink_muted)
    return out


def format_review_status(review_status: str | None, *, on_dark: bool = False) -> Text:
    st = (review_status or "UNREVIEWED").strip().upper()
    if st == "APPROVED":
        return Text("● Approved", style=EMERALD_DARK if on_dark else EMERALD)
    if st in {"REJECTED", "FALSE_POSITIVE"}:
        label = "✗ Rejected" if st == "REJECTED" else "✗ False positive"
        return Text(label, style=CLAY)
    if st == "NEEDS_CHANGES":
        return Text("● Needs changes", style=OCHRE_DARK if on_dark else OCHRE)
    return Text("○ Unreviewed", style=OCHRE_DARK if on_dark else OCHRE)


def format_triage_state(
    status: str | None,
    verdict: str | None = None,
    *,
    in_pipeline: bool = True,
    has_fix: bool = False,
    on_dark: bool = False,
) -> Text:
    """Render status + Stage-1 verdict badge for an item entering or exiting triage."""
    st = (status or "").strip().upper()
    vd = (verdict or "").strip().upper()
    ok_color = EMERALD_DARK if on_dark else EMERALD
    warn_color = OCHRE_DARK if on_dark else OCHRE
    muted = INV_MUTED if on_dark else INK_MUTED

    if st == "RUNNING":
        return Text("● Running", style=f"bold {warn_color}")
    if st == "QUEUED":
        return Text("○ Queued", style=muted)
    if st == "FAILED":
        return Text("✗ Failed", style=f"bold {CLAY}")
    if st == "DEAD_LETTER":
        return Text("✗ Dead letter", style=f"bold {CLAY}")
    if st == "OPEN":
        if has_fix:
            return Text("● Fix ready", style=f"bold {ok_color}")
        if not in_pipeline:
            return Text("○ Manual", style=muted)
        return Text("● Open", style=f"bold {warn_color}")
    if st == "COMPLETED":
        if vd == "AFFECTED":
            return Text(" AFFECTED ", style=f"bold #FFFFFF on {CLAY}")
        if vd == "NOT_AFFECTED":
            return Text("✓ Not affected", style=ok_color)
        return Text("✓ Completed", style=ok_color)
    return Text(st or "-", style=muted)


def classify_triage_pipeline(
    item: dict[str, Any], *, has_fix: bool = False
) -> tuple[bool, str, str]:
    """Classify whether a Triage row is inside the remediation pipeline or manual-only.

    Returns `(in_pipeline, short_column_label, detail_explanation)`.
    """
    kind = str(item.get("_kind") or "job")
    st = str(item.get("status") or "").strip().upper()
    vd = str(item.get("triage_verdict") or "").strip().upper()
    jt = str(item.get("job_type") or "").strip().upper()
    track = str(item.get("source_track") or "").strip().lower()
    rule = str(item.get("rule_id") or item.get("advisory_id") or "").strip()
    sev = str(item.get("severity") or "").strip().upper()

    if kind == "job":
        if jt in {"CVE_TRIAGE", "REMEDIATION", "INCIDENT_TRIAGE", "INCIDENT_REMEDIATION"}:
            if st == "RUNNING":
                return (
                    True,
                    "● In pipeline",
                    "In remediation pipeline: active on EU worker (Stage-1 triage / Stage-2 patch verification).",
                )
            if st == "QUEUED":
                return (
                    True,
                    "○ Queued",
                    "In remediation pipeline: queued for automated triage and patch generation.",
                )
            if st in {"FAILED", "DEAD_LETTER"}:
                return (
                    True,
                    "✗ Pipeline err",
                    "In remediation pipeline: worker reported an error (see details below).",
                )
            if has_fix:
                return (
                    True,
                    "✓ Fix ready",
                    "Completed remediation pipeline: verified fix available in 5 Fixes.",
                )
            if vd == "AFFECTED":
                return (
                    True,
                    "● Affected",
                    "Confirmed affected in Stage-1 triage; routed through remediation pipeline.",
                )
            if vd == "NOT_AFFECTED":
                return (
                    False,
                    "— Dismissed",
                    "Exited pipeline: dismissed as not affected during Stage-1 codebase triage.",
                )
            return (False, "— Completed", "Triage job completed.")
        if jt == "ROLLOUT_PR":
            return (True, "● Auto-PR", "Auto-PR pipeline: opening verified Pull Request.")
        return (False, "— Scan job", "Background repository scan / baseline check.")

    # Standalone open finding not linked to any remediation job
    if has_fix:
        return (
            True,
            "✓ Fix ready",
            "In remediation pipeline: verified fix available in 5 Fixes.",
        )
    if track == "tier1_gitleaks":
        return (
            False,
            "Manual (secret)",
            "Not in remediation pipeline: hardcoded secrets are never sent to an LLM. Rotate the credential and remove it from git history.",
        )
    if rule in {"unpinned-uses", "gha-unpinned-action"}:
        return (
            False,
            "Manual (SHA pin)",
            "Not in remediation pipeline: pinning GitHub Actions to 40-char commit SHAs requires online GitHub verification.",
        )
    if track == "tier1_sast" and sev not in {"CRITICAL", "HIGH"}:
        return (
            False,
            "Manual (med SAST)",
            "Not in remediation pipeline: only CRITICAL and HIGH SAST findings auto-queue for remediation.",
        )
    if track == "code_audit" and sev not in {"CRITICAL", "HIGH"}:
        return (
            False,
            "Manual (med audit)",
            "Not in remediation pipeline: only CRITICAL and HIGH code audit findings auto-queue for remediation.",
        )
    return (
        False,
        "Not in pipeline",
        "Not currently queued in the remediation pipeline (per-scan cap reached or manual review item).",
    )


def format_stack_match(matched_count: int, *, on_dark: bool = False) -> Text:
    """Render whether a global advisory matches any connected repository in the workspace."""
    muted = INV_MUTED if on_dark else INK_MUTED
    if matched_count > 0:
        noun = "repo" if matched_count == 1 else "repos"
        return Text(f" Affects {matched_count} {noun} ", style=f"bold #FFFFFF on {CLAY}")
    return Text("○ Not in stack", style=muted)


def render_unified_diff(
    diff_text: str | None,
    *,
    max_lines: int | None = 16,
    light_surface: bool = True,
    dark_tui: bool = False,
) -> Text:
    """Syntax-highlight a unified diff using Mineral Editorial clay/emerald tints."""
    pal = get_palette(dark_tui)
    text = Text()
    if not diff_text or not diff_text.strip():
        text.append("No patch diff available yet.", style=pal.ink_muted)
        return text

    lines = strip_terminal_escapes(diff_text).splitlines()
    shown = lines if max_lines is None else lines[:max_lines]
    for i, line in enumerate(shown):
        if i > 0:
            text.append("\n")
        if line.startswith(("+++", "---", "@@")):
            text.append(line, style=pal.ink_muted)
        elif line.startswith("+"):
            if dark_tui:
                style = f"{DARK_PALETTE.emerald} on {DARK_PALETTE.emerald_soft}"
            elif light_surface:
                style = f"{EMERALD} on {EMERALD_SOFT}"
            else:
                style = EMERALD_DARK
            text.append(line, style=style)
        elif line.startswith("-"):
            if dark_tui:
                style = f"{DARK_PALETTE.clay} on {DARK_PALETTE.clay_soft}"
            elif light_surface:
                style = f"{CLAY} on {CLAY_SOFT}"
            else:
                style = CLAY
            text.append(line, style=style)
        else:
            text.append(line, style=pal.ink if (light_surface or dark_tui) else "")

    if max_lines is not None and len(lines) > max_lines:
        extra = len(lines) - max_lines
        text.append(f"\n… +{extra} more lines (F3 for full diff)", style=pal.ink_muted)
    return text


def relative_time(iso_ts: str | None) -> str:
    """Format an ISO-8601 timestamp into a crisp Ledger age string (`4m ago`, `2h ago`)."""
    if not iso_ts:
        return "-"
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = max(0, int((datetime.now(UTC) - dt).total_seconds()))
    except ValueError:
        return str(iso_ts)[:19]
    if delta < 45:
        return "just now"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        return f"{delta // 3600}h ago"
    return f"{delta // 86400}d ago"


def format_triage_target(item: dict[str, Any]) -> str:
    """Build a concise human-readable target summary for a triage pipeline item."""
    adv = str(item.get("advisory_id") or "").strip()
    pkg = str(item.get("package_name") or "").strip()
    ver = str(item.get("installed_version") or "").strip()
    title = str(item.get("title") or "").strip()
    manifest = str(item.get("manifest_path") or "").strip()
    trigger = str(item.get("trigger") or "").strip()

    if adv and pkg:
        ver_part = f"@{ver}" if ver else ""
        return f"{adv} · {pkg}{ver_part}"
    if adv:
        return f"{adv} · {title}" if title else adv
    if pkg:
        ver_part = f"@{ver}" if ver else ""
        return f"{pkg}{ver_part}"
    if title:
        return title
    if manifest:
        return manifest
    if trigger:
        return trigger.replace("_", " ")
    sha = str(item.get("commit_sha") or "").strip()
    if sha:
        return f"commit {sha[:10]}"
    return format_job_stage(str(item.get("job_type") or ""))


def ledger_table(
    title: str,
    *,
    caption: str | None = None,
) -> Table:
    """Create a Rich Table styled consistently with the B · Ledger editorial system."""
    return Table(
        title=f"■ {title}",
        title_justify="left",
        title_style="bold",
        caption=caption,
        caption_justify="left",
        caption_style=INK_MUTED,
        box=box.SQUARE,
        border_style=BORDER,
        header_style=f"bold {INK_MUTED}",
        padding=(0, 1),
        show_edge=True,
    )


def ledger_panel(
    body: Any,
    *,
    title: str,
    subtitle: str | None = None,
    border_style: str = BORDER,
) -> Panel:
    """Create a Rich Panel styled consistently with the B · Ledger card chrome."""
    return Panel(
        body,
        title=f"[bold]■ {title}[/bold]",
        title_align="left",
        subtitle=f"[{INK_MUTED}]{subtitle}[/{INK_MUTED}]" if subtitle else None,
        subtitle_align="right",
        box=box.SQUARE,
        border_style=border_style,
        padding=(0, 1),
    )
