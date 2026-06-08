"""
gui/report_panel.py
Enhanced report display panel.

Tabs:
  1. Overview  — risk score, verdict, OS profile, AI summary, summary stats
  2. Findings  — severity-filtered, searchable findings list (original UX preserved)
  3. IOCs      — enriched indicators table
  4. MITRE     — ATT&CK tactic/technique matrix
  5. Timeline  — incident timeline
  6. Export    — save TXT / JSON / HTML / PDF

All data is populated from the enhanced Report dataclass.
The GUI layout and dark-theme styling are unchanged from v1.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import customtkinter as ctk
from tkinter import filedialog, messagebox

from hunting.models import Finding, IOC, IOCType, Report, ThreatVerdict

log = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ef4444",
    "MEDIUM":   "#f59e0b",
    "LOW":      "#22c55e",
    "INFO":     "#94a3b8",
}

VERDICT_COLORS = {
    "BENIGN":          "#22c55e",
    "SUSPICIOUS":      "#f59e0b",
    "MALICIOUS":       "#ef4444",
    "CRITICAL_THREAT": "#dc2626",
}

REPORTS_DIR = Path("reports")


class ReportPanel(ctk.CTkFrame):
    """
    Right-side panel with tabbed report display for the selected VM.
    """

    def __init__(self, parent, **kwargs):
        super().__init__(parent, fg_color="#111827", corner_radius=0, **kwargs)
        self._report: Optional[Report] = None
        self._active_severity_filter: Optional[str] = None
        self._search_text: str = ""
        self._build()

    # ─────────────────────────────────────────────────────────────────────
    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        # ── Header ────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="#0f172a", corner_radius=0)
        hdr.grid(row=0, column=0, sticky="ew")
        hdr.columnconfigure(0, weight=1)

        self.title_label = ctk.CTkLabel(
            hdr, text="SELECT A VM TO VIEW REPORT",
            font=ctk.CTkFont(family="Courier New", size=13, weight="bold"),
            text_color="#475569", anchor="w",
        )
        self.title_label.grid(row=0, column=0, sticky="w", padx=16, pady=10)

        self.verdict_label = ctk.CTkLabel(
            hdr, text="",
            font=ctk.CTkFont(family="Courier New", size=10, weight="bold"),
            text_color="#475569", anchor="e",
        )
        self.verdict_label.grid(row=0, column=1, sticky="e", padx=16, pady=10)

        # ── Tab view ──────────────────────────────────────────────────
        self.tabs = ctk.CTkTabview(
            self,
            fg_color="#111827",
            segmented_button_fg_color="#0f172a",
            segmented_button_selected_color="#1d4ed8",
            segmented_button_unselected_color="#0f172a",
            segmented_button_selected_hover_color="#2563eb",
            text_color="#94a3b8",
            text_color_disabled="#374151",
        )
        self.tabs.grid(row=1, column=0, sticky="nsew", padx=0, pady=0)

        for tab_name in ("Overview", "Findings", "IOCs", "MITRE", "Timeline", "Export"):
            self.tabs.add(tab_name)
            self.tabs.tab(tab_name).columnconfigure(0, weight=1)
            self.tabs.tab(tab_name).rowconfigure(0, weight=1)

        self._build_overview_tab()
        self._build_findings_tab()
        self._build_iocs_tab()
        self._build_mitre_tab()
        self._build_timeline_tab()
        self._build_export_tab()

        # ── Summary bar ───────────────────────────────────────────────
        self.summary_bar = ctk.CTkFrame(self, fg_color="#0f172a", height=36, corner_radius=0)
        self.summary_bar.grid(row=2, column=0, sticky="ew")
        self.summary_bar.pack_propagate(False)

        self.summary_label = ctk.CTkLabel(
            self.summary_bar, text="No report loaded",
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color="#475569",
        )
        self.summary_label.pack(side="left", padx=16)

        self.risk_label = ctk.CTkLabel(
            self.summary_bar, text="",
            font=ctk.CTkFont(family="Courier New", size=10, weight="bold"),
            text_color="#3b82f6",
        )
        self.risk_label.pack(side="right", padx=16)

    # ─────────────────────────────────────────────────────────────────────
    # Tab builders
    # ─────────────────────────────────────────────────────────────────────

    def _build_overview_tab(self) -> None:
        tab = self.tabs.tab("Overview")
        tab.rowconfigure(0, weight=1)

        self.overview_scroll = ctk.CTkScrollableFrame(tab, fg_color="#111827")
        self.overview_scroll.grid(row=0, column=0, sticky="nsew")
        self.overview_scroll.columnconfigure(0, weight=1)

    def _build_findings_tab(self) -> None:
        tab = self.tabs.tab("Findings")
        tab.rowconfigure(1, weight=1)

        # Toolbar
        toolbar = ctk.CTkFrame(tab, fg_color="#1e2530", corner_radius=0)
        toolbar.grid(row=0, column=0, sticky="ew")

        self.search_var = ctk.StringVar()
        self.search_var.trace_add("write", self._on_search_change)
        ctk.CTkEntry(
            toolbar, placeholder_text="🔍 Search findings…",
            textvariable=self.search_var, width=180, height=30,
            font=ctk.CTkFont(size=11), fg_color="#0f172a", border_color="#374151",
        ).pack(side="left", padx=(12, 8), pady=8)

        self._sev_btns: dict[str, ctk.CTkButton] = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ALL"):
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            btn = ctk.CTkButton(
                toolbar, text=sev[:4], width=50, height=28,
                font=ctk.CTkFont(size=9, weight="bold"),
                fg_color="#1e2530", hover_color="#374151",
                text_color=color, border_color=color, border_width=1,
                command=lambda s=sev: self._filter_severity(s),
            )
            btn.pack(side="left", padx=2, pady=8)
            self._sev_btns[sev] = btn

        # Findings body
        self.findings_scroll = ctk.CTkScrollableFrame(tab, fg_color="#0d1117")
        self.findings_scroll.grid(row=1, column=0, sticky="nsew")
        self.findings_scroll.columnconfigure(0, weight=1)

    def _build_iocs_tab(self) -> None:
        tab = self.tabs.tab("IOCs")
        tab.rowconfigure(0, weight=1)

        self.iocs_scroll = ctk.CTkScrollableFrame(tab, fg_color="#0d1117")
        self.iocs_scroll.grid(row=0, column=0, sticky="nsew")
        self.iocs_scroll.columnconfigure(0, weight=1)

    def _build_mitre_tab(self) -> None:
        tab = self.tabs.tab("MITRE")
        tab.rowconfigure(0, weight=1)

        self.mitre_text = ctk.CTkTextbox(
            tab,
            font=ctk.CTkFont(family="Courier New", size=11),
            fg_color="#0a0f1a", text_color="#cbd5e1",
            corner_radius=0, wrap="none", activate_scrollbars=True,
        )
        self.mitre_text.grid(row=0, column=0, sticky="nsew")
        self.mitre_text.configure(state="disabled")

    def _build_timeline_tab(self) -> None:
        tab = self.tabs.tab("Timeline")
        tab.rowconfigure(0, weight=1)

        self.timeline_scroll = ctk.CTkScrollableFrame(tab, fg_color="#0d1117")
        self.timeline_scroll.grid(row=0, column=0, sticky="nsew")
        self.timeline_scroll.columnconfigure(0, weight=1)

    def _build_export_tab(self) -> None:
        tab = self.tabs.tab("Export")

        export_frame = ctk.CTkFrame(tab, fg_color="#111827")
        export_frame.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        export_frame.columnconfigure(0, weight=1)

        ctk.CTkLabel(
            export_frame, text="EXPORT REPORT",
            font=ctk.CTkFont(family="Courier New", size=14, weight="bold"),
            text_color="#3b82f6",
        ).grid(row=0, column=0, pady=(0, 20))

        formats = [
            ("💾  Save as Text (.txt)",  "txt",  "#374151", "#4b5563"),
            ("{ }  Save as JSON (.json)", "json", "#065f46", "#047857"),
            ("🌐  Save as HTML (.html)",  "html", "#1d4ed8", "#2563eb"),
            ("📄  Save as PDF (.pdf)",    "pdf",  "#7c3aed", "#6d28d9"),
        ]
        for i, (label, fmt, fg, hover) in enumerate(formats, 1):
            ctk.CTkButton(
                export_frame, text=label, height=42,
                font=ctk.CTkFont(size=12), fg_color=fg, hover_color=hover,
                command=lambda f=fmt: self._save_report(f),
            ).grid(row=i, column=0, sticky="ew", padx=20, pady=6)

        ctk.CTkButton(
            export_frame, text="💾  Save All Formats",
            height=42, font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#0f172a", hover_color="#1e2530",
            border_width=1, border_color="#3b82f6",
            command=self._save_all,
        ).grid(row=len(formats) + 1, column=0, sticky="ew", padx=20, pady=(16, 6))

        self.export_status = ctk.CTkLabel(
            export_frame, text="",
            font=ctk.CTkFont(size=10), text_color="#94a3b8",
        )
        self.export_status.grid(row=len(formats) + 2, column=0, pady=8)

    # ─────────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────────

    def load_report(self, report: Report) -> None:
        self._report = report
        self._active_severity_filter = None
        self.search_var.set("")
        self._refresh_all()

    def clear(self) -> None:
        self._report = None
        self.title_label.configure(text="SELECT A VM TO VIEW REPORT", text_color="#475569")
        self.verdict_label.configure(text="")
        self.summary_label.configure(text="No report loaded")
        self.risk_label.configure(text="")
        self._clear_frame(self.overview_scroll)
        self._clear_frame(self.findings_scroll)
        self._clear_frame(self.iocs_scroll)
        self._clear_frame(self.timeline_scroll)
        self._write_mitre_text("")

    # ─────────────────────────────────────────────────────────────────────
    # Refresh all tabs
    # ─────────────────────────────────────────────────────────────────────

    def _refresh_all(self) -> None:
        if not self._report:
            return
        r = self._report

        # Update header
        self.title_label.configure(
            text=f"⚑  {r.vm_name}  [{r.host}]",
            text_color="#e2e8f0",
        )
        verdict = r.verdict.value if isinstance(r.verdict, ThreatVerdict) else str(r.verdict)
        vc = VERDICT_COLORS.get(verdict, "#94a3b8")
        self.verdict_label.configure(
            text=f"  {verdict}  ",
            text_color=vc,
        )

        summary = r.summary()
        self.summary_label.configure(
            text=(
                f"CRIT:{summary['CRITICAL']}  H:{summary['HIGH']}  "
                f"M:{summary['MEDIUM']}  L:{summary['LOW']}  "
                f"INFO:{summary['INFO']}  |  {r.status.upper()}  |  "
                f"Errors:{len(r.errors)}"
            )
        )
        self.risk_label.configure(text=f"Risk: {r.risk_score}/100")

        self._refresh_overview()
        self._refresh_findings()
        self._refresh_iocs()
        self._refresh_mitre()
        self._refresh_timeline()

    # ─────────────────────────────────────────────────────────────────────
    # Overview tab
    # ─────────────────────────────────────────────────────────────────────

    def _refresh_overview(self) -> None:
        r = self._report
        if not r:
            return
        self._clear_frame(self.overview_scroll)
        parent = self.overview_scroll
        summary = r.summary()
        verdict = r.verdict.value if isinstance(r.verdict, ThreatVerdict) else str(r.verdict)
        vc = VERDICT_COLORS.get(verdict, "#94a3b8")

        # ── Risk score block ──────────────────────────────────────────
        score_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#2d3748")
        score_frame.grid(sticky="ew", padx=8, pady=(8, 4))
        score_frame.columnconfigure(0, weight=1)

        ctk.CTkLabel(
            score_frame,
            text=f"RISK SCORE  {r.risk_score}/100",
            font=ctk.CTkFont(family="Courier New", size=16, weight="bold"),
            text_color=vc,
        ).grid(row=0, column=0, padx=16, pady=(10, 2), sticky="w")

        ctk.CTkLabel(
            score_frame,
            text=f"Verdict: {verdict}   |   Duration: {r.scan_duration_s}s   |   {r.timestamp}",
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color="#94a3b8",
        ).grid(row=1, column=0, padx=16, pady=(0, 8), sticky="w")

        # Risk progress bar
        bar_frame = ctk.CTkFrame(score_frame, fg_color="transparent")
        bar_frame.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 12))
        ctk.CTkProgressBar(
            bar_frame, height=10,
            fg_color="#1e2530", progress_color=vc,
        ).pack(fill="x")
        # We set it after pack:
        for widget in bar_frame.winfo_children():
            widget.set(r.risk_score / 100)

        # ── Severity badges ───────────────────────────────────────────
        badges_frame = ctk.CTkFrame(parent, fg_color="transparent")
        badges_frame.grid(sticky="ew", padx=8, pady=4)
        for col, (sev, color) in enumerate([
            ("CRITICAL", "#dc2626"), ("HIGH", "#ef4444"),
            ("MEDIUM", "#f59e0b"), ("LOW", "#22c55e"), ("INFO", "#94a3b8"),
        ]):
            b = ctk.CTkFrame(badges_frame, fg_color="#0f172a", corner_radius=6, border_width=1, border_color=color)
            b.grid(row=0, column=col, padx=4, sticky="ew")
            badges_frame.columnconfigure(col, weight=1)
            ctk.CTkLabel(b, text=str(summary[sev]), font=ctk.CTkFont(size=18, weight="bold"), text_color=color).pack(pady=(6, 0))
            ctk.CTkLabel(b, text=sev, font=ctk.CTkFont(size=9), text_color="#94a3b8").pack(pady=(0, 6))

        # ── OS Profile ────────────────────────────────────────────────
        if r.os_profile:
            p = r.os_profile
            os_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#2d3748")
            os_frame.grid(sticky="ew", padx=8, pady=4)
            ctk.CTkLabel(
                os_frame,
                text="  HOST PROFILE",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color="#3b82f6", anchor="w",
            ).pack(fill="x", padx=8, pady=(8, 4))
            for label, value in [
                ("OS",       f"{p.os_type} {p.os_version}"),
                ("Hostname", p.hostname),
                ("Domain",   p.domain or "N/A"),
                ("Security", ", ".join(p.security_products[:3]) or "None detected"),
                ("Services", f"{len(p.running_services)} running"),
            ]:
                row = ctk.CTkFrame(os_frame, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=1)
                ctk.CTkLabel(row, text=f"{label:<12}", font=ctk.CTkFont(family="Courier New", size=10),
                             text_color="#475569", width=90, anchor="w").pack(side="left")
                ctk.CTkLabel(row, text=value[:80], font=ctk.CTkFont(family="Courier New", size=10),
                             text_color="#cbd5e1", anchor="w", wraplength=340).pack(side="left")
            os_frame.pack_configure = lambda **kw: None  # no-op
            # fix spacing
            ctk.CTkLabel(os_frame, text="").pack(pady=2)

        # ── AI Summary ────────────────────────────────────────────────
        if r.ai_summary:
            ai_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#1e3a5f")
            ai_frame.grid(sticky="ew", padx=8, pady=4)
            ctk.CTkLabel(
                ai_frame,
                text="  🤖  AI EXECUTIVE SUMMARY",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color="#3b82f6", anchor="w",
            ).pack(fill="x", padx=8, pady=(8, 4))
            ctk.CTkLabel(
                ai_frame,
                text=r.ai_summary,
                font=ctk.CTkFont(size=10),
                text_color="#cbd5e1",
                anchor="w",
                wraplength=440,
                justify="left",
            ).pack(fill="x", padx=14, pady=(0, 8))

        # ── Top IOCs summary ──────────────────────────────────────────
        top = r.top_iocs(8)
        malicious = [i for i in top if i.reputation == "malicious"]
        if malicious:
            ioc_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#3d1515")
            ioc_frame.grid(sticky="ew", padx=8, pady=4)
            ctk.CTkLabel(
                ioc_frame,
                text="  🎯  TOP MALICIOUS IOCs",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color="#ef4444", anchor="w",
            ).pack(fill="x", padx=8, pady=(8, 4))
            for ioc in malicious[:6]:
                ioc_type = ioc.ioc_type.value if hasattr(ioc.ioc_type, "value") else str(ioc.ioc_type)
                row = ctk.CTkFrame(ioc_frame, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=1)
                ctk.CTkLabel(row, text=f"[{ioc_type}]", font=ctk.CTkFont(family="Courier New", size=9),
                             text_color="#6b7280", width=80, anchor="w").pack(side="left")
                ctk.CTkLabel(row, text=ioc.value[:50], font=ctk.CTkFont(family="Courier New", size=10),
                             text_color="#fca5a5", anchor="w").pack(side="left")
                if ioc.detection_ratio:
                    ctk.CTkLabel(row, text=f"  {ioc.detection_ratio}", font=ctk.CTkFont(size=9),
                                 text_color="#f97316", anchor="e").pack(side="right")
            ctk.CTkLabel(ioc_frame, text="").pack(pady=2)

        # ── MITRE tactic summary ──────────────────────────────────────
        if r.mitre_matrix:
            mitre_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#2d3748")
            mitre_frame.grid(sticky="ew", padx=8, pady=4)
            ctk.CTkLabel(
                mitre_frame,
                text="  🗺  MITRE ATT&CK TACTICS DETECTED",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color="#3b82f6", anchor="w",
            ).pack(fill="x", padx=8, pady=(8, 4))
            tactic_colors = {
                "Initial Access": "#ef4444", "Execution": "#f59e0b",
                "Persistence": "#a855f7", "Privilege Escalation": "#dc2626",
                "Defense Evasion": "#f97316", "Credential Access": "#ec4899",
                "Discovery": "#06b6d4", "Lateral Movement": "#ef4444",
                "Collection": "#84cc16", "Command and Control": "#dc2626",
                "Exfiltration": "#dc2626", "Impact": "#dc2626",
            }
            wrap = ctk.CTkFrame(mitre_frame, fg_color="transparent")
            wrap.pack(fill="x", padx=10, pady=(0, 10))
            col = 0
            for tactic, techs in r.mitre_matrix.items():
                tc = tactic_colors.get(tactic, "#3b82f6")
                b = ctk.CTkFrame(wrap, fg_color="#1e2530", corner_radius=4, border_width=1, border_color=tc)
                b.grid(row=col // 3, column=col % 3, padx=3, pady=3, sticky="ew")
                wrap.columnconfigure(col % 3, weight=1)
                ctk.CTkLabel(b, text=tactic, font=ctk.CTkFont(size=9, weight="bold"),
                             text_color=tc, wraplength=130, justify="center").pack(pady=(4, 1))
                ctk.CTkLabel(b, text=f"{len(techs)} technique(s)",
                             font=ctk.CTkFont(size=8), text_color="#94a3b8").pack(pady=(0, 4))
                col += 1

        # ── Recommended actions ───────────────────────────────────────
        if r.ai_remediation:
            rem_frame = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, border_width=1, border_color="#065f46")
            rem_frame.grid(sticky="ew", padx=8, pady=4)
            ctk.CTkLabel(
                rem_frame,
                text="  ✅  RECOMMENDED ACTIONS",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color="#22c55e", anchor="w",
            ).pack(fill="x", padx=8, pady=(8, 4))
            for i, action in enumerate(r.ai_remediation[:8], 1):
                row = ctk.CTkFrame(rem_frame, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=1)
                ctk.CTkLabel(row, text=f"{i}.", font=ctk.CTkFont(family="Courier New", size=10),
                             text_color="#475569", width=20, anchor="w").pack(side="left")
                ctk.CTkLabel(row, text=action, font=ctk.CTkFont(size=10),
                             text_color="#86efac", anchor="w", wraplength=430,
                             justify="left").pack(side="left")
            ctk.CTkLabel(rem_frame, text="").pack(pady=2)

    # ─────────────────────────────────────────────────────────────────────
    # Findings tab (preserves original UX)
    # ─────────────────────────────────────────────────────────────────────

    def _on_search_change(self, *_) -> None:
        self._search_text = self.search_var.get().lower()
        self._refresh_findings()

    def _filter_severity(self, sev: str) -> None:
        self._active_severity_filter = None if sev == "ALL" else sev
        for s, btn in self._sev_btns.items():
            active = (s == sev) or (sev == "ALL" and s == "ALL")
            btn.configure(fg_color="#1e3a5f" if active else "#1e2530")
        self._refresh_findings()

    def _refresh_findings(self) -> None:
        if not self._report:
            return
        r = self._report
        self._clear_frame(self.findings_scroll)

        findings = r.findings
        if self._active_severity_filter:
            findings = [f for f in findings if f.severity == self._active_severity_filter]
        if self._search_text:
            findings = [
                f for f in findings
                if (self._search_text in f.description.lower()
                    or self._search_text in f.check_name.lower()
                    or any(self._search_text in ev.lower() for ev in f.evidence)
                    or any(self._search_text in t.technique_id.lower() for t in f.mitre_techniques))
            ]

        if not findings:
            ctk.CTkLabel(
                self.findings_scroll, text="No findings match current filter.",
                font=ctk.CTkFont(size=12), text_color="#374151",
            ).pack(padx=12, pady=20)
            return

        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            group = [f for f in findings if f.severity == sev]
            if not group:
                continue
            color = SEVERITY_COLORS[sev]
            ctk.CTkLabel(
                self.findings_scroll,
                text=f"  {sev}  ({len(group)})",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color=color, anchor="w", fg_color="#0f172a",
            ).pack(fill="x", padx=2, pady=(8, 2))

            for f in group:
                card = ctk.CTkFrame(
                    self.findings_scroll, fg_color="#1e2530",
                    corner_radius=6, border_width=1,
                    border_color=SEVERITY_COLORS.get(f.severity, "#374151"),
                )
                card.pack(fill="x", padx=4, pady=2)
                card.columnconfigure(0, weight=1)

                ctk.CTkLabel(
                    card, text=f.check_name,
                    font=ctk.CTkFont(size=11, weight="bold"),
                    text_color="#e2e8f0", anchor="w",
                ).grid(row=0, column=0, sticky="w", padx=10, pady=(6, 0))

                ctk.CTkLabel(
                    card, text=f.description,
                    font=ctk.CTkFont(size=10), text_color="#94a3b8",
                    anchor="w", wraplength=340,
                ).grid(row=1, column=0, sticky="w", padx=10, pady=(0, 4))

                # MITRE tags
                if f.mitre_techniques:
                    tag_frame = ctk.CTkFrame(card, fg_color="transparent")
                    tag_frame.grid(row=2, column=0, sticky="w", padx=10, pady=(0, 4))
                    for t in f.mitre_techniques[:3]:
                        ctk.CTkLabel(
                            tag_frame,
                            text=f" {t.technique_id} ",
                            font=ctk.CTkFont(size=9),
                            text_color="#93c5fd",
                            fg_color="#1e3a5f",
                            corner_radius=4,
                        ).pack(side="left", padx=2)

                # Evidence preview
                if f.evidence:
                    ev_preview = f.evidence[0][:80] + ("…" if len(f.evidence[0]) > 80 else "")
                    ctk.CTkLabel(
                        card, text=f"› {ev_preview}",
                        font=ctk.CTkFont(family="Courier New", size=9),
                        text_color="#475569", anchor="w", wraplength=340,
                    ).grid(row=3, column=0, sticky="w", padx=12, pady=(0, 6))

                # Risk score chip
                if f.risk_score:
                    ctk.CTkLabel(
                        card, text=f" +{f.risk_score} ",
                        font=ctk.CTkFont(size=9, weight="bold"),
                        text_color="#f97316", fg_color="#1e1005",
                        corner_radius=4, anchor="e",
                    ).grid(row=0, column=1, sticky="e", padx=10)

    # ─────────────────────────────────────────────────────────────────────
    # IOCs tab
    # ─────────────────────────────────────────────────────────────────────

    def _refresh_iocs(self) -> None:
        if not self._report:
            return
        self._clear_frame(self.iocs_scroll)
        iocs = self._report.iocs
        if not iocs:
            ctk.CTkLabel(
                self.iocs_scroll, text="No IOCs extracted.",
                font=ctk.CTkFont(size=12), text_color="#374151",
            ).pack(padx=12, pady=20)
            return

        # Header row
        hdr = ctk.CTkFrame(self.iocs_scroll, fg_color="#0f172a", corner_radius=0)
        hdr.pack(fill="x", padx=2, pady=(4, 2))
        for col_text, width in [("Type", 90), ("Value", 200), ("Reputation", 80), ("Ratio", 90), ("Category", 120)]:
            ctk.CTkLabel(
                hdr, text=col_text, width=width,
                font=ctk.CTkFont(size=9, weight="bold"),
                text_color="#475569", anchor="w",
            ).pack(side="left", padx=4, pady=4)

        rep_colors = {"malicious": "#ef4444", "suspicious": "#f59e0b", "clean": "#22c55e"}
        for ioc in iocs:
            row = ctk.CTkFrame(self.iocs_scroll, fg_color="#1e2530", corner_radius=4)
            row.pack(fill="x", padx=2, pady=1)
            rep = ioc.reputation or "unknown"
            rc  = rep_colors.get(rep, "#94a3b8")
            ioc_type_str = ioc.ioc_type.value if hasattr(ioc.ioc_type, "value") else str(ioc.ioc_type)
            for text, width, color in [
                (ioc_type_str,                  90,  "#6b7280"),
                (ioc.value[:40],               200,  "#cbd5e1"),
                (rep,                            80,  rc),
                (ioc.detection_ratio or "",      90,  "#94a3b8"),
                ((ioc.threat_category or "")[:20], 120, "#94a3b8"),
            ]:
                ctk.CTkLabel(
                    row, text=text, width=width,
                    font=ctk.CTkFont(family="Courier New", size=9),
                    text_color=color, anchor="w",
                ).pack(side="left", padx=4, pady=4)

    # ─────────────────────────────────────────────────────────────────────
    # MITRE tab
    # ─────────────────────────────────────────────────────────────────────

    def _refresh_mitre(self) -> None:
        if not self._report:
            return
        r = self._report
        lines = ["MITRE ATT&CK COVERAGE MATRIX", "=" * 60, ""]

        if not r.mitre_matrix:
            lines.append("No MITRE techniques mapped.")
        else:
            for tactic, techs in sorted(r.mitre_matrix.items()):
                lines.append(f"  [{tactic}]")
                for tid in techs:
                    # Find technique name
                    name = ""
                    for f in r.findings:
                        for t in f.mitre_techniques:
                            if t.technique_id == tid:
                                name = t.technique_name
                                break
                    lines.append(f"    • {tid}  {name}")
                lines.append("")

            lines.append("")
            lines.append("TECHNIQUE DETAILS")
            lines.append("-" * 60)
            seen = set()
            for f in r.findings:
                for t in f.mitre_techniques:
                    if t.technique_id not in seen:
                        seen.add(t.technique_id)
                        lines.append(f"  {t.technique_id:<16} {t.technique_name:<35} [{t.tactic}]")
                        if t.url:
                            lines.append(f"  {'':16} {t.url}")
                        lines.append("")

        self._write_mitre_text("\n".join(lines))

    def _write_mitre_text(self, text: str) -> None:
        self.mitre_text.configure(state="normal")
        self.mitre_text.delete("1.0", "end")
        if text:
            self.mitre_text.insert("end", text)
        self.mitre_text.configure(state="disabled")

    # ─────────────────────────────────────────────────────────────────────
    # Timeline tab
    # ─────────────────────────────────────────────────────────────────────

    def _refresh_timeline(self) -> None:
        if not self._report:
            return
        self._clear_frame(self.timeline_scroll)
        events = self._report.timeline
        if not events:
            ctk.CTkLabel(
                self.timeline_scroll, text="No timeline events.",
                font=ctk.CTkFont(size=12), text_color="#374151",
            ).pack(padx=12, pady=20)
            return

        for event in events:
            row = ctk.CTkFrame(self.timeline_scroll, fg_color="transparent")
            row.pack(fill="x", padx=6, pady=1)
            sev_color = SEVERITY_COLORS.get(event.severity, "#475569")
            ctk.CTkLabel(
                row, text=event.timestamp,
                font=ctk.CTkFont(family="Courier New", size=9),
                text_color="#475569", width=160, anchor="w",
            ).pack(side="left")
            ctk.CTkLabel(
                row, text=event.event,
                font=ctk.CTkFont(size=10),
                text_color="#cbd5e1", anchor="w", wraplength=300,
            ).pack(side="left", padx=4)

    # ─────────────────────────────────────────────────────────────────────
    # Export
    # ─────────────────────────────────────────────────────────────────────

    def _save_report(self, fmt: str) -> None:
        if not self._report:
            messagebox.showinfo("No Report", "No report loaded. Run a hunt first.")
            return

        REPORTS_DIR.mkdir(exist_ok=True)
        ts_str       = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"report_{self._report.vm_name}_{ts_str}.{fmt}"
        default_path = str(REPORTS_DIR / default_name)

        ext_descs = {"txt": "Text Files", "json": "JSON Files", "html": "HTML Files", "pdf": "PDF Files"}
        path = filedialog.asksaveasfilename(
            initialfile=default_name,
            initialdir=str(REPORTS_DIR.resolve()),
            defaultextension=f".{fmt}",
            filetypes=[(ext_descs.get(fmt, "Files"), f"*.{fmt}"), ("All Files", "*.*")],
        )
        if not path:
            return

        try:
            if fmt == "json":
                Path(path).write_text(self._report.to_json(), encoding="utf-8")
            elif fmt == "txt":
                Path(path).write_text(self._report.to_text(), encoding="utf-8")
            elif fmt == "html":
                from reporting.report_generator import generate_html
                Path(path).write_text(generate_html(self._report), encoding="utf-8")
            elif fmt == "pdf":
                from reporting.report_generator import generate_pdf
                if not generate_pdf(self._report, path):
                    messagebox.showwarning("PDF Unavailable",
                        "reportlab is not installed.\nRun: pip install reportlab")
                    return
            log.info("Report saved to %s", path)
            self.export_status.configure(text=f"✓ Saved: {Path(path).name}", text_color="#22c55e")
            messagebox.showinfo("Saved", f"Report saved to:\n{path}")
        except Exception as exc:
            log.error("Failed to save report: %s", exc)
            messagebox.showerror("Save Error", f"Could not save report:\n{exc}")

    def _save_all(self) -> None:
        if not self._report:
            messagebox.showinfo("No Report", "No report loaded. Run a hunt first.")
            return
        try:
            from reporting.report_generator import save_all_formats
            paths = save_all_formats(self._report, REPORTS_DIR)
            fmts = ", ".join(paths.keys())
            self.export_status.configure(text=f"✓ Saved {fmts}", text_color="#22c55e")
            messagebox.showinfo("Saved", f"Saved {len(paths)} report file(s) to {REPORTS_DIR.resolve()}/\n\nFormats: {fmts}")
        except Exception as exc:
            log.error("Save all failed: %s", exc)
            messagebox.showerror("Error", str(exc))

    # ─────────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────────

    @staticmethod
    def _clear_frame(frame) -> None:
        for widget in frame.winfo_children():
            widget.destroy()
