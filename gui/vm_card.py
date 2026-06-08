"""
gui/vm_card.py
Per-VM card widget — enhanced with verdict badge and CRITICAL severity.
"""
from __future__ import annotations

from typing import Callable, Optional
import customtkinter as ctk

STATUS_COLORS = {
    "Unknown": "#6b7280",
    "Online":  "#22c55e",
    "Offline": "#ef4444",
    "Hunting": "#f59e0b",
    "Done":    "#3b82f6",
    "Error":   "#ef4444",
}

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ef4444",
    "MEDIUM":   "#f59e0b",
    "LOW":      "#22c55e",
    "INFO":     "#6b7280",
}


class VMCard(ctk.CTkFrame):
    """A card widget representing a single VM in the fleet panel."""

    def __init__(
        self,
        parent,
        vm_config: dict,
        on_test:   Callable[[], None],
        on_hunt:   Callable[[], None],
        on_select: Callable[[], None],
        **kwargs,
    ):
        super().__init__(
            parent, corner_radius=8,
            fg_color="#1e2530", border_width=1, border_color="#2d3748",
            **kwargs,
        )
        self.vm_config  = vm_config
        self._on_test   = on_test
        self._on_hunt   = on_hunt
        self._on_select = on_select
        self._status    = "Unknown"
        self._selected  = False
        self._build()

    # ─────────────────────────────────────────────────────────────────────

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        # Top row: name + status badge
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 2))
        top.columnconfigure(0, weight=1)

        self.name_label = ctk.CTkLabel(
            top, text=self.vm_config["name"],
            font=ctk.CTkFont(family="Courier New", size=13, weight="bold"),
            anchor="w", text_color="#e2e8f0",
        )
        self.name_label.grid(row=0, column=0, sticky="w")

        self.status_badge = ctk.CTkLabel(
            top, text="Unknown",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#6b7280", anchor="e",
        )
        self.status_badge.grid(row=0, column=1, sticky="e")

        # Host info
        host_text = (
            f"{self.vm_config['username']}@{self.vm_config['host']}"
            f":{self.vm_config.get('port', 22)}"
            + (f"  [{self.vm_config.get('distro', '')}]" if self.vm_config.get('distro') else "")
        )
        ctk.CTkLabel(
            self, text=host_text,
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color="#94a3b8", anchor="w",
        ).grid(row=1, column=0, sticky="w", padx=10, pady=(0, 2))

        # Progress label
        self.progress_label = ctk.CTkLabel(
            self, text="",
            font=ctk.CTkFont(size=10), text_color="#64748b",
            anchor="w", wraplength=260,
        )
        self.progress_label.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 4))

        # Severity badges
        badges_frame = ctk.CTkFrame(self, fg_color="transparent")
        badges_frame.grid(row=3, column=0, sticky="w", padx=10, pady=(0, 4))

        self.severity_badges: dict[str, ctk.CTkLabel] = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            lbl = ctk.CTkLabel(
                badges_frame,
                text=f"{sev[0]}:0",
                font=ctk.CTkFont(size=9, weight="bold"),
                text_color=SEVERITY_COLORS[sev],
                fg_color="#0f172a", corner_radius=4,
                width=38, height=18,
            )
            lbl.pack(side="left", padx=2)
            self.severity_badges[sev] = lbl

        # Verdict badge (appears after hunt)
        self.verdict_label = ctk.CTkLabel(
            badges_frame, text="",
            font=ctk.CTkFont(size=9, weight="bold"),
            text_color="#94a3b8",
        )
        self.verdict_label.pack(side="right", padx=(6, 0))

        # Buttons
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=4, column=0, sticky="ew", padx=8, pady=(0, 10))

        self.test_btn = ctk.CTkButton(
            btn_frame, text="Test", width=70, height=28,
            font=ctk.CTkFont(size=11), fg_color="#374151", hover_color="#4b5563",
            command=self._on_test,
        )
        self.test_btn.pack(side="left", padx=(0, 4))

        self.hunt_btn = ctk.CTkButton(
            btn_frame, text="Hunt", width=70, height=28,
            font=ctk.CTkFont(size=11), fg_color="#1d4ed8", hover_color="#2563eb",
            command=self._on_hunt,
        )
        self.hunt_btn.pack(side="left", padx=(0, 4))

        self.select_btn = ctk.CTkButton(
            btn_frame, text="Report", width=70, height=28,
            font=ctk.CTkFont(size=11), fg_color="#0f4c81", hover_color="#1e5f9e",
            command=self._on_select,
        )
        self.select_btn.pack(side="left")

        self.bind("<Button-1>", lambda _: self._on_select())

    # ─────────────────────────────────────────────────────────────────────

    def set_status(self, status: str) -> None:
        self._status = status
        color  = STATUS_COLORS.get(status, "#6b7280")
        border = "#3b82f6" if status in ("Hunting",) else "#2d3748"
        self.status_badge.configure(text=status, text_color=color)
        self.configure(border_color=border)

    def set_progress(self, msg: str) -> None:
        self.progress_label.configure(text=msg)

    def set_findings_summary(self, summary: dict) -> None:
        for sev, badge in self.severity_badges.items():
            count = summary.get(sev, 0)
            badge.configure(text=f"{sev[0]}:{count}")

    def set_verdict(self, verdict: str, color: str) -> None:
        self.verdict_label.configure(text=verdict, text_color=color)

    def set_selected(self, selected: bool) -> None:
        self._selected = selected
        self.configure(
            border_color="#3b82f6" if selected else "#2d3748",
            border_width=2 if selected else 1,
        )

    def set_buttons_enabled(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        self.test_btn.configure(state=state)
        self.hunt_btn.configure(state=state)
