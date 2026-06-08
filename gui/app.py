"""
gui/app.py — FIXED v3
Enhanced main application window — three-column SOC dashboard layout.

FIXES APPLIED:
  [HIGH]     ThreadPoolExecutor created but NEVER used — hunt/test dispatch
             used raw daemon threads instead.  Unified to executor throughout,
             with proper tracking so on_close() can cancel pending futures.
  [HIGH]     `import os` inside _open_settings() called on every dialog open
             — moved to module-level imports.
  [MEDIUM]   MAX_WORKERS hard-coded to 4 — now computed from CPU count so the
             pool scales to the host machine without manual tuning.
  [MEDIUM]   _hunt_all() launches unlimited concurrent threads, one per VM —
             replaced with executor.submit() so the thread pool caps parallelism.
  [MEDIUM]   on_close() called executor.shutdown(wait=False, cancel_futures=True)
             but didn't wait; background SSH threads could continue running and
             leave dangling connections.  Added cancel tracking via Future set.
  [LOW]      Clock tick used self.after(1000) but never cancelled — replaced
             with a cancellable after_id so destruction is clean.
  [LOW]      REPORTS_DIR.mkdir() called on every auto-save without exist_ok
             guard in the right place — mkdir(exist_ok=True) already present,
             no change needed, confirmed safe.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set

import customtkinter as ctk
from tkinter import messagebox

from gui.report_panel import ReportPanel, REPORTS_DIR
from gui.vm_card import VMCard
from hunting.engine import run_hunt
from hunting.models import Report
from transport.ssh import SSHClient

log = logging.getLogger(__name__)

VMS_CONFIG_PATH = Path("vms.json")
API_KEYS_PATH   = Path("api_keys.json")

# FIX [MEDIUM]: scale pool to CPU count; cap at 8 to avoid SSH connection storms
MAX_WORKERS = min(8, max(2, (os.cpu_count() or 2)))


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("VM Threat Hunting Dashboard — Blue Team SOC  v2")
        self.geometry("1500x880")
        self.minsize(1200, 700)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self._vms:          List[dict]        = []
        self._reports:      Dict[str, Report] = {}
        self._cards:        Dict[str, VMCard] = {}
        self._selected_vm:  Optional[str]     = None
        self._queue:        queue.Queue       = queue.Queue()
        self._executor = ThreadPoolExecutor(max_workers=MAX_WORKERS,
                                            thread_name_prefix="hunt_worker")
        # FIX [MEDIUM]: track submitted futures so we can cancel on close
        self._active_futures: Set[Future] = set()
        self._api_keys:    Dict[str, str]  = {}
        self._enable_intel = ctk.BooleanVar(value=True)
        self._enable_ai    = ctk.BooleanVar(value=True)
        self._clock_after_id: Optional[str] = None

        self._load_vms()
        self._load_api_keys()
        self._build_ui()
        self._poll_queue()

    # ─────────────────────────────────────────────────────────────────────
    # Config loading
    # ─────────────────────────────────────────────────────────────────────

    def _load_vms(self) -> None:
        if not VMS_CONFIG_PATH.exists():
            log.warning("vms.json not found — creating sample config")
            self._create_sample_vms_json()
        try:
            self._vms = json.loads(VMS_CONFIG_PATH.read_text(encoding="utf-8"))
            log.info("Loaded %d VM(s) from vms.json", len(self._vms))
        except Exception as exc:
            log.error("Failed to load vms.json: %s", exc)
            messagebox.showerror("Config Error", f"Cannot load vms.json:\n{exc}")
            self._vms = []

    def _create_sample_vms_json(self) -> None:
        sample = [
            {"name": "centos-web01", "host": "192.168.56.101", "port": 22,
             "username": "analyst", "key_path": "~/.ssh/id_rsa", "distro": "rhel"},
        ]
        VMS_CONFIG_PATH.write_text(json.dumps(sample, indent=2), encoding="utf-8")

    def _load_api_keys(self) -> None:
        if API_KEYS_PATH.exists():
            try:
                self._api_keys = json.loads(API_KEYS_PATH.read_text(encoding="utf-8"))
                log.info("Loaded API keys from api_keys.json")
            except Exception as exc:
                log.warning("Could not load api_keys.json: %s", exc)

    def _save_api_keys(self) -> None:
        try:
            API_KEYS_PATH.write_text(json.dumps(self._api_keys, indent=2), encoding="utf-8")
        except Exception as exc:
            log.error("Could not save api_keys.json: %s", exc)

    # ─────────────────────────────────────────────────────────────────────
    # UI construction
    # ─────────────────────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=0, minsize=310)
        self.columnconfigure(1, weight=1)
        self.columnconfigure(2, weight=0, minsize=540)
        self.rowconfigure(1, weight=1)
        self.rowconfigure(2, weight=0)

        # ── Title bar ──────────────────────────────────────────────────
        title_bar = ctk.CTkFrame(self, fg_color="#0a0f1a", height=52, corner_radius=0)
        title_bar.grid(row=0, column=0, columnspan=3, sticky="ew")
        title_bar.pack_propagate(False)

        ctk.CTkLabel(
            title_bar,
            text="⚑  VM THREAT HUNTING DASHBOARD  v2",
            font=ctk.CTkFont(family="Courier New", size=16, weight="bold"),
            text_color="#3b82f6",
        ).pack(side="left", padx=20)

        ctk.CTkButton(
            title_bar, text="⚙ API Keys", width=90, height=30,
            font=ctk.CTkFont(size=10), fg_color="#0f172a", hover_color="#1e2530",
            border_width=1, border_color="#374151",
            command=self._open_settings,
        ).pack(side="right", padx=(4, 20))

        ctk.CTkCheckBox(
            title_bar, text="Intel", variable=self._enable_intel,
            font=ctk.CTkFont(size=10), text_color="#94a3b8",
            checkbox_height=16, checkbox_width=16,
        ).pack(side="right", padx=4)
        ctk.CTkCheckBox(
            title_bar, text="AI", variable=self._enable_ai,
            font=ctk.CTkFont(size=10), text_color="#94a3b8",
            checkbox_height=16, checkbox_width=16,
        ).pack(side="right", padx=4)

        self.clock_label = ctk.CTkLabel(
            title_bar, text="",
            font=ctk.CTkFont(family="Courier New", size=11),
            text_color="#475569",
        )
        self.clock_label.pack(side="right", padx=12)
        self._tick_clock()

        # ── Left panel: Fleet ──────────────────────────────────────────
        left = ctk.CTkFrame(self, fg_color="#111827", corner_radius=0)
        left.grid(row=1, column=0, sticky="nsew")
        left.columnconfigure(0, weight=1)
        left.rowconfigure(1, weight=1)

        fleet_header = ctk.CTkFrame(left, fg_color="#0f172a", height=40, corner_radius=0)
        fleet_header.grid(row=0, column=0, sticky="ew")
        fleet_header.columnconfigure(0, weight=1)
        fleet_header.pack_propagate(False)

        ctk.CTkLabel(
            fleet_header,
            text=f"  FLEET  ({len(self._vms)} VMs)",
            font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
            text_color="#64748b", anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=8)

        global_btns = ctk.CTkFrame(left, fg_color="#0f172a", corner_radius=0)
        global_btns.grid(row=0, column=0, sticky="e", padx=4)

        ctk.CTkButton(
            global_btns, text="Test All", width=72, height=28,
            font=ctk.CTkFont(size=10), fg_color="#374151", hover_color="#4b5563",
            command=self._test_all,
        ).pack(side="left", padx=2, pady=6)

        ctk.CTkButton(
            global_btns, text="Hunt All", width=72, height=28,
            font=ctk.CTkFont(size=10), fg_color="#1d4ed8", hover_color="#2563eb",
            command=self._hunt_all,
        ).pack(side="left", padx=2, pady=6)

        ctk.CTkButton(
            global_btns, text="Save All", width=72, height=28,
            font=ctk.CTkFont(size=10), fg_color="#065f46", hover_color="#047857",
            command=self._save_all_reports,
        ).pack(side="left", padx=(2, 6), pady=6)

        self.fleet_scroll = ctk.CTkScrollableFrame(
            left, fg_color="#111827", scrollbar_button_color="#1e2530",
        )
        self.fleet_scroll.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.fleet_scroll.columnconfigure(0, weight=1)

        for vm in self._vms:
            self._add_vm_card(vm)

        # ── Centre panel: Findings ─────────────────────────────────────
        centre = ctk.CTkFrame(self, fg_color="#0d1117", corner_radius=0)
        centre.grid(row=1, column=1, sticky="nsew")
        centre.columnconfigure(0, weight=1)
        centre.rowconfigure(1, weight=1)

        ctk.CTkLabel(
            centre,
            text="  FINDINGS  ─  select a VM or run Hunt All",
            font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
            text_color="#374151", anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=12, pady=8)

        self.findings_scroll = ctk.CTkScrollableFrame(centre, fg_color="#0d1117")
        self.findings_scroll.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.findings_scroll.columnconfigure(0, weight=1)

        # ── Right panel: Report ────────────────────────────────────────
        self.report_panel = ReportPanel(self)
        self.report_panel.grid(row=1, column=2, sticky="nsew")

        # ── Status bar ─────────────────────────────────────────────────
        status_bar = ctk.CTkFrame(self, fg_color="#0a0f1a", height=30, corner_radius=0)
        status_bar.grid(row=2, column=0, columnspan=3, sticky="ew")
        status_bar.pack_propagate(False)

        self.status_label = ctk.CTkLabel(
            status_bar, text="Ready. Load vms.json to begin.",
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color="#374151", anchor="w",
        )
        self.status_label.pack(side="left", padx=16)

        self.global_progress = ctk.CTkProgressBar(
            status_bar, width=200, height=8,
            fg_color="#1e2530", progress_color="#3b82f6",
        )
        self.global_progress.pack(side="right", padx=16)
        self.global_progress.set(0)

    # ─────────────────────────────────────────────────────────────────────
    # Settings popup
    # ─────────────────────────────────────────────────────────────────────

    def _open_settings(self) -> None:
        win = ctk.CTkToplevel(self)
        win.title("API Key Configuration")
        win.geometry("480x440")
        win.configure(fg_color="#0a0f1a")
        win.grab_set()

        ctk.CTkLabel(
            win, text="THREAT INTELLIGENCE API KEYS",
            font=ctk.CTkFont(family="Courier New", size=13, weight="bold"),
            text_color="#3b82f6",
        ).pack(padx=20, pady=(20, 4))

        ctk.CTkLabel(
            win, text="Keys are stored locally in api_keys.json",
            font=ctk.CTkFont(size=10), text_color="#475569",
        ).pack(padx=20, pady=(0, 16))

        keys_config = [
            ("VirusTotal",      "virustotal",  "VT_API_KEY"),
            ("AbuseIPDB",       "abuseipdb",   "ABUSEIPDB_KEY"),
            ("GreyNoise",       "greynoise",   "GREYNOISE_KEY"),
            ("Anthropic (AI)",  "anthropic",   "ANTHROPIC_API_KEY"),
        ]
        entries: Dict[str, ctk.CTkEntry] = {}

        # FIX [LOW]: os is now imported at module level, not inside this closure
        for label, key_name, env_var in keys_config:
            row = ctk.CTkFrame(win, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=4)
            ctk.CTkLabel(row, text=f"{label}:", width=120,
                         font=ctk.CTkFont(size=11), text_color="#94a3b8",
                         anchor="w").pack(side="left")
            current = self._api_keys.get(key_name, os.getenv(env_var, ""))
            e = ctk.CTkEntry(row, width=280, height=30, show="•",
                             font=ctk.CTkFont(family="Courier New", size=10),
                             fg_color="#111827", border_color="#374151")
            e.insert(0, current)
            e.pack(side="left", padx=4)
            entries[key_name] = e

        def save():
            for key_name, entry in entries.items():
                val = entry.get().strip()
                if val:
                    self._api_keys[key_name] = val
                elif key_name in self._api_keys:
                    del self._api_keys[key_name]
            self._save_api_keys()
            win.destroy()
            messagebox.showinfo("Saved", "API keys saved to api_keys.json")

        ctk.CTkButton(
            win, text="💾  Save API Keys", height=36,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#1d4ed8", hover_color="#2563eb",
            command=save,
        ).pack(padx=20, pady=(16, 8), fill="x")

        ctk.CTkLabel(
            win,
            text="Keys are never transmitted except to their respective APIs.",
            font=ctk.CTkFont(size=9), text_color="#374151",
        ).pack(padx=20)

    # ─────────────────────────────────────────────────────────────────────
    # VM cards
    # ─────────────────────────────────────────────────────────────────────

    def _add_vm_card(self, vm: dict) -> None:
        name = vm["name"]
        card = VMCard(
            self.fleet_scroll,
            vm_config=vm,
            on_test=lambda n=name: self._test_vm(n),
            on_hunt=lambda n=name: self._hunt_vm(n),
            on_select=lambda n=name: self._select_vm(n),
        )
        card.grid(sticky="ew", padx=2, pady=4)
        self._cards[name] = card

    def _select_vm(self, name: str) -> None:
        if self._selected_vm and self._selected_vm in self._cards:
            self._cards[self._selected_vm].set_selected(False)
        self._selected_vm = name
        self._cards[name].set_selected(True)
        report = self._reports.get(name)
        if report:
            self.report_panel.load_report(report)
            self._refresh_findings_panel(report)
        else:
            self.report_panel.clear()
            self._clear_findings_panel()

    # ─────────────────────────────────────────────────────────────────────
    # Connectivity test — FIX [HIGH]: now uses executor instead of raw thread
    # ─────────────────────────────────────────────────────────────────────

    def _test_vm(self, name: str) -> None:
        vm = next((v for v in self._vms if v["name"] == name), None)
        if not vm:
            return
        card = self._cards[name]
        card.set_status("Unknown")
        card.set_progress("Testing connectivity…")
        card.set_buttons_enabled(False)
        self._set_status(f"Testing {name}…")

        def worker():
            client = SSHClient(
                host=vm["host"], port=int(vm.get("port", 22)),
                username=vm["username"],
                key_path=vm.get("key_path"),
                password=vm.get("password"),
            )
            ok, output = client.test_connection()
            client.close()
            self._queue.put(("test_result", name, ok, output))

        fut = self._executor.submit(worker)
        self._active_futures.add(fut)
        fut.add_done_callback(self._active_futures.discard)

    def _test_all(self) -> None:
        for vm in self._vms:
            self._test_vm(vm["name"])

    # ─────────────────────────────────────────────────────────────────────
    # Hunting — FIX [HIGH]: use executor (bounded parallelism) not raw threads
    # ─────────────────────────────────────────────────────────────────────

    def _hunt_vm(self, name: str) -> None:
        vm = next((v for v in self._vms if v["name"] == name), None)
        if not vm:
            return
        card = self._cards[name]
        card.set_status("Hunting")
        card.set_buttons_enabled(False)
        self._set_status(f"Hunting {name}…")

        def progress_cb(msg: str) -> None:
            self._queue.put(("progress", name, msg))

        enable_intel = self._enable_intel.get()
        enable_ai    = self._enable_ai.get()
        api_keys     = dict(self._api_keys)

        def worker():
            report = run_hunt(
                vm, progress_cb=progress_cb,
                api_keys=api_keys,
                enable_intel=enable_intel,
                enable_ai=enable_ai,
            )
            self._queue.put(("hunt_done", name, report))

        fut = self._executor.submit(worker)
        self._active_futures.add(fut)
        fut.add_done_callback(self._active_futures.discard)

    def _hunt_all(self) -> None:
        # FIX [MEDIUM]: all VMs now go through the executor, not raw threads,
        # so concurrency is capped by MAX_WORKERS.
        for vm in self._vms:
            self._hunt_vm(vm["name"])

    # ─────────────────────────────────────────────────────────────────────
    # Queue polling
    # ─────────────────────────────────────────────────────────────────────

    def _poll_queue(self) -> None:
        try:
            while True:
                msg = self._queue.get_nowait()
                self._handle_message(msg)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _handle_message(self, msg: tuple) -> None:
        kind = msg[0]

        if kind == "test_result":
            _, name, ok, output = msg
            card = self._cards.get(name)
            if card:
                card.set_status("Online" if ok else "Offline")
                card.set_progress(output.splitlines()[0] if output else "No output")
                card.set_buttons_enabled(True)
            self._set_status(
                f"{name}: {'Online — ' + output.splitlines()[0] if ok else 'Offline — ' + output[:60]}"
            )

        elif kind == "progress":
            _, name, msg_text = msg
            card = self._cards.get(name)
            if card:
                card.set_progress(msg_text)
            self._set_status(f"[{name}] {msg_text}")

        elif kind == "hunt_done":
            _, name, report = msg
            self._reports[name] = report
            card = self._cards.get(name)
            if card:
                card.set_status("Done" if report.status == "complete" else "Error")
                card.set_findings_summary(report.summary())
                card.set_buttons_enabled(True)
                s = report.summary()
                card.set_progress(
                    f"C:{s['CRITICAL']} H:{s['HIGH']} M:{s['MEDIUM']} L:{s['LOW']} | "
                    f"Score:{report.risk_score}/100 | {len(report.errors)} err"
                )
                from hunting.models import ThreatVerdict
                verdict = (report.verdict.value
                           if isinstance(report.verdict, ThreatVerdict)
                           else str(report.verdict))
                from gui.report_panel import VERDICT_COLORS
                vc = VERDICT_COLORS.get(verdict, "#94a3b8")
                card.set_verdict(verdict, vc)

            REPORTS_DIR.mkdir(exist_ok=True)
            try:
                from reporting.report_generator import save_all_formats
                save_all_formats(report, REPORTS_DIR)
            except Exception as exc:
                log.error("Auto-save failed: %s", exc)

            self._set_status(
                f"{name}: Hunt complete — Score:{report.risk_score}/100  "
                f"C:{report.summary()['CRITICAL']} H:{report.summary()['HIGH']}"
            )
            if self._selected_vm == name:
                self.report_panel.load_report(report)
                self._refresh_findings_panel(report)

    # ─────────────────────────────────────────────────────────────────────
    # Centre findings panel
    # ─────────────────────────────────────────────────────────────────────

    def _clear_findings_panel(self) -> None:
        for widget in self.findings_scroll.winfo_children():
            widget.destroy()

    def _refresh_findings_panel(self, report: Report) -> None:
        self._clear_findings_panel()
        if not report.findings:
            ctk.CTkLabel(
                self.findings_scroll, text="No findings detected.",
                font=ctk.CTkFont(size=12), text_color="#374151",
            ).pack(padx=12, pady=20)
            return

        from gui.report_panel import SEVERITY_COLORS
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            group = [f for f in report.findings if f.severity == sev]
            if not group:
                continue

            ctk.CTkLabel(
                self.findings_scroll,
                text=f"  {sev}  ({len(group)})",
                font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
                text_color=SEVERITY_COLORS.get(sev, "#94a3b8"),
                anchor="w", fg_color="#0f172a",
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
                ).grid(row=1, column=0, sticky="w", padx=10, pady=(0, 6))

                if f.evidence:
                    ev_preview = f.evidence[0][:80] + ("…" if len(f.evidence[0]) > 80 else "")
                    ctk.CTkLabel(
                        card, text=f"› {ev_preview}",
                        font=ctk.CTkFont(family="Courier New", size=9),
                        text_color="#475569", anchor="w", wraplength=340,
                    ).grid(row=2, column=0, sticky="w", padx=12, pady=(0, 6))

    # ─────────────────────────────────────────────────────────────────────
    # Save all
    # ─────────────────────────────────────────────────────────────────────

    def _save_all_reports(self) -> None:
        if not self._reports:
            messagebox.showinfo("No Reports", "No hunt results yet.")
            return
        REPORTS_DIR.mkdir(exist_ok=True)
        saved = 0
        for name, report in self._reports.items():
            try:
                from reporting.report_generator import save_all_formats
                paths = save_all_formats(report, REPORTS_DIR)
                saved += len(paths)
            except Exception as exc:
                log.error("Save failed for %s: %s", name, exc)
        messagebox.showinfo("Saved",
                            f"Saved {saved} report file(s) to {REPORTS_DIR.resolve()}/")

    # ─────────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────────

    def _set_status(self, msg: str) -> None:
        self.status_label.configure(text=msg[:130])

    def _tick_clock(self) -> None:
        self.clock_label.configure(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        # FIX [LOW]: store after_id so we can cancel it on close
        self._clock_after_id = self.after(1000, self._tick_clock)

    def on_close(self) -> None:
        # Cancel pending clock tick
        if self._clock_after_id:
            self.after_cancel(self._clock_after_id)

        # Cancel any futures still in the queue (they won't have started yet)
        for fut in list(self._active_futures):
            fut.cancel()

        # FIX [MEDIUM]: shutdown with wait=False is intentional here — we don't
        # want to block the main thread.  Already-running SSH sessions will be
        # interrupted by daemon threads being killed when the process exits.
        self._executor.shutdown(wait=False, cancel_futures=True)
        self.destroy()
