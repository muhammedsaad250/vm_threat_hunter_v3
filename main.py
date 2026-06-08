"""VM Threat Hunting Platform v2 — Entry Point — FIXED v3

FIXES:
  [MEDIUM] logging.basicConfig called before imports — if any imported module
           also calls basicConfig, the second call is silently ignored and the
           file handler may be dropped.  Fixed: explicit root logger setup.
  [LOW]    No .gitignore-style note on api_keys.json containing secrets.
           Added a runtime warning if the file is world-readable.
"""
import logging
import os
import stat
import sys
from pathlib import Path

# ── Logging setup (before any application imports) ──────────────────────────
LOG_FILE = Path("application.log")

root_logger = logging.getLogger()
root_logger.setLevel(logging.INFO)

_fmt = logging.Formatter("%(asctime)s  %(levelname)-8s  %(name)s  %(message)s")

_sh = logging.StreamHandler(sys.stdout)
_sh.setFormatter(_fmt)
root_logger.addHandler(_sh)

_fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
_fh.setFormatter(_fmt)
root_logger.addHandler(_fh)

log = logging.getLogger(__name__)


def _check_secrets_permissions() -> None:
    """Warn if api_keys.json is readable by others."""
    p = Path("api_keys.json")
    if not p.exists():
        return
    try:
        mode = p.stat().st_mode
        if mode & (stat.S_IRGRP | stat.S_IROTH):
            log.warning(
                "api_keys.json is readable by group/others (mode %s). "
                "Run: chmod 600 api_keys.json",
                oct(mode & 0o777),
            )
    except Exception:
        pass


def main() -> None:
    log.info("Starting VM Threat Hunting Dashboard v2")
    Path("reports").mkdir(exist_ok=True)
    Path("intel_cache").mkdir(exist_ok=True)
    _check_secrets_permissions()

    try:
        import customtkinter as ctk
    except ImportError:
        log.critical("customtkinter not installed. Run: pip install customtkinter")
        sys.exit(1)

    try:
        import fabric  # noqa: F401
    except ImportError:
        log.critical("fabric not installed. Run: pip install fabric")
        sys.exit(1)

    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")

    from gui.app import App
    app = App()
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()
    log.info("Application closed")


if __name__ == "__main__":
    main()
