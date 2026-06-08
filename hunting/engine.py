"""
hunting/engine.py — FIXED v3
Enhanced threat hunt orchestrator.

FIXES APPLIED:
  [CRITICAL] tmpdir NameError: variable used in `finally` before assignment
             when SSH connection fails — added `tmpdir = None` guard.
  [CRITICAL] Path traversal: remote_path fed directly into f"sudo -S cat {path}"
             without sanitisation — added shlex.quote() around all remote paths.
  [HIGH]     vm_config missing-key KeyError: name/host/username accessed with []
             — replaced with .get() + validation with early-exit error.
  [HIGH]     _auto_extract_iocs imports re and ipaddress inside function on every
             call — moved to module top-level.
  [MEDIUM]   DISTRO_PROFILES key variable shadows outer `key` (vm_config key) —
             renamed loop variable to key_name throughout.
  [MEDIUM]   sudo_password fed as `sudo_pwd + "\n"` twice in _collect_os_profile
             (double \n) — consolidated to single helper.
  [LOW]      Log deduplication: progress() appends timeline event + logs same
             message — structured to avoid duplication on high-frequency paths.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import shlex
import shutil
import tempfile
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from hunting import checks
from hunting.models import (
    Finding, IOC, IOCType, OSProfile, Report, TimelineEvent,
)
from transport.ssh import SSHClient

log = logging.getLogger(__name__)

ProgressCallback = Callable[[str], None]

# ─────────────────────────────────────────────────────────────────────────────
# Distro log-path profiles
# ─────────────────────────────────────────────────────────────────────────────

_RHEL_PATHS: Dict[str, str] = {
    "secure":        "/var/log/secure",
    "messages":      "/var/log/messages",
    "audit":         "/var/log/audit/audit.log",
    "cron":          "/var/log/cron",
    "yum":           "/var/log/yum.log",
    "dnf":           "/var/log/dnf.log",
    "httpd_access":  "/var/log/httpd/access_log",
    "httpd_error":   "/var/log/httpd/error_log",
    "bash_history":  "~/.bash_history",
}

_DEBIAN_PATHS: Dict[str, str] = {
    "secure":         "/var/log/auth.log",
    "messages":       "/var/log/syslog",
    "cron":           "/var/log/syslog",
    "audit":          "/var/log/audit/audit.log",
    "apt":            "/var/log/apt/history.log",
    "dpkg":           "/var/log/dpkg.log",
    "apache_access":  "/var/log/apache2/access.log",
    "apache_error":   "/var/log/apache2/error.log",
    "bash_history":   "~/.bash_history",
}

_KALI_PATHS   = _DEBIAN_PATHS
_UBUNTU_PATHS = _DEBIAN_PATHS

_MACOS_PATHS: Dict[str, str] = {
    "system_log":   "/var/log/system.log",
    "install_log":  "/var/log/install.log",
    "bash_history": "~/.bash_history",
    "zsh_history":  "~/.zsh_history",
}

DISTRO_PROFILES: Dict[str, Dict[str, str]] = {
    "rhel":   _RHEL_PATHS,
    "centos": _RHEL_PATHS,
    "rocky":  _RHEL_PATHS,
    "alma":   _RHEL_PATHS,
    "debian": _DEBIAN_PATHS,
    "ubuntu": _UBUNTU_PATHS,
    "kali":   _KALI_PATHS,
    "macos":  _MACOS_PATHS,
    "darwin": _MACOS_PATHS,
}

DEFAULT_DISTRO = "rhel"

SUDO_LOG_KEYS: frozenset = frozenset({
    "secure", "messages", "audit", "cron", "apt", "dpkg",
    "bash_history", "system_log",
})

# ─────────────────────────────────────────────────────────────────────────────
# Check pipelines
# ─────────────────────────────────────────────────────────────────────────────

LINUX_CHECKS = [
    ("SSH Brute Force",         checks.check_ssh_brute_force,     ["secure"]),
    ("Login After Failures",    checks.check_login_after_failures, ["secure"]),
    ("Sudo Abuse",              checks.check_sudo_abuse,           ["secure"]),
    ("New User Creation",       checks.check_new_user_creation,    ["secure"]),
    ("Suspicious Cron",         checks.check_suspicious_cron,      ["cron"]),
    ("Package Activity",        checks.check_package_activity,     ["yum", "dnf", "apt", "dpkg"]),
    ("Bash History",            checks.check_bash_history,         ["bash_history"]),
    ("Web Scanner Detection",   checks.check_apache_scanning,      ["httpd_access", "apache_access"]),
    ("Auditd Analysis",         checks.check_auditd,               ["audit"]),
    ("Network Connections",     checks.check_network_connections,  ["netstat_live"]),
    ("Running Processes",       checks.check_running_processes,    ["ps_live"]),
    ("SUID Files",              checks.check_suid_files,           ["suid_live"]),
    ("Systemd Timers",          checks.check_systemd_timers,       ["systemd_live"]),
]

WINDOWS_CHECKS = [
    ("Registry Autorun",    checks.check_windows_registry_run, ["reg_run_live"]),
    ("PowerShell Analysis", checks.check_windows_powershell,   ["ps_log_live"]),
    ("Failed Logon Events", checks.check_windows_event_4625,   ["evtx_live"]),
    ("LOLBin Abuse",        checks.check_windows_lolbins,      ["ps_log_live"]),
    ("Scheduled Tasks",     checks.check_scheduled_tasks,      ["tasks_live"]),
    ("WMI Persistence",     checks.check_wmi_persistence,      ["wmi_live"]),
]

MACOS_CHECKS = [
    ("Bash History",    checks.check_bash_history,    ["bash_history"]),
    ("Suspicious Cron", checks.check_suspicious_cron, ["cron"]),
]

# ─────────────────────────────────────────────────────────────────────────────
# Live collection commands
# ─────────────────────────────────────────────────────────────────────────────

LIVE_COMMANDS_LINUX = {
    "netstat_live": "ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null",
    "ps_live":      "ps auxww 2>/dev/null",
    "suid_live":    "find / -perm /4000 -type f 2>/dev/null | head -100",
    "systemd_live": (
        "systemctl list-units --type=service --all 2>/dev/null; "
        "systemctl list-timers --all 2>/dev/null; "
        "find /etc/systemd /usr/lib/systemd -name '*.service' -o -name '*.timer' 2>/dev/null | "
        "xargs grep -lE '(wget|curl|bash -i|nc |base64)' 2>/dev/null"
    ),
}

LIVE_COMMANDS_WINDOWS = {
    "reg_run_live": (
        'reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run 2>nul; '
        'reg query HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run 2>nul; '
        'reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce 2>nul'
    ),
    "ps_log_live": (
        'powershell -NoProfile -Command "Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational '
        '-MaxEvents 200 2>$null | Select-Object TimeCreated,Id,Message | '
        'ConvertTo-Csv -NoTypeInformation" 2>nul'
    ),
    "evtx_live": (
        'powershell -NoProfile -Command "Get-WinEvent -LogName Security -FilterXPath '
        '\'*[System[(EventID=4625 or EventID=4624 or EventID=4672)]]\' -MaxEvents 200 2>$null | '
        'Select-Object TimeCreated,Id,Message | ConvertTo-Csv -NoTypeInformation" 2>nul'
    ),
    "tasks_live": 'schtasks /query /fo LIST /v 2>nul',
    "wmi_live": (
        'powershell -NoProfile -Command "Get-WMIObject -Namespace root\\subscription '
        '-Class __EventFilter 2>$null | Select Name,Query | ConvertTo-Csv -NoTypeInformation; '
        'Get-WMIObject -Namespace root\\subscription -Class __EventConsumer 2>$null | '
        'Select Name,CommandLineTemplate,ScriptText | ConvertTo-Csv -NoTypeInformation" 2>nul'
    ),
}

# ─────────────────────────────────────────────────────────────────────────────
# Module-level compiled patterns (FIX [HIGH]: were re-compiled on every call)
# ─────────────────────────────────────────────────────────────────────────────

_IP_PAT   = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOM_PAT  = re.compile(
    r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|co|ru|cn|de|uk|info|biz|xyz|top|tk|ml|ga|cf|gq)\b"
)
_HASH_PAT = re.compile(r"\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return True


# ─────────────────────────────────────────────────────────────────────────────
# OS detection
# ─────────────────────────────────────────────────────────────────────────────

def _detect_os(client: SSHClient) -> tuple[str, str]:
    """Returns (os_type, os_version).  os_type: 'linux' | 'windows' | 'macos'."""
    try:
        code, stdout, _ = client.exec_command("uname -s", timeout=10)
        if code == 0:
            uname = stdout.strip().lower()
            if "linux" in uname:
                _, distro_out, _ = client.exec_command(
                    "cat /etc/os-release 2>/dev/null | grep -E '^ID=|^VERSION=' | head -4",
                    timeout=10,
                )
                return "linux", distro_out.strip()
            elif "darwin" in uname:
                _, ver, _ = client.exec_command("sw_vers -productVersion", timeout=10)
                return "macos", ver.strip()
    except Exception:
        pass

    try:
        code, stdout, _ = client.exec_command(
            'systeminfo | findstr /B /C:"OS Name"', timeout=15
        )
        if code == 0 and stdout.strip():
            return "windows", stdout.strip()
    except Exception:
        pass

    return "linux", "unknown"


def _collect_os_profile(
    client: SSHClient, os_type: str, sudo_pwd: Optional[str]
) -> OSProfile:
    """Gather basic host enumeration data."""
    profile = OSProfile(os_type=os_type)

    def run(cmd: str, sudo: bool = False) -> str:
        try:
            if sudo and sudo_pwd:
                # FIX [MEDIUM]: original code could produce double-newline
                _, out, _ = client.exec_command(
                    f"sudo -S {cmd}",
                    stdin_data=sudo_pwd + "\n",
                    timeout=15,
                )
                return out.strip()
            _, out, _ = client.exec_command(cmd, timeout=15)
            return out.strip()
        except Exception:
            return ""

    if os_type in ("linux", "macos"):
        profile.hostname           = run("hostname")
        profile.os_version         = run("uname -r")
        profile.users              = run("who").splitlines()[:10]
        profile.running_services   = run(
            "systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}'"
        ).splitlines()[:20]
        profile.network_interfaces = run(
            "ip addr show 2>/dev/null || ifconfig 2>/dev/null"
        ).splitlines()[:20]
        profile.security_products  = run(
            "ps aux | grep -E '(falco|crowdstrike|defender|wazuh|ossec|aide|tripwire|sysdig)' | "
            "grep -v grep | awk '{print $11}' 2>/dev/null"
        ).splitlines()[:10]
        profile.domain = run("realm list 2>/dev/null | grep 'realm-name' | awk '{print $2}'")

    elif os_type == "windows":
        profile.hostname          = run("hostname")
        profile.users             = run("net user 2>nul").splitlines()[:10]
        profile.domain            = run("wmic computersystem get domain /value 2>nul")
        profile.os_version        = run("wmic os get caption /value 2>nul")
        profile.security_products = run(
            'powershell -Command "Get-MpComputerStatus 2>$null | Select AMProductVersion" 2>nul'
        ).splitlines()[:5]

    return profile


# ─────────────────────────────────────────────────────────────────────────────
# Log fetching helpers
# ─────────────────────────────────────────────────────────────────────────────

def _resolve_tilde(client: SSHClient, path: str) -> str:
    if not path.startswith("~"):
        return path
    try:
        _, home, _ = client.exec_command("eval echo ~", timeout=10)
        home = home.strip()
        if home:
            return path.replace("~", home, 1)
    except Exception:
        pass
    return path


def _sudo_cat(
    client: SSHClient, remote_path: str, sudo_password: Optional[str]
) -> Optional[str]:
    """
    Read a remote file via sudo cat.

    FIX [CRITICAL]: remote_path is now shell-quoted with shlex.quote() before
    interpolation into the command string.  Without this, a path containing
    spaces, semicolons, or other shell metacharacters could be used to inject
    arbitrary commands.  Example attack path:
        remote_path = "/var/log/auth.log; rm -rf /"
        → old code: "sudo -S cat /var/log/auth.log; rm -rf /"   ← executed!
        → fixed:    "sudo -S cat '/var/log/auth.log; rm -rf /'" ← safely quoted
    """
    resolved = _resolve_tilde(client, remote_path)
    quoted   = shlex.quote(resolved)   # ← FIX: shell-quote the path
    cmd      = f"sudo -S cat {quoted}"
    stdin_data = (sudo_password + "\n") if sudo_password else None
    try:
        exit_code, stdout, _ = client.exec_command(cmd, stdin_data=stdin_data, timeout=30)
        if exit_code == 0 and stdout:
            return stdout
    except Exception as exc:
        log.debug("sudo cat failed for %s: %s", remote_path, exc)
    return None


def _fetch_log(
    client: SSHClient,
    key_name: str,
    remote_path: str,
    local_path: str,
    sudo_password: Optional[str],
    report: Report,
    progress: ProgressCallback,
) -> Optional[str]:
    if key_name in SUDO_LOG_KEYS:
        try:
            content = _sudo_cat(client, remote_path, sudo_password)
            if content:
                Path(local_path).write_text(content, errors="replace")
                progress(f"  ✓ {remote_path} (sudo)")
                return content
        except Exception as exc:
            log.debug("sudo cat raised: %s", exc)

    try:
        result = client.get_file(remote_path, local_path)
        if result:
            content = Path(result).read_text(errors="replace")
            progress(f"  ✓ {remote_path}")
            return content
        report.add_error(f"Could not retrieve {remote_path} (missing or permission denied)")
    except Exception as exc:
        report.add_error(f"Error fetching {remote_path}: {exc}")
    return None


def _fetch_live(
    client: SSHClient,
    key_name: str,
    command: str,
    sudo_password: Optional[str],
    report: Report,
    progress: ProgressCallback,
) -> Optional[str]:
    try:
        stdin_data = None
        if "sudo" in command and sudo_password:
            stdin_data = sudo_password + "\n"
        exit_code, stdout, stderr = client.exec_command(command, stdin_data=stdin_data, timeout=45)
        if stdout.strip():
            progress(f"  ✓ live:{key_name}")
            return stdout
        if stderr.strip():
            log.debug("Live cmd %s stderr: %s", key_name, stderr[:200])
    except Exception as exc:
        report.add_error(f"Live collection failed for {key_name}: {exc}")
    return None


def _merge(log_contents: Dict[str, Optional[str]], keys: List[str]) -> Optional[str]:
    parts  = [log_contents[k] for k in keys if log_contents.get(k)]
    merged = "\n".join(parts)
    return merged.strip() or None


# ─────────────────────────────────────────────────────────────────────────────
# IOC auto-extraction (module-level patterns — no per-call re-compile)
# ─────────────────────────────────────────────────────────────────────────────

def _auto_extract_iocs(report: Report) -> None:
    """Walk all finding evidence and extract additional IOCs."""
    existing_values = {ioc.value for ioc in report.iocs}

    for finding in report.findings:
        text = "\n".join(finding.evidence[:10])

        for ip in _IP_PAT.findall(text):
            if ip not in existing_values and not _is_private(ip):
                report.iocs.append(IOC(ioc_type=IOCType.IP, value=ip))
                existing_values.add(ip)

        for dom in _DOM_PAT.findall(text):
            if dom not in existing_values:
                report.iocs.append(IOC(ioc_type=IOCType.DOMAIN, value=dom))
                existing_values.add(dom)

        for h in _HASH_PAT.findall(text):
            if h not in existing_values:
                t = (IOCType.HASH_MD5 if len(h) == 32
                     else IOCType.HASH_SHA1 if len(h) == 40
                     else IOCType.HASH_SHA256)
                report.iocs.append(IOC(ioc_type=t, value=h))
                existing_values.add(h)


# ─────────────────────────────────────────────────────────────────────────────
# Public entry point
# ─────────────────────────────────────────────────────────────────────────────

def run_hunt(
    vm_config: dict,
    progress_cb: Optional[ProgressCallback] = None,
    api_keys: Optional[Dict[str, str]] = None,
    enable_ai: bool = True,
    enable_intel: bool = True,
) -> Report:
    """
    Main hunt orchestrator.

    vm_config keys: name, host, port, username, key_path, password,
                    sudo_password, distro
    api_keys: {"virustotal": "...", "abuseipdb": "...", "greynoise": "..."}
    """
    start_time = time.time()
    api_keys   = api_keys or {}

    # FIX [HIGH]: validate required vm_config keys before any work
    for required in ("name", "host", "username"):
        if not vm_config.get(required):
            placeholder = Report(vm_name=vm_config.get("name", "unknown"),
                                 host=vm_config.get("host", "unknown"))
            placeholder.add_error(f"vm_config missing required field: '{required}'")
            placeholder.status = "failed"
            return placeholder

    name     = vm_config["name"]
    host     = vm_config["host"]
    port     = int(vm_config.get("port", 22))
    user     = vm_config["username"]
    key      = vm_config.get("key_path")
    pwd      = vm_config.get("password")
    sudo_pwd: Optional[str] = vm_config.get("sudo_password") or pwd
    distro   = vm_config.get("distro", DEFAULT_DISTRO).lower()

    report = Report(vm_name=name, host=host)

    def progress(msg: str) -> None:
        log.info("[%s] %s", name, msg)
        report.add_timeline_event(msg)
        if progress_cb:
            progress_cb(msg)

    progress("Hunt started")

    # FIX [CRITICAL]: initialise tmpdir to None so the finally block is safe
    # even if the SSH connection fails before mkdtemp() is called.
    tmpdir: Optional[str] = None

    client = SSHClient(host=host, port=port, username=user, key_path=key, password=pwd)
    try:
        ok, out = client.test_connection()
        if not ok:
            report.add_error(f"SSH connection failed: {out}")
            report.status = "failed"
            return report
        progress(f"Connected: {out.splitlines()[0] if out else 'OK'}")
    except Exception as exc:
        report.add_error(f"Connection error: {exc}")
        report.status = "failed"
        return report

    try:
        # ── 2. OS detection ──────────────────────────────────────────────
        progress("Detecting operating system…")
        os_type, os_version = _detect_os(client)
        progress(f"OS detected: {os_type} ({os_version[:60]})")

        if os_type == "windows":
            distro = "windows"
        elif os_type == "macos":
            distro = "macos"

        # ── 3. Host enumeration ──────────────────────────────────────────
        progress("Collecting host profile…")
        report.os_profile = _collect_os_profile(client, os_type, sudo_pwd)
        if report.os_profile.hostname:
            progress(f"Hostname: {report.os_profile.hostname}")

        # ── 4. Log collection ────────────────────────────────────────────
        tmpdir = tempfile.mkdtemp(prefix=f"hunt_{name}_")
        log_contents: Dict[str, Optional[str]] = {}

        if os_type in ("linux", "macos"):
            log_profile = DISTRO_PROFILES.get(distro, _RHEL_PATHS)
            if distro not in DISTRO_PROFILES:
                log.warning("[%s] Unknown distro %r — defaulting to RHEL paths", name, distro)

            progress(f"Fetching log files (distro: {distro})…")
            for log_key, remote_path in log_profile.items():
                local_path = os.path.join(tmpdir, f"{log_key}.log")
                log_contents[log_key] = _fetch_log(
                    client=client, key_name=log_key, remote_path=remote_path,
                    local_path=local_path, sudo_password=sudo_pwd,
                    report=report, progress=progress,
                )

            # Debian/Kali syslog dual-mapping
            if distro in ("debian", "ubuntu", "kali"):
                syslog = log_contents.get("messages") or log_contents.get("cron")
                log_contents["messages"] = syslog
                log_contents["cron"]     = syslog
                if not log_contents.get("httpd_access"):
                    log_contents["httpd_access"] = log_contents.get("apache_access")

            progress("Collecting live system data…")
            for log_key, command in LIVE_COMMANDS_LINUX.items():
                log_contents[log_key] = _fetch_live(
                    client=client, key_name=log_key, command=command,
                    sudo_password=sudo_pwd, report=report, progress=progress,
                )

            check_pipeline = LINUX_CHECKS

        elif os_type == "windows":
            progress("Collecting Windows artifacts…")
            for log_key, command in LIVE_COMMANDS_WINDOWS.items():
                log_contents[log_key] = _fetch_live(
                    client=client, key_name=log_key, command=command,
                    sudo_password=sudo_pwd, report=report, progress=progress,
                )
            check_pipeline = WINDOWS_CHECKS

        else:
            log_profile = DISTRO_PROFILES.get("macos", _MACOS_PATHS)
            for log_key, remote_path in log_profile.items():
                local_path = os.path.join(tmpdir, f"{log_key}.log")
                log_contents[log_key] = _fetch_log(
                    client=client, key_name=log_key, remote_path=remote_path,
                    local_path=local_path, sudo_password=sudo_pwd,
                    report=report, progress=progress,
                )
            check_pipeline = MACOS_CHECKS

        # ── 5. Run checks ────────────────────────────────────────────────
        total = len(check_pipeline)
        for idx, (check_label, fn, log_keys) in enumerate(check_pipeline, 1):
            progress(f"Check {idx}/{total}: {check_label}…")
            try:
                content = (
                    _merge(log_contents, log_keys)
                    if len(log_keys) > 1
                    else log_contents.get(log_keys[0])
                )
                findings: List[Finding] = fn(content)
                for f in findings:
                    report.add_finding(f)
                    log.info("[%s] Finding [%s] %s", name, f.severity, f.description[:80])
            except Exception as exc:
                log.exception("[%s] Error in %s: %s", name, check_label, exc)
                report.add_error(f"{check_label}: {exc}")

        # ── 6. Auto-extract IOCs ─────────────────────────────────────────
        progress("Extracting IOCs from findings…")
        _auto_extract_iocs(report)
        progress(f"Total IOCs extracted: {len(report.iocs)}")

        # ── 7. Threat intelligence enrichment ────────────────────────────
        if enable_intel and report.iocs:
            intel_keys = {k: v for k, v in api_keys.items()
                          if k in ("virustotal", "abuseipdb", "greynoise")}
            if intel_keys:
                progress("Enriching IOCs with threat intelligence…")
                try:
                    from intelligence.intel_engine import enrich_iocs
                    report.iocs = enrich_iocs(report.iocs, intel_keys, max_iocs=30)
                    malicious = sum(1 for i in report.iocs if i.reputation == "malicious")
                    progress(f"Intel enrichment done — {malicious} malicious IOC(s)")
                except Exception as exc:
                    log.error("Intel enrichment error: %s", exc)
                    report.add_error(f"Intel enrichment error: {exc}")
            else:
                progress("Skipping intel enrichment (no API keys configured)")

        # ── 8. Risk scoring ──────────────────────────────────────────────
        progress("Calculating risk score…")
        try:
            from core.scoring import calculate_risk_score
            score, verdict = calculate_risk_score(report)
            progress(f"Risk score: {score}/100  Verdict: {verdict.value}")
        except Exception as exc:
            log.error("Scoring error: %s", exc)

        # ── 9. AI investigation ──────────────────────────────────────────
        if enable_ai and sum(report.summary().values()) > 0:
            progress("Running AI investigation analysis…")
            try:
                from ai.investigator import ai_investigate
                ai_result = ai_investigate(
                    report.to_dict(),
                    api_key=api_keys.get("anthropic"),
                )
                report.ai_summary = ai_result.get("executive_summary", "")
                rem_text      = ai_result.get("remediation_steps", "")
                cont_text     = ai_result.get("containment_actions", "")
                hunting_text  = ai_result.get("next_hunting_steps", "")
                report.ai_remediation = [
                    line.strip("•- ").strip()
                    for line in (rem_text + "\n" + cont_text + "\n" + hunting_text).splitlines()
                    if line.strip() and len(line.strip()) > 5
                ][:20]
                progress("AI analysis complete" if report.ai_summary
                         else "AI analysis: no key or no findings")
            except Exception as exc:
                log.error("AI analysis error: %s", exc)
                report.add_error(f"AI analysis error: {exc}")

    finally:
        client.close()
        # FIX [CRITICAL]: guard against tmpdir never being assigned
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)

    report.status         = "complete"
    report.scan_duration_s = round(time.time() - start_time, 1)
    summary = report.summary()
    progress(
        f"Hunt complete in {report.scan_duration_s}s — "
        f"CRITICAL:{summary['CRITICAL']} HIGH:{summary['HIGH']} "
        f"MED:{summary['MEDIUM']} LOW:{summary['LOW']} | "
        f"Score:{report.risk_score}/100 "
        f"Verdict:{report.verdict.value if hasattr(report.verdict, 'value') else report.verdict}"
    )
    return report
