"""
hunting/checks.py
Enhanced threat hunting check functions.

Each check receives log/artifact content and returns a list of Finding objects.
All findings are enriched with:
  • MITRE ATT&CK technique mappings
  • Extracted IOCs
  • Remediation guidance
  • Platform tag
  • Risk score contribution
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import List, Optional

from hunting.models import Finding, IOC, IOCType, MITRETechnique

# ─────────────────────────────────────────────────────────────────────────────
# Shared constants
# ─────────────────────────────────────────────────────────────────────────────

PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

KNOWN_ADMINS         = {"root", "analyst", "sysadmin", "admin"}
KNOWN_SERVICE_ACCTS  = {"root", "cron", "daemon", "www-data", "nobody", "sshd"}

SUSPICIOUS_COMMANDS = [
    r"\bnc\b", r"\bncat\b", r"\bnetcat\b", r"curl\s", r"wget\s",
    r"chmod\s+(?:777|\+x)", r"chattr\s", r"\bbase64\b",
    r"bash\s+-i", r"python3?\s+-c", r"perl\s+-e", r"/dev/tcp",
    r"\bsocat\b", r"\bmsfvenom\b", r"\bmsf\b", r"mkfifo\s",
    r"\\x[0-9a-fA-F]{2}", r"eval\s*\$\(", r"exec\s+\d+<>",
]

SCANNER_AGENTS = [
    "sqlmap", "nikto", "dirbuster", "masscan", "nmap", "zgrab",
    "gobuster", "wfuzz", "hydra", "dirb ", "burpsuite", "acunetix",
    "openvas", "zap", "skipfish", "joomscan", "wpscan", "metasploit",
]

# LOLBAS / LOLBins often abused
LOLBINS = [
    "certutil", "bitsadmin", "mshta", "wscript", "cscript",
    "regsvr32", "rundll32", "installutil", "msiexec", "cmstp",
    "odbcconf", "pcalua", "regasm", "regsvcs", "ieexec",
]

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETS)
    except ValueError:
        return False


def _extract_ips(text: str) -> List[str]:
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    return [ip for ip in ips if _looks_like_ip(ip)]


def _looks_like_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _extract_domains(text: str) -> List[str]:
    return re.findall(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|io|co|ru|cn|de|uk|info|biz|xyz|top|tk|ml|ga|cf|gq)\b",
        text,
    )


def _extract_hashes(text: str) -> dict:
    """Return {"md5": [...], "sha1": [...], "sha256": [...]}."""
    return {
        "md5":    re.findall(r"\b[0-9a-fA-F]{32}\b", text),
        "sha1":   re.findall(r"\b[0-9a-fA-F]{40}\b", text),
        "sha256": re.findall(r"\b[0-9a-fA-F]{64}\b", text),
    }


def _safe_lines(content: Optional[str]) -> List[str]:
    return content.splitlines() if content else []


def _mitre(tid: str, name: str, tactic: str) -> MITRETechnique:
    return MITRETechnique(
        technique_id=tid,
        technique_name=name,
        tactic=tactic,
        url=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}",
    )


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════  LINUX / UNIX  CHECKS  ═══════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────

def check_ssh_brute_force(secure_log: Optional[str]) -> List[Finding]:
    """Detect >5 failed SSH logins from the same IP."""
    findings: List[Finding] = []
    ip_failures: dict[str, List[str]] = defaultdict(list)
    pattern = re.compile(r"Failed password.*?from\s+(\d{1,3}(?:\.\d{1,3}){3})")

    for line in _safe_lines(secure_log):
        m = pattern.search(line)
        if m:
            ip_failures[m.group(1)].append(line)

    for ip, evidence in ip_failures.items():
        if len(evidence) > 5:
            severity = "MEDIUM" if _is_private_ip(ip) else "HIGH"
            iocs = [IOC(ioc_type=IOCType.IP, value=ip)]
            findings.append(Finding(
                severity=severity,
                check_name="SSH Brute Force",
                description=(
                    f"{len(evidence)} failed SSH login attempts from {ip} "
                    f"({'private' if _is_private_ip(ip) else 'public'} IP)"
                ),
                evidence=evidence[:30],
                iocs=iocs,
                mitre_techniques=[_mitre("T1110.001", "Password Guessing", "Credential Access")],
                remediation=[
                    "Block the source IP via iptables / firewalld.",
                    "Enable fail2ban for sshd.",
                    "Disable password authentication; enforce key-based auth.",
                    "Restrict SSH access to management VLAN only.",
                ],
                tags=["brute-force", "ssh", "credential-access"],
                risk_score=35,
                platform="linux",
            ))
    return findings


def check_login_after_failures(secure_log: Optional[str]) -> List[Finding]:
    """Accepted login from IP that had 3+ prior failures — credential stuffing."""
    findings: List[Finding] = []
    fail_pat = re.compile(r"Failed password.*?from\s+(\d{1,3}(?:\.\d{1,3}){3})")
    ok_pat   = re.compile(r"Accepted (?:password|publickey).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})")

    failures:  dict[str, List[str]] = defaultdict(list)
    successes: dict[str, List[str]] = defaultdict(list)

    for line in _safe_lines(secure_log):
        m = fail_pat.search(line)
        if m:
            failures[m.group(1)].append(line)
            continue
        m = ok_pat.search(line)
        if m:
            successes[m.group(1)].append(line)

    for ip, ok_lines in successes.items():
        prior = failures.get(ip, [])
        if len(prior) >= 3:
            findings.append(Finding(
                severity="HIGH",
                check_name="Login After Failures — Likely Credential Stuffing",
                description=(
                    f"Successful login from {ip} after {len(prior)} failures — "
                    "possible brute-force success or credential stuffing"
                ),
                evidence=prior[-10:] + ok_lines,
                iocs=[IOC(ioc_type=IOCType.IP, value=ip)],
                mitre_techniques=[
                    _mitre("T1110.004", "Credential Stuffing", "Credential Access"),
                    _mitre("T1078",     "Valid Accounts",       "Persistence"),
                ],
                remediation=[
                    "Immediately reset credentials for affected accounts.",
                    "Investigate all actions performed by that IP post-login.",
                    "Enable MFA for SSH (e.g. Google Authenticator PAM module).",
                ],
                tags=["credential-access", "initial-access"],
                risk_score=55,
                platform="linux",
            ))
    return findings


def check_sudo_abuse(secure_log: Optional[str]) -> List[Finding]:
    """Detect unauthorized sudo usage and sudo authentication failures."""
    findings: List[Finding] = []
    not_in_sudoers = re.compile(r"NOT in sudoers|user NOT in sudoers", re.I)
    sudo_fail      = re.compile(r"sudo.*pam_unix.*authentication failure", re.I)
    sudo_cmd       = re.compile(r"sudo:\s+(\w+)\s+:.*?COMMAND=(.+)", re.I)

    unauthorized: List[str] = []
    failures:     List[str] = []
    abuse:        List[str] = []

    for line in _safe_lines(secure_log):
        if not_in_sudoers.search(line):
            unauthorized.append(line)
        elif sudo_fail.search(line):
            failures.append(line)
        else:
            m = sudo_cmd.search(line)
            if m and m.group(1).lower() not in KNOWN_ADMINS:
                abuse.append(line)

    mitre = [
        _mitre("T1548.003", "Sudo and Sudo Caching",     "Privilege Escalation"),
        _mitre("T1078",     "Valid Accounts",             "Defense Evasion"),
    ]
    remediation = [
        "Review /etc/sudoers and remove unnecessary privileges.",
        "Implement sudo logging with auditd.",
        "Apply principle of least privilege.",
    ]
    if unauthorized:
        findings.append(Finding(
            severity="HIGH", check_name="Sudo — Not in Sudoers",
            description=f"User attempted sudo but is NOT in sudoers ({len(unauthorized)} events)",
            evidence=unauthorized, mitre_techniques=mitre, remediation=remediation,
            tags=["privilege-escalation"], risk_score=40, platform="linux",
        ))
    if failures:
        findings.append(Finding(
            severity="HIGH", check_name="Sudo Auth Failure",
            description=f"Sudo PAM authentication failures ({len(failures)} events)",
            evidence=failures, mitre_techniques=mitre, remediation=remediation,
            tags=["privilege-escalation"], risk_score=30, platform="linux",
        ))
    if abuse:
        findings.append(Finding(
            severity="HIGH", check_name="Sudo by Non-Admin User",
            description=f"Sudo commands by users outside known admins list ({len(abuse)} events)",
            evidence=abuse, mitre_techniques=mitre, remediation=remediation,
            tags=["privilege-escalation"], risk_score=35, platform="linux",
        ))
    return findings


def check_new_user_creation(secure_log: Optional[str]) -> List[Finding]:
    """Detect useradd / groupadd / usermod — persistence via new accounts."""
    pattern  = re.compile(r"\b(useradd|groupadd|usermod|new user|new group)\b", re.I)
    evidence = [l for l in _safe_lines(secure_log) if pattern.search(l)]
    if not evidence:
        return []
    return [Finding(
        severity="HIGH",
        check_name="New User / Group Account Created",
        description=f"Account creation activity detected ({len(evidence)} events) — possible persistence",
        evidence=evidence,
        mitre_techniques=[
            _mitre("T1136.001", "Local Account", "Persistence"),
        ],
        remediation=[
            "Audit /etc/passwd and /etc/group for unauthorized accounts.",
            "Remove any accounts not part of the approved baseline.",
            "Enable auditd rules for useradd/usermod/groupadd syscalls.",
        ],
        tags=["persistence", "account-creation"],
        risk_score=50,
        platform="linux",
    )]


def check_suspicious_cron(cron_log: Optional[str]) -> List[Finding]:
    """Detect persistence via cron with suspicious payload commands."""
    findings: List[Finding] = []
    suspicious = re.compile(
        r"(wget|curl|bash\s+-[ci]|nc\b|ncat|python\s+-c|perl\s+-e|/dev/tcp|base64|mkfifo)",
        re.I,
    )
    odd_hour = re.compile(r"\b(0[0-5]):\d{2}:\d{2}\b")

    sus_ev:  List[str] = []
    odd_ev:  List[str] = []

    for line in _safe_lines(cron_log):
        if suspicious.search(line):
            sus_ev.append(line)
        elif odd_hour.search(line):
            odd_ev.append(line)

    mitre = [_mitre("T1053.003", "Cron", "Persistence")]
    if sus_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Suspicious Cron Commands",
            description=f"Cron entries contain suspicious payloads (wget/curl/nc/etc) — {len(sus_ev)} events",
            evidence=sus_ev, mitre_techniques=mitre,
            remediation=[
                "Audit all crontabs: crontab -l -u <user>; cat /etc/cron.*",
                "Remove unauthorized cron entries immediately.",
                "Monitor /var/spool/cron with inotifywait or auditd.",
            ],
            tags=["persistence", "cron", "execution"],
            risk_score=55, platform="linux",
        ))
    if odd_ev:
        findings.append(Finding(
            severity="MEDIUM", check_name="Cron Jobs at Odd Hours (00:00–05:59)",
            description=f"Cron activity between midnight and 06:00 — {len(odd_ev)} events",
            evidence=odd_ev, mitre_techniques=mitre,
            remediation=["Investigate and verify legitimacy of off-hours cron jobs."],
            tags=["persistence", "cron"],
            risk_score=20, platform="linux",
        ))
    return findings


def check_package_activity(pkg_log: Optional[str]) -> List[Finding]:
    """Detect suspicious package installs (attacker toolkits) in package manager logs."""
    findings: List[Finding] = []
    install_pat = re.compile(r"(Installed|Erased|Removed|Updated|install|remove|upgrade):\s*(\S+)", re.I)
    suspicious_pkgs = re.compile(
        r"\b(netcat|ncat|socat|nmap|masscan|tcpdump|hydra|john|hashcat|"
        r"mimikatz|empire|cobalt|cobaltstrike|metasploit|beef|aircrack)\b",
        re.I,
    )

    install_ev:    List[str] = []
    suspicious_ev: List[str] = []

    for line in _safe_lines(pkg_log):
        if install_pat.search(line):
            install_ev.append(line)
            if suspicious_pkgs.search(line):
                suspicious_ev.append(line)

    if suspicious_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Attacker Toolkit Package Installed",
            description=f"Known attacker tools detected in package logs ({len(suspicious_ev)} events)",
            evidence=suspicious_ev,
            mitre_techniques=[_mitre("T1072", "Software Deployment Tools", "Execution")],
            remediation=[
                "Remove the offending packages immediately.",
                "Investigate who authorized the installation and when.",
                "Check for related malicious processes still running.",
            ],
            tags=["execution", "tools", "malware"],
            risk_score=65, platform="linux",
        ))
    if install_ev and not suspicious_ev:
        findings.append(Finding(
            severity="MEDIUM", check_name="Package Install / Remove Activity",
            description=f"Package management activity detected ({len(install_ev)} events) — review for unauthorized changes",
            evidence=install_ev[:20],
            mitre_techniques=[_mitre("T1072", "Software Deployment Tools", "Execution")],
            remediation=["Verify all package changes are in the change management system."],
            tags=["execution", "software"],
            risk_score=15, platform="linux",
        ))
    return findings


def check_bash_history(history_content: Optional[str]) -> List[Finding]:
    """Detect offensive commands in shell history."""
    pattern  = re.compile("|".join(SUSPICIOUS_COMMANDS), re.I)
    evidence = [l for l in _safe_lines(history_content) if pattern.search(l)]
    if not evidence:
        return []

    # Extract IPs and domains from history
    all_text = "\n".join(evidence)
    ips      = [IOC(IOCType.IP,     ip)  for ip  in _extract_ips(all_text)     if not _is_private_ip(ip)]
    domains  = [IOC(IOCType.DOMAIN, d)   for d   in _extract_domains(all_text)]

    return [Finding(
        severity="HIGH",
        check_name="Suspicious Shell History",
        description=f"Shell history contains offensive commands ({len(evidence)} matches)",
        evidence=evidence,
        iocs=ips + domains,
        mitre_techniques=[
            _mitre("T1059.004", "Unix Shell",               "Execution"),
            _mitre("T1552.003", "Bash History",             "Credential Access"),
        ],
        remediation=[
            "Investigate all suspicious commands in context.",
            "Review for downloaded payloads or lateral movement.",
            "Check for persistence mechanisms set up via those commands.",
        ],
        tags=["execution", "defense-evasion"],
        risk_score=50, platform="linux",
    )]


def check_apache_scanning(access_log: Optional[str]) -> List[Finding]:
    """Detect scanning tools and directory enumeration in web server logs."""
    findings: List[Finding] = []
    agent_pat     = re.compile("|".join(re.escape(a) for a in SCANNER_AGENTS), re.I)
    not_found_pat = re.compile(r'" 404 ')
    sqli_pat      = re.compile(r"(union\s+select|select.*from|insert\s+into|drop\s+table|'--|\bOR\s+1=1)", re.I)
    lfi_pat       = re.compile(r"\.\./|%2e%2e%2f|etc/passwd|etc/shadow", re.I)

    scanner_ev:   List[str] = []
    not_found_ip: dict[str, int] = defaultdict(int)
    sqli_ev:      List[str] = []
    lfi_ev:       List[str] = []

    for line in _safe_lines(access_log):
        if agent_pat.search(line):
            scanner_ev.append(line)
        if not_found_pat.search(line):
            ips = _extract_ips(line)
            if ips:
                not_found_ip[ips[0]] += 1
        if sqli_pat.search(line):
            sqli_ev.append(line)
        if lfi_pat.search(line):
            lfi_ev.append(line)

    mitre_web = [_mitre("T1595.003", "Wordlist Scanning", "Reconnaissance")]
    if scanner_ev:
        ips = [IOC(IOCType.IP, ip) for ip in {i for l in scanner_ev[:10] for i in _extract_ips(l) if not _is_private_ip(i)}]
        findings.append(Finding(
            severity="MEDIUM", check_name="Web Scanner User-Agent Detected",
            description=f"Known scanning tool user-agents in web logs ({len(scanner_ev)} hits)",
            evidence=scanner_ev[:30], iocs=ips, mitre_techniques=mitre_web,
            remediation=["Block scanner source IPs. Review for successful exploitation."],
            tags=["reconnaissance", "scanning"], risk_score=25, platform="linux",
        ))

    heavy_scanners = [ip for ip, cnt in not_found_ip.items() if cnt >= 20]
    if heavy_scanners:
        ev = [f"[{ip}] {not_found_ip[ip]} × 404 responses — directory enumeration" for ip in heavy_scanners]
        iocs = [IOC(IOCType.IP, ip) for ip in heavy_scanners if not _is_private_ip(ip)]
        findings.append(Finding(
            severity="MEDIUM", check_name="Excessive 404s — Directory Brute-Force",
            description=f"{len(heavy_scanners)} IP(s) generating 20+ 404 responses",
            evidence=ev, iocs=iocs, mitre_techniques=mitre_web,
            remediation=["Implement rate-limiting. Review for successful hits within the 404 storm."],
            tags=["reconnaissance"], risk_score=20, platform="linux",
        ))

    if sqli_ev:
        findings.append(Finding(
            severity="HIGH", check_name="SQL Injection Attempt Detected",
            description=f"SQL injection patterns in web logs ({len(sqli_ev)} events)",
            evidence=sqli_ev[:20],
            mitre_techniques=[_mitre("T1190", "Exploit Public-Facing Application", "Initial Access")],
            remediation=["Validate all query parameters. Review DB logs for successful injection."],
            tags=["initial-access", "web-attack", "sqli"], risk_score=60, platform="linux",
        ))

    if lfi_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Local File Inclusion Attempt Detected",
            description=f"Path traversal / LFI patterns in web logs ({len(lfi_ev)} events)",
            evidence=lfi_ev[:20],
            mitre_techniques=[_mitre("T1190", "Exploit Public-Facing Application", "Initial Access")],
            remediation=["Sanitize all file path inputs. Check for exposed sensitive files."],
            tags=["initial-access", "web-attack", "lfi"], risk_score=60, platform="linux",
        ))
    return findings


def check_auditd(audit_log: Optional[str]) -> List[Finding]:
    """Detect privilege escalation and auth failures via auditd."""
    findings: List[Finding] = []
    priv_esc  = re.compile(r'comm="(sudo|su)".*success=yes', re.I)
    auth_fail = re.compile(r'type=USER_AUTH.*res=failed', re.I)
    ptrace    = re.compile(r'syscall=101|PTRACE', re.I)      # ptrace injection
    execve    = re.compile(r'type=EXECVE.*"nc"|"ncat"|"socat"|"python".*"-c"', re.I)

    esc_ev  = [l for l in _safe_lines(audit_log) if priv_esc.search(l)]
    fail_ev = [l for l in _safe_lines(audit_log) if auth_fail.search(l)]
    pt_ev   = [l for l in _safe_lines(audit_log) if ptrace.search(l)]
    exec_ev = [l for l in _safe_lines(audit_log) if execve.search(l)]

    if esc_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Auditd — Privilege Escalation (sudo/su)",
            description=f"Successful privilege escalation recorded ({len(esc_ev)} events)",
            evidence=esc_ev[:20],
            mitre_techniques=[_mitre("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation")],
            remediation=["Investigate which users escalated and what commands were run."],
            tags=["privilege-escalation"], risk_score=45, platform="linux",
        ))
    if fail_ev:
        findings.append(Finding(
            severity="MEDIUM", check_name="Auditd — Authentication Failures",
            description=f"USER_AUTH failures in auditd ({len(fail_ev)} events)",
            evidence=fail_ev[:20],
            mitre_techniques=[_mitre("T1110", "Brute Force", "Credential Access")],
            remediation=["Correlate with network connections to identify attacker IP."],
            tags=["credential-access"], risk_score=20, platform="linux",
        ))
    if pt_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Auditd — Ptrace / Process Injection Detected",
            description=f"Ptrace syscall activity recorded ({len(pt_ev)} events) — possible process injection",
            evidence=pt_ev[:20],
            mitre_techniques=[_mitre("T1055.008", "Ptrace System Calls", "Defense Evasion")],
            remediation=["Isolate host. Perform memory forensics on involved processes."],
            tags=["defense-evasion", "process-injection"], risk_score=70, platform="linux",
        ))
    if exec_ev:
        findings.append(Finding(
            severity="HIGH", check_name="Auditd — Suspicious Execve (reverse-shell tools)",
            description=f"Suspicious process executions logged by auditd ({len(exec_ev)} events)",
            evidence=exec_ev[:20],
            mitre_techniques=[_mitre("T1059.004", "Unix Shell", "Execution")],
            remediation=["Identify and kill malicious processes. Search for C2 beacons."],
            tags=["execution"], risk_score=65, platform="linux",
        ))
    return findings


def check_network_connections(netstat_output: Optional[str]) -> List[Finding]:
    """Analyse active connections for C2 indicators and suspicious listeners."""
    findings: List[Finding] = []
    suspicious_ports = {4444, 4445, 1337, 31337, 6666, 8888, 9999, 12345}
    high_risk_states = {"ESTABLISHED", "LISTEN"}
    external_ips: List[str] = []

    for line in _safe_lines(netstat_output):
        ips = _extract_ips(line)
        for ip in ips:
            if not _is_private_ip(ip) and ip not in ("0.0.0.0", "127.0.0.1"):
                external_ips.append(ip)

        # Check for common C2 ports
        ports = re.findall(r":(\d{4,5})\s", line)
        for port_str in ports:
            port = int(port_str)
            if port in suspicious_ports and any(s in line for s in high_risk_states):
                findings.append(Finding(
                    severity="HIGH",
                    check_name=f"Suspicious Port {port} Active Connection",
                    description=f"Active network connection on known C2/backdoor port {port}",
                    evidence=[line.strip()],
                    iocs=[IOC(IOCType.IP, ip) for ip in ips if not _is_private_ip(ip)],
                    mitre_techniques=[_mitre("T1571", "Non-Standard Port", "Command and Control")],
                    remediation=[
                        f"Immediately investigate process listening/connecting on port {port}.",
                        "Use lsof -i to identify the owning process.",
                        "Check for C2 framework signatures (Cobalt Strike, Metasploit).",
                    ],
                    tags=["command-and-control", "network"],
                    risk_score=70, platform="linux",
                ))

    # Unique public IPs seen in connections
    unique_ext = list(set(external_ips))
    if len(unique_ext) > 20:
        findings.append(Finding(
            severity="MEDIUM",
            check_name="Unusual Volume of External Connections",
            description=f"{len(unique_ext)} unique external IPs in network connections — investigate for beaconing",
            evidence=unique_ext[:30],
            iocs=[IOC(IOCType.IP, ip) for ip in unique_ext[:20]],
            mitre_techniques=[_mitre("T1071", "Application Layer Protocol", "Command and Control")],
            remediation=["Review connections with threat intel feeds. Block known-bad IPs."],
            tags=["command-and-control", "beaconing"],
            risk_score=35, platform="linux",
        ))
    return findings


def check_running_processes(ps_output: Optional[str]) -> List[Finding]:
    """Detect suspicious process names and possible reverse shells."""
    findings: List[Finding] = []
    reverse_shell = re.compile(
        r"\b(nc\s|ncat\s|bash\s+-i|python.*-c|perl.*-e|socat\s|"
        r"php.*-r|ruby.*-e)\b.*(/dev/tcp|/dev/udp|\d+\.\d+\.\d+\.\d+)",
        re.I,
    )
    miner_pattern = re.compile(
        r"\b(xmrig|minerd|cpuminer|ethminer|cgminer|bfgminer|cryptonight)\b",
        re.I,
    )
    rootkit_pattern = re.compile(
        r"\b(azazel|jynx|adore|rootkit|bdvl|vlany|beurk)\b",
        re.I,
    )

    rev_ev    = [l for l in _safe_lines(ps_output) if reverse_shell.search(l)]
    miner_ev  = [l for l in _safe_lines(ps_output) if miner_pattern.search(l)]
    rootkit_ev = [l for l in _safe_lines(ps_output) if rootkit_pattern.search(l)]

    if rev_ev:
        findings.append(Finding(
            severity="CRITICAL",
            check_name="Reverse Shell Process Detected",
            description=f"Active reverse shell command detected in process list ({len(rev_ev)} matches)",
            evidence=rev_ev,
            mitre_techniques=[_mitre("T1059.004", "Unix Shell", "Execution")],
            remediation=[
                "Kill the offending process immediately.",
                "Isolate the host from the network.",
                "Identify C2 IP and block at perimeter.",
                "Perform full incident response.",
            ],
            tags=["execution", "command-and-control", "reverse-shell"],
            risk_score=90, platform="linux",
        ))
    if miner_ev:
        findings.append(Finding(
            severity="HIGH",
            check_name="Cryptominer Process Detected",
            description=f"Cryptomining software found in process list ({len(miner_ev)} matches)",
            evidence=miner_ev,
            mitre_techniques=[_mitre("T1496", "Resource Hijacking", "Impact")],
            remediation=[
                "Kill the miner process.",
                "Identify dropper/persistence mechanism.",
                "Scan for additional malware components.",
            ],
            tags=["impact", "cryptominer"],
            risk_score=60, platform="linux",
        ))
    if rootkit_ev:
        findings.append(Finding(
            severity="CRITICAL",
            check_name="Rootkit Pattern Detected in Process List",
            description=f"Known rootkit name patterns found ({len(rootkit_ev)} matches)",
            evidence=rootkit_ev,
            mitre_techniques=[_mitre("T1014", "Rootkit", "Defense Evasion")],
            remediation=[
                "IMMEDIATELY isolate host — assume full compromise.",
                "Do NOT reboot (rootkits may destroy evidence).",
                "Perform memory forensics (volatility).",
                "Restore from known-good backup after forensics.",
            ],
            tags=["defense-evasion", "rootkit", "critical"],
            risk_score=95, platform="linux",
        ))
    return findings


def check_suid_files(suid_output: Optional[str]) -> List[Finding]:
    """Detect unexpected SUID/SGID binaries that may enable privilege escalation."""
    findings: List[Finding] = []
    expected_suid = {
        "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su",
        "/usr/bin/gpasswd", "/usr/bin/newgrp", "/usr/bin/chfn",
        "/usr/bin/chsh", "/bin/ping", "/usr/bin/pkexec",
        "/usr/lib/openssh/ssh-keysign",
    }
    unexpected: List[str] = []
    for line in _safe_lines(suid_output):
        path = line.strip().split()[-1] if line.strip() else ""
        if path and path not in expected_suid:
            unexpected.append(line.strip())

    if unexpected:
        findings.append(Finding(
            severity="HIGH",
            check_name="Unexpected SUID/SGID Binaries",
            description=f"{len(unexpected)} non-standard SUID/SGID files found — privilege escalation risk",
            evidence=unexpected,
            mitre_techniques=[_mitre("T1548.001", "Setuid and Setgid", "Privilege Escalation")],
            remediation=[
                "Remove SUID bit from non-essential files: chmod u-s <file>",
                "Cross-reference against package manifests.",
                "Investigate recently modified SUID files as backdoor candidates.",
            ],
            tags=["privilege-escalation", "suid"],
            risk_score=45, platform="linux",
        ))
    return findings


def check_systemd_timers(systemd_output: Optional[str]) -> List[Finding]:
    """Detect suspicious systemd service or timer persistence."""
    findings: List[Finding] = []
    suspicious = re.compile(
        r"(wget|curl|bash\s+-[ci]|nc\b|python\s+-c|perl\s+-e|base64|/tmp/|mkfifo)",
        re.I,
    )
    evidence = [l for l in _safe_lines(systemd_output) if suspicious.search(l)]
    if evidence:
        findings.append(Finding(
            severity="HIGH",
            check_name="Suspicious Systemd Service / Timer",
            description=f"Systemd unit files contain suspicious payload commands ({len(evidence)} matches)",
            evidence=evidence,
            mitre_techniques=[_mitre("T1543.002", "Systemd Service", "Persistence")],
            remediation=[
                "systemctl disable --now <service_name>",
                "Remove the .service / .timer file from /etc/systemd/system/",
                "systemctl daemon-reload after removal.",
            ],
            tags=["persistence", "systemd"],
            risk_score=55, platform="linux",
        ))
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# ═══════════════════════  WINDOWS  CHECKS  ═══════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────

def check_windows_registry_run(reg_output: Optional[str]) -> List[Finding]:
    """Detect persistence via Run / RunOnce / AppInit registry keys."""
    findings: List[Finding] = []
    suspicious = re.compile(
        r"(powershell|cmd|wscript|cscript|mshta|regsvr32|rundll32|"
        r"certutil|bitsadmin|\\temp\\|\\appdata\\|\\public\\|base64|"
        r"http://|https://|%TEMP%|%APPDATA%)",
        re.I,
    )
    evidence = [l for l in _safe_lines(reg_output) if suspicious.search(l)]
    if evidence:
        findings.append(Finding(
            severity="HIGH",
            check_name="Suspicious Windows Registry Autorun",
            description=f"Registry Run/RunOnce keys contain suspicious payloads ({len(evidence)} entries)",
            evidence=evidence,
            mitre_techniques=[
                _mitre("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
            ],
            remediation=[
                "Open regedit and remove the offending key.",
                "Run Autoruns (SysInternals) for a full picture.",
                "Scan the referenced binary with EDR / AV.",
            ],
            tags=["persistence", "registry", "windows"],
            risk_score=60, platform="windows",
        ))
    return findings


def check_windows_powershell(ps_log: Optional[str]) -> List[Finding]:
    """Detect malicious PowerShell execution patterns."""
    findings: List[Finding] = []
    encoded   = re.compile(r"-[Ee]ncodedCommand|-[Ee]nc\s+[A-Za-z0-9+/=]{20,}", re.I)
    iex_dl    = re.compile(r"(IEX|Invoke-Expression|Invoke-WebRequest|DownloadString|"
                           r"Net\.WebClient|Start-BitsTransfer|certutil.*-decode)", re.I)
    amsi_byp  = re.compile(r"AmsiScanBuffer|AmsiUtils|amsiInitFailed|"
                           r"\[Runtime\.InteropServices\.Marshal\]", re.I)
    constrained_bypass = re.compile(r"__PSLockDownPolicy|LanguageMode|FullLanguage", re.I)

    enc_ev  = [l for l in _safe_lines(ps_log) if encoded.search(l)]
    iex_ev  = [l for l in _safe_lines(ps_log) if iex_dl.search(l)]
    amsi_ev = [l for l in _safe_lines(ps_log) if amsi_byp.search(l)]

    ps_mitre = [_mitre("T1059.001", "PowerShell", "Execution")]
    if enc_ev:
        findings.append(Finding(
            severity="HIGH", check_name="PowerShell Encoded Command Execution",
            description=f"Base64-encoded PowerShell commands detected ({len(enc_ev)} events) — common malware evasion technique",
            evidence=enc_ev[:20], mitre_techniques=ps_mitre + [_mitre("T1027", "Obfuscated Files", "Defense Evasion")],
            remediation=[
                "Decode the base64 payload and analyse.",
                "Enable PowerShell ScriptBlock logging (Event ID 4104).",
                "Enforce Constrained Language Mode via AppLocker.",
            ],
            tags=["execution", "defense-evasion", "powershell"],
            risk_score=65, platform="windows",
        ))
    if iex_ev:
        findings.append(Finding(
            severity="HIGH", check_name="PowerShell Download-and-Execute",
            description=f"PowerShell downloading and executing code ({len(iex_ev)} events)",
            evidence=iex_ev[:20], mitre_techniques=ps_mitre,
            remediation=[
                "Block outbound PowerShell connections via application firewall.",
                "Inspect URLs contacted for malicious payloads.",
            ],
            tags=["execution", "download", "powershell"],
            risk_score=70, platform="windows",
        ))
    if amsi_ev:
        findings.append(Finding(
            severity="CRITICAL", check_name="AMSI Bypass Attempt Detected",
            description=f"PowerShell AMSI bypass techniques found ({len(amsi_ev)} events) — active AV evasion",
            evidence=amsi_ev[:20], mitre_techniques=[_mitre("T1562.001", "Disable or Modify Tools", "Defense Evasion")],
            remediation=[
                "Investigate immediately — AMSI bypass precedes malicious payload execution.",
                "Enable enhanced PowerShell logging.",
                "Update Windows Defender signatures.",
            ],
            tags=["defense-evasion", "amsi-bypass", "critical"],
            risk_score=85, platform="windows",
        ))
    return findings


def check_windows_event_4625(evtx_output: Optional[str]) -> List[Finding]:
    """Detect Windows failed logins (Event ID 4625)."""
    findings: List[Finding] = []
    fail_pat = re.compile(r"EventID[:\s]+4625|Logon Failure|4625", re.I)
    evidence = [l for l in _safe_lines(evtx_output) if fail_pat.search(l)]
    ip_counts: dict[str, int] = defaultdict(int)
    for line in evidence:
        for ip in _extract_ips(line):
            if not _is_private_ip(ip):
                ip_counts[ip] += 1

    if len(evidence) > 20:
        iocs = [IOC(IOCType.IP, ip) for ip, cnt in ip_counts.items() if cnt > 5]
        findings.append(Finding(
            severity="HIGH",
            check_name="Windows Failed Logon Spike (Event 4625)",
            description=f"{len(evidence)} failed logon events — possible brute-force or spray attack",
            evidence=evidence[:30], iocs=iocs,
            mitre_techniques=[_mitre("T1110", "Brute Force", "Credential Access")],
            remediation=[
                "Enable Account Lockout Policy (GPO).",
                "Enable MFA for all accounts.",
                "Review and block source IPs.",
            ],
            tags=["credential-access", "brute-force", "windows"],
            risk_score=45, platform="windows",
        ))
    return findings


def check_windows_lolbins(ps_log: Optional[str]) -> List[Finding]:
    """Detect Living-Off-The-Land binary abuse."""
    lolbin_pat = re.compile("|".join(re.escape(b) for b in LOLBINS), re.I)
    evidence   = [l for l in _safe_lines(ps_log) if lolbin_pat.search(l)]
    if not evidence:
        return []
    return [Finding(
        severity="HIGH",
        check_name="LOLBin (Living-Off-The-Land Binary) Abuse",
        description=f"System binaries used for malicious purposes ({len(evidence)} events)",
        evidence=evidence[:20],
        mitre_techniques=[_mitre("T1218", "System Binary Proxy Execution", "Defense Evasion")],
        remediation=[
            "Restrict execution of identified LOLBins via AppLocker or WDAC.",
            "Review parent processes and command lines.",
            "Check for downloaded payloads on disk.",
        ],
        tags=["defense-evasion", "lolbins", "windows"],
        risk_score=55, platform="windows",
    )]


def check_scheduled_tasks(tasks_output: Optional[str]) -> List[Finding]:
    """Detect persistence via scheduled tasks (Windows & Linux)."""
    suspicious = re.compile(
        r"(powershell|cmd\.exe|wscript|cscript|mshta|regsvr32|rundll32|"
        r"certutil|\\temp\\|%temp%|base64|http://|https://|wget|curl|nc\b|"
        r"/dev/tcp|bash\s+-i|python.*-c)",
        re.I,
    )
    evidence = [l for l in _safe_lines(tasks_output) if suspicious.search(l)]
    if not evidence:
        return []
    return [Finding(
        severity="HIGH",
        check_name="Suspicious Scheduled Task",
        description=f"Scheduled tasks with suspicious payloads detected ({len(evidence)} entries)",
        evidence=evidence,
        mitre_techniques=[_mitre("T1053", "Scheduled Task/Job", "Persistence")],
        remediation=[
            "Delete the malicious scheduled task.",
            "Audit all scheduled tasks: schtasks /query (Windows) or crontab -l (Linux).",
        ],
        tags=["persistence", "scheduled-task"],
        risk_score=60, platform="all",
    )]


def check_wmi_persistence(wmi_output: Optional[str]) -> List[Finding]:
    """Detect WMI event subscriptions used for fileless persistence."""
    suspicious = re.compile(
        r"(ActiveScriptEventConsumer|CommandLineEventConsumer|"
        r"__EventFilter|__EventConsumer|__FilterToConsumerBinding|"
        r"powershell|cmd\.exe|base64|wscript|cscript)",
        re.I,
    )
    evidence = [l for l in _safe_lines(wmi_output) if suspicious.search(l)]
    if not evidence:
        return []
    return [Finding(
        severity="CRITICAL",
        check_name="WMI Event Subscription Persistence",
        description=f"WMI event consumer/filter objects detected ({len(evidence)} entries) — advanced fileless persistence",
        evidence=evidence,
        mitre_techniques=[_mitre("T1546.003", "Windows Management Instrumentation Event Subscription", "Privilege Escalation")],
        remediation=[
            "Remove WMI subscriptions: Get-WMIObject -Namespace root\\subscription -Class __EventFilter | Remove-WMIObject",
            "Monitor WMI activity with Sysmon Event ID 19/20/21.",
            "Deploy Carbon Black / Defender for Endpoint WMI rules.",
        ],
        tags=["persistence", "wmi", "fileless", "critical"],
        risk_score=85, platform="windows",
    )]
