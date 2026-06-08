# VM Threat Hunting Platform v2

A professional **Threat Hunting, Malware Analysis, Digital Forensics & Threat Intelligence**
platform built on the original VM Threat Hunting Dashboard.

---

## What's New in v2

| Feature | v1 | v2 |
|---|---|---|
| GUI layout | 3-column SOC dashboard | ✅ Unchanged |
| Severity levels | HIGH / MEDIUM / LOW / INFO | + **CRITICAL** |
| OS support | Linux only | **Linux + Windows + macOS** |
| OS auto-detection | ❌ | ✅ uname / systeminfo / sw_vers |
| Host enumeration | ❌ | ✅ OS, hostname, domain, users, services |
| Linux checks | 9 | **13** (+ netstat, ps, SUID, systemd) |
| Windows checks | ❌ | ✅ 6 (registry, PowerShell, events, WMI…) |
| MITRE ATT&CK | ❌ | ✅ All findings mapped to techniques |
| IOC extraction | ❌ | ✅ Auto-extracted from all evidence |
| Threat intelligence | ❌ | ✅ VT, AbuseIPDB, MalwareBazaar, GreyNoise, URLHaus |
| Intel caching | ❌ | ✅ TTL-based in-memory + on-disk cache |
| Risk scoring | ❌ | ✅ 0–100 weighted score + verdict |
| AI investigation | ❌ | ✅ Claude API — summary, remediation, hunting steps |
| Report formats | TXT + JSON | + **HTML** + **PDF** |
| Report tabs | Single view | **6 tabs**: Overview, Findings, IOCs, MITRE, Timeline, Export |
| API key config | ❌ | ✅ In-GUI settings panel |

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure VMs
#    Edit vms.json (same format as v1)

# 3. (Optional) Set API keys via GUI or environment variables:
export ANTHROPIC_API_KEY="sk-ant-..."
export VT_API_KEY="..."
export ABUSEIPDB_KEY="..."

# 4. Launch
python main.py
```

---

## API Keys (all optional)

Configure in the **⚙ API Keys** button in the title bar, or set environment variables:

| Service | Env Var | Used For |
|---|---|---|
| VirusTotal | `VT_API_KEY` | Hash, IP, domain, URL reputation |
| AbuseIPDB | `ABUSEIPDB_KEY` | IP abuse confidence score |
| GreyNoise | `GREYNOISE_KEY` | Internet noise classification |
| Anthropic | `ANTHROPIC_API_KEY` | AI-powered investigation summary |

MalwareBazaar and URLHaus require **no API key**.

---

## Architecture

```
vm_threat_hunter_enhanced/
├── main.py                      # Entry point
├── vms.json                     # VM fleet configuration
├── api_keys.json                # API keys (auto-created by GUI)
│
├── gui/
│   ├── app.py                   # Main 3-column dashboard (enhanced)
│   ├── vm_card.py               # Per-VM card widget (+ verdict badge)
│   └── report_panel.py          # 6-tab report panel (new)
│
├── hunting/
│   ├── models.py                # Report, Finding, IOC, MITRE dataclasses
│   ├── checks.py                # 20+ threat hunting checks (Linux + Windows)
│   └── engine.py                # Hunt orchestrator (OS detection, intel, AI, scoring)
│
├── intelligence/
│   └── intel_engine.py          # Async threat intel enrichment (VT, AIPDB, BZR…)
│
├── core/
│   └── scoring.py               # Weighted 0-100 risk scoring + verdict
│
├── ai/
│   └── investigator.py          # Claude API investigation module
│
├── reporting/
│   └── report_generator.py      # HTML + PDF + JSON + TXT export
│
└── transport/
    └── ssh.py                   # Fabric SSH transport (unchanged from v1)
```

---

## vms.json Format (unchanged from v1)

```json
[
  {
    "name":          "web-server-01",
    "host":          "10.0.0.10",
    "port":          22,
    "username":      "analyst",
    "key_path":      "~/.ssh/id_rsa",
    "distro":        "rhel",
    "sudo_password": ""
  }
]
```

`distro` values: `rhel`, `centos`, `rocky`, `alma`, `debian`, `ubuntu`, `kali`
Windows and macOS are **auto-detected** — no `distro` field needed.

---

## Supported Check Categories

### Linux / macOS
- SSH Brute Force (T1110.001)
- Login After Failures — Credential Stuffing (T1110.004)
- Sudo Abuse & Privilege Escalation (T1548.003)
- New User / Group Creation (T1136.001)
- Suspicious Cron Jobs (T1053.003)
- Suspicious Package Activity (T1072)
- Shell History Analysis (T1059.004, T1552.003)
- Web Scanner & SQLi / LFI Detection (T1595, T1190)
- Auditd: Privilege Escalation, Auth Failures, Ptrace (T1055.008)
- Live Netstat: Suspicious Ports, C2 Indicators (T1571)
- Live Process List: Reverse Shells, Cryptominers, Rootkits (T1014, T1496)
- SUID/SGID Binary Audit (T1548.001)
- Systemd Service / Timer Persistence (T1543.002)

### Windows
- Registry Run/RunOnce Autorun (T1547.001)
- PowerShell Encoded Commands, Download-Execute, AMSI Bypass (T1059.001, T1562.001)
- Failed Logon Events 4625 (T1110)
- LOLBin Abuse (T1218)
- Scheduled Task Persistence (T1053)
- WMI Event Subscription (T1546.003)

---

## Risk Scoring

| Score | Verdict |
|---|---|
| 0–19 | BENIGN |
| 20–49 | SUSPICIOUS |
| 50–79 | MALICIOUS |
| 80–100 | CRITICAL_THREAT |

Score factors: severity counts, high-impact check bonuses (reverse shell +40,
rootkit +45, AMSI bypass +30), malicious IOC reputation (+20 each),
MITRE tactic coverage (C2 +20, exfiltration +20, privesc +15).

---

## License
Internal use — Blue Team SOC tooling.
