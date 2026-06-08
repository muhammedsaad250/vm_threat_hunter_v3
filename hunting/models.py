"""
hunting/models.py
Enhanced dataclasses for structured threat hunting findings, IOCs,
MITRE ATT&CK mappings, threat intelligence results, and professional reports.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

# ─────────────────────────────────────────────────────────────────────────────
# Enumerations
# ─────────────────────────────────────────────────────────────────────────────

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class ThreatVerdict(str, Enum):
    BENIGN      = "BENIGN"
    SUSPICIOUS  = "SUSPICIOUS"
    MALICIOUS   = "MALICIOUS"
    CRITICAL    = "CRITICAL_THREAT"


class IOCType(str, Enum):
    IP        = "ip_address"
    DOMAIN    = "domain"
    URL       = "url"
    HASH_MD5  = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    EMAIL     = "email"
    FILENAME  = "filename"
    REGISTRY  = "registry_key"
    MUTEX     = "mutex"
    HOSTNAME  = "hostname"


# ─────────────────────────────────────────────────────────────────────────────
# IOC dataclass
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class IOC:
    """Indicator of Compromise with optional threat intelligence enrichment."""
    ioc_type:   IOCType
    value:      str
    # enrichment (populated by intel engine)
    reputation:       Optional[str]   = None   # clean / suspicious / malicious
    detection_ratio:  Optional[str]   = None   # e.g. "12/70"
    threat_category:  Optional[str]   = None   # e.g. "Trojan", "C2"
    known_campaigns:  List[str]       = field(default_factory=list)
    threat_actors:    List[str]       = field(default_factory=list)
    attack_techniques: List[str]      = field(default_factory=list)
    source:           Optional[str]   = None   # which intel source
    raw_response:     Optional[dict]  = None   # full API response (not serialised to text)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("raw_response", None)
        d["ioc_type"] = self.ioc_type.value if isinstance(self.ioc_type, IOCType) else self.ioc_type
        return d

    def __hash__(self):
        return hash((self.ioc_type, self.value))

    def __eq__(self, other):
        return isinstance(other, IOC) and self.ioc_type == other.ioc_type and self.value == other.value


# ─────────────────────────────────────────────────────────────────────────────
# MITRE ATT&CK reference
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class MITRETechnique:
    technique_id:    str           # e.g. "T1059.001"
    technique_name:  str           # e.g. "PowerShell"
    tactic:          str           # e.g. "Execution"
    sub_technique:   Optional[str] = None
    url:             Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────────────────────────────────────
# Finding (enhanced)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    severity:        Severity
    check_name:      str
    description:     str
    evidence:        List[str]          = field(default_factory=list)
    iocs:            List[IOC]          = field(default_factory=list)
    mitre_techniques: List[MITRETechnique] = field(default_factory=list)
    remediation:     List[str]          = field(default_factory=list)
    tags:            List[str]          = field(default_factory=list)
    # Weighted score contribution (0-100)
    risk_score:      int                = 0
    # Platform-specific (windows / linux / macos / all)
    platform:        str                = "all"

    def to_dict(self) -> dict:
        return {
            "severity":          self.severity,
            "check_name":        self.check_name,
            "description":       self.description,
            "evidence":          self.evidence,
            "iocs":              [i.to_dict() for i in self.iocs],
            "mitre_techniques":  [m.to_dict() for m in self.mitre_techniques],
            "remediation":       self.remediation,
            "tags":              self.tags,
            "risk_score":        self.risk_score,
            "platform":          self.platform,
        }

    def to_text(self) -> str:
        lines = [
            f"  [{self.severity}] {self.check_name}",
            f"  Description : {self.description}",
        ]
        if self.mitre_techniques:
            techs = ", ".join(f"{m.technique_id} ({m.tactic})" for m in self.mitre_techniques)
            lines.append(f"  MITRE       : {techs}")
        if self.remediation:
            lines.append("  Remediation :")
            for r in self.remediation:
                lines.append(f"    • {r}")
        if self.evidence:
            lines.append("  Evidence    :")
            for ev in self.evidence[:20]:
                lines.append(f"    > {ev.rstrip()}")
        lines.append("")
        return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# OS Profile (gathered at scan time)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class OSProfile:
    """Basic host enumeration data collected at hunt start."""
    os_type:         str  = ""      # windows / linux / macos
    os_version:      str  = ""
    hostname:        str  = ""
    domain:          str  = ""
    users:           List[str] = field(default_factory=list)
    running_services: List[str] = field(default_factory=list)
    network_interfaces: List[str] = field(default_factory=list)
    installed_software: List[str] = field(default_factory=list)
    security_products: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────────────────────────────────────
# Incident Timeline entry
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class TimelineEvent:
    timestamp: str
    event:     str
    severity:  Severity = "INFO"
    source:    str       = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ─────────────────────────────────────────────────────────────────────────────
# Report (enhanced)
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Report:
    vm_name:    str
    host:       str
    timestamp:  str               = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    findings:   List[Finding]     = field(default_factory=list)
    errors:     List[str]         = field(default_factory=list)
    status:     str               = "pending"   # pending | complete | failed

    # New enhanced fields
    os_profile:    Optional[OSProfile]     = None
    iocs:          List[IOC]               = field(default_factory=list)
    timeline:      List[TimelineEvent]     = field(default_factory=list)
    mitre_matrix:  Dict[str, List[str]]    = field(default_factory=dict)   # tactic → [technique_ids]
    risk_score:    int                     = 0   # 0–100
    verdict:       ThreatVerdict           = ThreatVerdict.BENIGN
    ai_summary:    str                     = ""
    ai_remediation: List[str]              = field(default_factory=list)
    scan_duration_s: float                 = 0.0

    # ── Internal helpers ──────────────────────────────────────────────────
    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)
        # Auto-extract IOCs from new finding
        for ioc in finding.iocs:
            if ioc not in self.iocs:
                self.iocs.append(ioc)
        # Update MITRE matrix
        for tech in finding.mitre_techniques:
            tactic = tech.tactic
            if tactic not in self.mitre_matrix:
                self.mitre_matrix[tactic] = []
            if tech.technique_id not in self.mitre_matrix[tactic]:
                self.mitre_matrix[tactic].append(tech.technique_id)

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)

    def add_timeline_event(self, event: str, severity: Severity = "INFO", source: str = "") -> None:
        self.timeline.append(TimelineEvent(
            timestamp=datetime.now().isoformat(timespec="seconds"),
            event=event,
            severity=severity,
            source=source,
        ))

    def findings_by_severity(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def summary(self) -> dict:
        sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        return {sev: len(self.findings_by_severity(sev)) for sev in sevs}

    def top_iocs(self, n: int = 10) -> List[IOC]:
        """Return the most interesting IOCs (malicious first, then suspicious)."""
        priority = {"malicious": 0, "suspicious": 1, "clean": 2, None: 3}
        return sorted(self.iocs, key=lambda i: priority.get(i.reputation, 3))[:n]

    def all_mitre_techniques(self) -> List[MITRETechnique]:
        seen = set()
        out = []
        for f in self.findings:
            for t in f.mitre_techniques:
                if t.technique_id not in seen:
                    seen.add(t.technique_id)
                    out.append(t)
        return out

    # ── Serialisation ─────────────────────────────────────────────────────
    def to_dict(self) -> dict:
        return {
            "vm_name":          self.vm_name,
            "host":             self.host,
            "timestamp":        self.timestamp,
            "status":           self.status,
            "risk_score":       self.risk_score,
            "verdict":          self.verdict.value if isinstance(self.verdict, ThreatVerdict) else self.verdict,
            "scan_duration_s":  self.scan_duration_s,
            "summary":          self.summary(),
            "os_profile":       self.os_profile.to_dict() if self.os_profile else {},
            "mitre_matrix":     self.mitre_matrix,
            "findings":         [f.to_dict() for f in self.findings],
            "iocs":             [i.to_dict() for i in self.iocs],
            "timeline":         [t.to_dict() for t in self.timeline],
            "ai_summary":       self.ai_summary,
            "ai_remediation":   self.ai_remediation,
            "errors":           self.errors,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_text(self) -> str:
        lines = [
            "=" * 72,
            "  VM THREAT HUNT REPORT  —  Enhanced Platform v2",
            f"  VM Name    : {self.vm_name}",
            f"  Host       : {self.host}",
            f"  Timestamp  : {self.timestamp}",
            f"  Status     : {self.status.upper()}",
            f"  Risk Score : {self.risk_score}/100  ({self.verdict.value if isinstance(self.verdict, ThreatVerdict) else self.verdict})",
            "=" * 72, "",
        ]
        # OS Profile
        if self.os_profile:
            p = self.os_profile
            lines += [
                "OS PROFILE", "-" * 40,
                f"  OS       : {p.os_type} {p.os_version}",
                f"  Hostname : {p.hostname}",
                f"  Domain   : {p.domain or 'N/A'}",
                "",
            ]
        # Summary
        summary = self.summary()
        lines += ["FINDINGS SUMMARY", "-" * 40]
        for sev, count in summary.items():
            lines.append(f"  {sev:<10}: {count}")
        lines.append("")

        # AI Summary
        if self.ai_summary:
            lines += ["AI EXECUTIVE SUMMARY", "-" * 40, f"  {self.ai_summary}", ""]

        # MITRE Matrix
        if self.mitre_matrix:
            lines += ["MITRE ATT&CK COVERAGE", "-" * 40]
            for tactic, techs in self.mitre_matrix.items():
                lines.append(f"  [{tactic}]  {', '.join(techs)}")
            lines.append("")

        # Top IOCs
        top = self.top_iocs(15)
        if top:
            lines += ["TOP IOCs", "-" * 40]
            for ioc in top:
                rep = ioc.reputation or "unknown"
                lines.append(f"  [{ioc.ioc_type}]  {ioc.value}  →  {rep}  {ioc.detection_ratio or ''}")
            lines.append("")

        # Errors
        if self.errors:
            lines += ["ERRORS / WARNINGS", "-" * 40]
            for err in self.errors:
                lines.append(f"  ! {err}")
            lines.append("")

        # Findings
        if self.findings:
            lines += ["FINDINGS", "-" * 40]
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                group = self.findings_by_severity(sev)
                if group:
                    lines.append(f"\n  ── {sev} ──")
                    for f in group:
                        lines.append(f.to_text())
        else:
            lines.append("No findings detected.")

        # AI Remediation
        if self.ai_remediation:
            lines += ["RECOMMENDED ACTIONS", "-" * 40]
            for i, action in enumerate(self.ai_remediation, 1):
                lines.append(f"  {i}. {action}")
            lines.append("")

        lines.append("=" * 72)
        return "\n".join(lines)
