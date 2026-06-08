"""
core/scoring.py
Weighted risk scoring engine.

Calculates a 0–100 composite risk score from:
  • Severity and count of findings
  • Threat intelligence reputation of IOCs
  • MITRE tactic coverage (higher-impact tactics score more)
  • Specific critical check detections (reverse shell, rootkit, WMI, AMSI bypass)

Produces a ThreatVerdict:  BENIGN | SUSPICIOUS | MALICIOUS | CRITICAL_THREAT
"""
from __future__ import annotations

import logging
from typing import List

from hunting.models import Finding, IOC, Report, ThreatVerdict

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Scoring weights
# ─────────────────────────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH":     15,
    "MEDIUM":    8,
    "LOW":       3,
    "INFO":      1,
}

# Additional bonus score per malicious / suspicious IOC
IOC_MALICIOUS_BONUS   = 20
IOC_SUSPICIOUS_BONUS  =  8

# Per-tactic weight — impact-heavy tactics score higher
TACTIC_WEIGHTS = {
    "Command and Control": 20,
    "Exfiltration":        20,
    "Impact":              18,
    "Privilege Escalation": 15,
    "Defense Evasion":     15,
    "Credential Access":   12,
    "Execution":           10,
    "Persistence":         10,
    "Initial Access":       8,
    "Discovery":            3,
    "Reconnaissance":       3,
    "Lateral Movement":    15,
}

# High-impact check names — instant score bonus
HIGH_IMPACT_CHECKS = {
    "Reverse Shell Process Detected":              40,
    "Rootkit Pattern Detected in Process List":    45,
    "WMI Event Subscription Persistence":          35,
    "AMSI Bypass Attempt Detected":                30,
    "PowerShell Encoded Command Execution":        20,
    "Login After Failures — Likely Credential Stuffing": 25,
}


def calculate_risk_score(report: Report) -> tuple[int, ThreatVerdict]:
    """
    Returns (score 0–100, ThreatVerdict).
    Mutates report.risk_score and report.verdict.
    """
    score = 0

    # 1. Severity-weighted finding scores (capped per severity bucket)
    for sev, weight in SEVERITY_WEIGHTS.items():
        count = len(report.findings_by_severity(sev))
        contribution = min(count * weight, weight * 5)   # cap at 5× weight
        score += contribution
        log.debug("Scoring: %s × %d = %d  (cap %d)", sev, count, contribution, weight * 5)

    # 2. High-impact check bonuses
    for finding in report.findings:
        bonus = HIGH_IMPACT_CHECKS.get(finding.check_name, 0)
        if bonus:
            score += bonus
            log.debug("High-impact bonus: +%d for '%s'", bonus, finding.check_name)

    # 3. Threat intel IOC scores
    for ioc in report.iocs:
        if ioc.reputation == "malicious":
            score += IOC_MALICIOUS_BONUS
        elif ioc.reputation == "suspicious":
            score += IOC_SUSPICIOUS_BONUS

    # 4. MITRE tactic coverage
    seen_tactics: set[str] = set()
    for finding in report.findings:
        for tech in finding.mitre_techniques:
            tactic = tech.tactic
            if tactic not in seen_tactics:
                seen_tactics.add(tactic)
                score += TACTIC_WEIGHTS.get(tactic, 5)

    # 5. Clamp to 0–100
    final_score = min(max(score, 0), 100)

    # 6. Determine verdict
    if final_score >= 80:
        verdict = ThreatVerdict.CRITICAL
    elif final_score >= 50:
        verdict = ThreatVerdict.MALICIOUS
    elif final_score >= 20:
        verdict = ThreatVerdict.SUSPICIOUS
    else:
        verdict = ThreatVerdict.BENIGN

    report.risk_score = final_score
    report.verdict    = verdict
    log.info("Risk score: %d/100  Verdict: %s", final_score, verdict.value)
    return final_score, verdict
