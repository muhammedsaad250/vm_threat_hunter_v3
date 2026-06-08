"""
ai/investigator.py
AI-powered investigation assistant.

Uses the Anthropic Claude API to:
  • Explain why each alert was generated
  • Write an executive summary
  • Correlate evidence across findings
  • Suggest remediation steps
  • Suggest containment actions
  • Suggest next hunting steps

Falls back gracefully when no API key is set or the request fails.
Set ANTHROPIC_API_KEY in environment or pass explicitly.
"""
from __future__ import annotations

import json
import logging
import os
from typing import List, Optional

log = logging.getLogger(__name__)

try:
    import anthropic
    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False
    log.info("anthropic SDK not installed — AI analysis disabled. "
             "Install: pip install anthropic")


# ─────────────────────────────────────────────────────────────────────────────
# Prompt builder
# ─────────────────────────────────────────────────────────────────────────────

def _build_prompt(report_dict: dict) -> str:
    """Build a concise prompt summarising the hunt report for the AI."""
    summary   = report_dict.get("summary", {})
    findings  = report_dict.get("findings", [])
    iocs      = report_dict.get("iocs", [])
    mitre     = report_dict.get("mitre_matrix", {})
    verdict   = report_dict.get("verdict", "UNKNOWN")
    score     = report_dict.get("risk_score", 0)
    os_info   = report_dict.get("os_profile", {})

    # Summarise findings to keep prompt size manageable
    findings_summary = []
    for f in findings[:25]:   # cap at 25 for token budget
        entry = {
            "severity":   f.get("severity"),
            "check":      f.get("check_name"),
            "description": f.get("description"),
            "mitre":      [t.get("technique_id") for t in f.get("mitre_techniques", [])],
        }
        # Include up to 3 evidence lines
        ev = f.get("evidence", [])[:3]
        if ev:
            entry["sample_evidence"] = ev
        findings_summary.append(entry)

    malicious_iocs = [
        {"type": i.get("ioc_type"), "value": i.get("value"), "reputation": i.get("reputation")}
        for i in iocs if i.get("reputation") in ("malicious", "suspicious")
    ][:10]

    prompt_data = {
        "host":            report_dict.get("host"),
        "os":              f"{os_info.get('os_type', 'unknown')} {os_info.get('os_version', '')}",
        "risk_score":      score,
        "verdict":         verdict,
        "finding_counts":  summary,
        "mitre_tactics":   list(mitre.keys()),
        "malicious_iocs":  malicious_iocs,
        "findings":        findings_summary,
    }

    return f"""You are a Senior Threat Hunter and DFIR Expert analysing a security investigation report.

INVESTIGATION DATA:
{json.dumps(prompt_data, indent=2)}

Provide a structured security analysis with exactly these sections:

1. EXECUTIVE_SUMMARY (3-4 sentences: what happened, severity, and business impact)
2. THREAT_ASSESSMENT (what threat actor activity or malware family this resembles, confidence level)
3. ATTACK_CHAIN (step-by-step reconstruction of the attacker's actions based on evidence)
4. KEY_FINDINGS (bullet list of the 5 most critical findings and why they matter)
5. CONTAINMENT_ACTIONS (immediate steps to stop the threat — ordered by urgency)
6. REMEDIATION_STEPS (medium-term steps to remediate root cause — ordered by priority)
7. NEXT_HUNTING_STEPS (3-5 follow-on hunts to expand the investigation)

Be concise and actionable. Use technical terminology appropriate for a SOC team.
Do NOT repeat the raw data — synthesize and interpret it."""


# ─────────────────────────────────────────────────────────────────────────────
# Response parser
# ─────────────────────────────────────────────────────────────────────────────

def _parse_sections(text: str) -> dict:
    """Parse numbered sections from the AI response."""
    section_map = {
        "EXECUTIVE_SUMMARY":    "executive_summary",
        "THREAT_ASSESSMENT":    "threat_assessment",
        "ATTACK_CHAIN":         "attack_chain",
        "KEY_FINDINGS":         "key_findings",
        "CONTAINMENT_ACTIONS":  "containment_actions",
        "REMEDIATION_STEPS":    "remediation_steps",
        "NEXT_HUNTING_STEPS":   "next_hunting_steps",
    }
    result: dict = {v: "" for v in section_map.values()}
    current_key = None

    for line in text.splitlines():
        stripped = line.strip()
        # Detect section header like "1. EXECUTIVE_SUMMARY" or "EXECUTIVE_SUMMARY:"
        matched = False
        for section_name, key in section_map.items():
            if section_name in stripped.upper():
                current_key = key
                matched = True
                break
        if not matched and current_key and stripped:
            result[current_key] = (result[current_key] + "\n" + stripped).strip()

    # Build a simple executive summary string
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Public function
# ─────────────────────────────────────────────────────────────────────────────

def ai_investigate(report_dict: dict, api_key: Optional[str] = None) -> dict:
    """
    Run AI investigation on a hunt report.

    Returns a dict with keys:
        executive_summary, threat_assessment, attack_chain, key_findings,
        containment_actions, remediation_steps, next_hunting_steps

    Falls back to empty strings if AI is unavailable.
    """
    key = api_key or os.getenv("ANTHROPIC_API_KEY", "")

    if not ANTHROPIC_AVAILABLE:
        log.warning("anthropic SDK not installed — skipping AI analysis")
        return _empty_response("anthropic SDK not installed")

    if not key:
        log.info("No ANTHROPIC_API_KEY — skipping AI analysis")
        return _empty_response("API key not configured")

    # Only run AI if there are actual findings worth analysing
    summary = report_dict.get("summary", {})
    total_findings = sum(summary.values())
    if total_findings == 0:
        return _empty_response("No findings to analyse")

    prompt = _build_prompt(report_dict)

    try:
        client = anthropic.Anthropic(api_key=key)
        message = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=2000,
            messages=[{"role": "user", "content": prompt}],
        )
        raw_text = message.content[0].text if message.content else ""
        log.info("AI investigation complete (%d chars)", len(raw_text))
        sections = _parse_sections(raw_text)
        sections["raw_analysis"] = raw_text
        return sections
    except Exception as exc:
        log.error("AI investigation error: %s", exc)
        return _empty_response(f"AI request failed: {exc}")


def _empty_response(reason: str = "") -> dict:
    return {
        "executive_summary":   reason,
        "threat_assessment":   "",
        "attack_chain":        "",
        "key_findings":        "",
        "containment_actions": "",
        "remediation_steps":   "",
        "next_hunting_steps":  "",
        "raw_analysis":        "",
    }
