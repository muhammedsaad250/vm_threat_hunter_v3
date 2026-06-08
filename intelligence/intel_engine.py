"""
intelligence/intel_engine.py — FIXED v3
Threat Intelligence correlation engine.

FIXES APPLIED:
  [CRITICAL] ssl=False on aiohttp.TCPConnector disables TLS certificate
             verification for ALL outbound API calls (VT, AbuseIPDB, etc.).
             An attacker on the network can MITM the connection and return
             false-clean results for malicious IOCs.  Fixed: ssl=True (default).
  [HIGH]     asyncio.set_event_loop(loop) sets a process-global event loop from
             a background thread. If two hunt threads call enrich_iocs()
             concurrently (e.g. Hunt All with 2 VMs), they race on the global
             loop handle, which can cause "attached to different loop" errors.
             Fixed: never set a global loop; use asyncio.run() in a fresh
             thread-local loop instead.
  [HIGH]     loop.close() was not called in the except branch — leak on error.
             Fixed: always close the loop via try/finally.
  [MEDIUM]   _cache dict is a plain module-level dict shared across all threads
             with no lock. Concurrent reads are fine in CPython but concurrent
             write+read can cause RuntimeError("dictionary changed size").
             Fixed: protect mutations with a threading.Lock.
  [LOW]      _parse_virustotal: popular_threat_classification may be a string,
             not a dict — guarded with isinstance check.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

from hunting.models import IOC, IOCType

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

CACHE_TTL_SECONDS = 3600
CACHE_DIR         = Path("intel_cache")
REQUEST_TIMEOUT   = 10

VT_BASE        = "https://www.virustotal.com/api/v3"
ABUSE_BASE     = "https://api.abuseipdb.com/api/v2"
BAZAAR_BASE    = "https://mb-api.abuse.ch/api/v1"
OTX_BASE       = "https://otx.alienvault.com/api/v1"
GREYNOISE_BASE = "https://api.greynoise.io/v3"
URLHAUS_BASE   = "https://urlhaus-api.abuse.ch/v1"

# ─────────────────────────────────────────────────────────────────────────────
# Thread-safe in-memory cache
# FIX [MEDIUM]: plain dict mutations were not protected; added a lock
# ─────────────────────────────────────────────────────────────────────────────

_cache: Dict[str, Tuple[float, Any]] = {}
_cache_lock = threading.Lock()


def _cache_key(source: str, ioc_value: str) -> str:
    return hashlib.md5(f"{source}:{ioc_value}".encode()).hexdigest()


def _cache_get(key: str) -> Optional[Any]:
    with _cache_lock:
        if key in _cache:
            ts, data = _cache[key]
            if time.time() - ts < CACHE_TTL_SECONDS:
                return data
            del _cache[key]

    disk_path = CACHE_DIR / f"{key}.json"
    if disk_path.exists():
        try:
            mtime = disk_path.stat().st_mtime
            if time.time() - mtime < CACHE_TTL_SECONDS:
                data = json.loads(disk_path.read_text())
                with _cache_lock:
                    _cache[key] = (time.time(), data)
                return data
        except Exception:
            pass
    return None


def _cache_set(key: str, data: Any) -> None:
    with _cache_lock:
        _cache[key] = (time.time(), data)
    try:
        CACHE_DIR.mkdir(exist_ok=True)
        (CACHE_DIR / f"{key}.json").write_text(json.dumps(data, default=str))
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Async HTTP helpers
# ─────────────────────────────────────────────────────────────────────────────

async def _get(
    session: "aiohttp.ClientSession",
    url: str,
    headers: Optional[dict] = None,
    params: Optional[dict] = None,
) -> Optional[dict]:
    try:
        async with session.get(
            url,
            headers=headers or {},
            params=params or {},
            timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
        ) as resp:
            if resp.status == 200:
                return await resp.json()
            log.debug("GET %s → HTTP %d", url, resp.status)
    except asyncio.TimeoutError:
        log.debug("Timeout: %s", url)
    except Exception as exc:
        log.debug("HTTP error %s: %s", url, exc)
    return None


async def _post(
    session: "aiohttp.ClientSession",
    url: str,
    data: Optional[dict] = None,
    headers: Optional[dict] = None,
) -> Optional[dict]:
    try:
        async with session.post(
            url,
            data=data or {},
            headers=headers or {},
            timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
        ) as resp:
            if resp.status == 200:
                return await resp.json()
            log.debug("POST %s → HTTP %d", url, resp.status)
    except asyncio.TimeoutError:
        log.debug("Timeout: %s", url)
    except Exception as exc:
        log.debug("HTTP error %s: %s", url, exc)
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Per-source query coroutines
# ─────────────────────────────────────────────────────────────────────────────

async def _query_virustotal(
    session: "aiohttp.ClientSession", ioc: IOC, api_key: str
) -> Optional[dict]:
    cache_key = _cache_key("vt", ioc.value)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    headers = {"x-apikey": api_key}
    if ioc.ioc_type in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256):
        url = f"{VT_BASE}/files/{ioc.value}"
    elif ioc.ioc_type == IOCType.IP:
        url = f"{VT_BASE}/ip_addresses/{ioc.value}"
    elif ioc.ioc_type == IOCType.DOMAIN:
        url = f"{VT_BASE}/domains/{ioc.value}"
    elif ioc.ioc_type == IOCType.URL:
        import base64
        encoded = base64.urlsafe_b64encode(ioc.value.encode()).rstrip(b"=").decode()
        url = f"{VT_BASE}/urls/{encoded}"
    else:
        return None

    result = await _get(session, url, headers=headers)
    if result:
        _cache_set(cache_key, result)
    return result


async def _query_abuseipdb(
    session: "aiohttp.ClientSession", ioc: IOC, api_key: str
) -> Optional[dict]:
    if ioc.ioc_type != IOCType.IP:
        return None
    cache_key = _cache_key("abuseipdb", ioc.value)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    result = await _get(
        session, f"{ABUSE_BASE}/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ioc.value, "maxAgeInDays": "90"},
    )
    if result:
        _cache_set(cache_key, result)
    return result


async def _query_malwarebazaar(
    session: "aiohttp.ClientSession", ioc: IOC
) -> Optional[dict]:
    if ioc.ioc_type not in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256):
        return None
    cache_key = _cache_key("bazaar", ioc.value)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    result = await _post(session, BAZAAR_BASE, data={"query": "get_info", "hash": ioc.value})
    if result:
        _cache_set(cache_key, result)
    return result


async def _query_greynoise(
    session: "aiohttp.ClientSession", ioc: IOC, api_key: str
) -> Optional[dict]:
    if ioc.ioc_type != IOCType.IP:
        return None
    cache_key = _cache_key("greynoise", ioc.value)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    result = await _get(
        session, f"{GREYNOISE_BASE}/community/{ioc.value}",
        headers={"key": api_key},
    )
    if result:
        _cache_set(cache_key, result)
    return result


async def _query_urlhaus(
    session: "aiohttp.ClientSession", ioc: IOC
) -> Optional[dict]:
    if ioc.ioc_type not in (IOCType.URL, IOCType.DOMAIN):
        return None
    cache_key = _cache_key("urlhaus", ioc.value)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    payload = ({"url": ioc.value} if ioc.ioc_type == IOCType.URL
               else {"host": ioc.value})
    result = await _post(session, f"{URLHAUS_BASE}/{'url' if ioc.ioc_type == IOCType.URL else 'host'}/",
                         data=payload)
    if result:
        _cache_set(cache_key, result)
    return result


# ─────────────────────────────────────────────────────────────────────────────
# Result parsers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_virustotal(data: dict) -> dict:
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    mal   = stats.get("malicious", 0)
    total = sum(stats.values()) or 1

    # FIX [LOW]: popular_threat_classification can be a string or dict
    ptc = attrs.get("popular_threat_classification", {})
    label = ""
    if isinstance(ptc, dict):
        label = ptc.get("suggested_threat_label", "")
    elif isinstance(ptc, str):
        label = ptc

    return {
        "reputation":      "malicious" if mal > 3 else ("suspicious" if mal > 0 else "clean"),
        "detection_ratio": f"{mal}/{total}",
        "threat_category": ", ".join(label.split("/")[:2]),
        "known_campaigns": list(attrs.get("crowdsourced_ids_results", {}).keys())[:3],
        "tags":            attrs.get("tags", []),
    }


def _parse_abuseipdb(data: dict) -> dict:
    d     = data.get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    return {
        "reputation":      "malicious" if score > 50 else ("suspicious" if score > 10 else "clean"),
        "detection_ratio": f"AbuseScore:{score}%",
        "threat_category": ", ".join(d.get("usageType", "").split(" ")[:2]),
        "known_campaigns": [],
    }


def _parse_malwarebazaar(data: dict) -> dict:
    if data.get("query_status") != "ok":
        return {"reputation": "clean"}
    info = (data.get("data") or [{}])[0]
    return {
        "reputation":      "malicious",
        "detection_ratio": "MalwareBazaar:confirmed",
        "threat_category": info.get("tags", ["malware"])[0] if info.get("tags") else "malware",
        "known_campaigns": [info.get("signature", "")],
    }


def _parse_greynoise(data: dict) -> dict:
    classification = data.get("classification", "unknown")
    return {
        "reputation":      "malicious" if classification == "malicious"
                           else ("suspicious" if classification == "unknown" else "clean"),
        "detection_ratio": f"GreyNoise:{classification}",
        "threat_category": data.get("name", ""),
        "known_campaigns": [],
    }


def _parse_urlhaus(data: dict) -> dict:
    if data.get("query_status") == "no_results":
        return {"reputation": "clean"}
    return {
        "reputation":      "malicious",
        "detection_ratio": f"URLHaus:{data.get('urls_count', 0)} URLs",
        "threat_category": "malware_distribution",
        "known_campaigns": [],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Per-IOC enrichment coroutine
# ─────────────────────────────────────────────────────────────────────────────

async def _enrich_ioc(
    session: "aiohttp.ClientSession",
    ioc: IOC,
    api_keys: Dict[str, str],
) -> IOC:
    tasks: List[asyncio.Task] = []
    sources: List[str] = []

    if api_keys.get("virustotal"):
        tasks.append(asyncio.create_task(
            _query_virustotal(session, ioc, api_keys["virustotal"])))
        sources.append("virustotal")

    if api_keys.get("abuseipdb") and ioc.ioc_type == IOCType.IP:
        tasks.append(asyncio.create_task(
            _query_abuseipdb(session, ioc, api_keys["abuseipdb"])))
        sources.append("abuseipdb")

    if ioc.ioc_type in (IOCType.HASH_MD5, IOCType.HASH_SHA1, IOCType.HASH_SHA256):
        tasks.append(asyncio.create_task(_query_malwarebazaar(session, ioc)))
        sources.append("malwarebazaar")

    if api_keys.get("greynoise") and ioc.ioc_type == IOCType.IP:
        tasks.append(asyncio.create_task(
            _query_greynoise(session, ioc, api_keys["greynoise"])))
        sources.append("greynoise")

    if ioc.ioc_type in (IOCType.URL, IOCType.DOMAIN):
        tasks.append(asyncio.create_task(_query_urlhaus(session, ioc)))
        sources.append("urlhaus")

    if not tasks:
        return ioc

    results = await asyncio.gather(*tasks, return_exceptions=True)

    parsers = {
        "virustotal":    _parse_virustotal,
        "abuseipdb":     _parse_abuseipdb,
        "malwarebazaar": _parse_malwarebazaar,
        "greynoise":     _parse_greynoise,
        "urlhaus":       _parse_urlhaus,
    }

    combined_rep = "clean"
    rep_priority = {"malicious": 3, "suspicious": 2, "clean": 1}

    for source, result in zip(sources, results):
        if isinstance(result, Exception) or result is None:
            continue
        try:
            parsed  = parsers[source](result)
            ioc.raw_response = ioc.raw_response or {}
            ioc.raw_response[source] = result

            new_rep = parsed.get("reputation", "clean")
            if rep_priority.get(new_rep, 0) > rep_priority.get(combined_rep, 0):
                combined_rep        = new_rep
                ioc.reputation      = new_rep
                ioc.detection_ratio = parsed.get("detection_ratio")
                ioc.threat_category = parsed.get("threat_category")
                ioc.source          = source

            ioc.known_campaigns.extend(parsed.get("known_campaigns", []))
        except Exception as exc:
            log.debug("Parse error for %s/%s: %s", source, ioc.value, exc)

    ioc.reputation = combined_rep
    return ioc


# ─────────────────────────────────────────────────────────────────────────────
# Public sync wrapper
# ─────────────────────────────────────────────────────────────────────────────

def enrich_iocs(
    iocs: List[IOC],
    api_keys: Dict[str, str],
    max_iocs: int = 50,
) -> List[IOC]:
    """
    Synchronously enrich IOCs with threat intelligence.
    Safe to call from any background thread (does not touch global event loop).

    FIX [CRITICAL]: ssl=False → ssl=True (default) — TLS verification restored.
    FIX [HIGH]: asyncio.new_event_loop() + set_event_loop() replaced with a
                self-contained loop that is never stored globally.  This is safe
                when called concurrently from multiple hunt threads.
    """
    if not AIOHTTP_AVAILABLE:
        log.warning("aiohttp not installed — threat intelligence enrichment disabled. "
                    "Install with: pip install aiohttp")
        return iocs

    if not iocs:
        return iocs

    # Deduplicate and cap
    unique: List[IOC] = []
    seen = set()
    for ioc in iocs:
        key = (ioc.ioc_type, ioc.value)
        if key not in seen:
            seen.add(key)
            unique.append(ioc)
    to_enrich = unique[:max_iocs]

    if not to_enrich:
        return iocs

    log.info("Enriching %d unique IOCs via threat intelligence…", len(to_enrich))

    async def _run() -> List[IOC]:
        # FIX [CRITICAL]: ssl=True (removed ssl=False) — verify TLS certs
        connector = aiohttp.TCPConnector(limit=10)
        async with aiohttp.ClientSession(connector=connector) as session:
            results = await asyncio.gather(
                *[_enrich_ioc(session, ioc, api_keys) for ioc in to_enrich],
                return_exceptions=True,
            )
        return [r for r in results if not isinstance(r, Exception)]

    # FIX [HIGH]: create and run a fully isolated event loop — never touches
    # the global loop; safe for concurrent calls from multiple threads.
    loop = asyncio.new_event_loop()
    try:
        enriched = loop.run_until_complete(_run())
        log.info("Intel enrichment complete — %d IOCs enriched", len(enriched))
        return enriched
    except Exception as exc:
        log.error("Intel enrichment failed: %s", exc)
        return iocs
    finally:
        loop.close()   # FIX [HIGH]: always close, even on error
