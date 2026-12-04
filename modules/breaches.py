"""
OUO-Forensics — Breach Analysis Module v3
Checks email/username against breach databases.

How it works (transparent):
  1. XposedOrNot (api.xposedornot.com) — FREE, no key
     Queries their database of 15B+ records from public breaches.
     Returns breach names, dates, exposed data types.

  2. HIBP Passwords (api.pwnedpasswords.com) — FREE, k-anonymity
     Checks if the email/value was used as a password in any breach.
     Uses SHA1 k-anonymity: sends only first 5 chars of hash.

  3. LeakCheck.io — FREE tier (limited)
     Public API, returns breach source names.

  4. BreachDirectory (RapidAPI) — needs API key
     If RAPIDAPI_KEY env var is set, queries BreachDirectory.
     Sign up free at rapidapi.com for a key.

  None of these store or download actual breach data locally.
  They query remote databases via API.
"""

import asyncio
import aiohttp
import hashlib
import os
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
}

_errors = []
_databases_checked = []


async def _check_xposed_or_not(session: aiohttp.ClientSession, email: str) -> list[Evidence]:
    """
    XposedOrNot — FREE, no API key needed.
    Database: 15B+ breach records.
    Endpoint: /v1/check-email/{email}
    Returns 200 with breach data, or 404 if clean.
    """
    results = []
    try:
        url = f"https://api.xposedornot.com/v1/check-email/{email}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                               ssl=False) as resp:
            _databases_checked.append(f"XposedOrNot (HTTP {resp.status})")

            if resp.status == 200:
                data = await resp.json()

                # XposedOrNot has multiple response formats
                # Format 1: {"ExposedBreaches": {"breaches_details": [...]}}
                exposed = data.get("ExposedBreaches", {})
                if isinstance(exposed, dict):
                    breaches_data = exposed.get("breaches_details", [])
                    if isinstance(breaches_data, list):
                        for b in breaches_data[:25]:
                            if isinstance(b, dict):
                                name = b.get("breach", b.get("domain", "Unknown"))
                                date = b.get("xposed_date", "N/A")
                                records = b.get("xposed_records", "N/A")
                                data_types = b.get("xposed_data", "N/A")

                                results.append(Evidence(
                                    source="breach_analysis",
                                    finding_type=EvidenceType.BREACH,
                                    value=f"{name}",
                                    description=(
                                        f"Breach: {name} | "
                                        f"Date: {date} | "
                                        f"Records: {records} | "
                                        f"Data exposed: {data_types}"
                                    ),
                                    confidence=Confidence.CONFIRMED,
                                    method="XposedOrNot API (free, 15B+ records)",
                                    raw_data=b,
                                    tags=["breach", "xposed"],
                                ))

                # Format 2: {"breaches": [...]}
                breaches = data.get("breaches", [])
                if isinstance(breaches, list) and not results:
                    for item in breaches:
                        if isinstance(item, list):
                            for b in item:
                                if isinstance(b, str) and b not in [r.value for r in results]:
                                    results.append(Evidence(
                                        source="breach_analysis",
                                        finding_type=EvidenceType.BREACH,
                                        value=f"{b}",
                                        description=f"Found in breach: {b}",
                                        confidence=Confidence.HIGH,
                                        method="XposedOrNot API (free)",
                                        tags=["breach", "xposed"],
                                    ))
                        elif isinstance(item, str) and item not in [r.value for r in results]:
                            results.append(Evidence(
                                source="breach_analysis",
                                finding_type=EvidenceType.BREACH,
                                value=f"{item}",
                                description=f"Found in breach: {item}",
                                confidence=Confidence.HIGH,
                                method="XposedOrNot API (free)",
                                tags=["breach", "xposed"],
                            ))

                if not results:
                    # Got 200 but no parseable breach data
                    results.append(Evidence(
                        source="breach_analysis",
                        finding_type=EvidenceType.METADATA,
                        value="XposedOrNot: response received but no breaches parsed",
                        description=f"Raw keys: {list(data.keys())[:5]}",
                        confidence=Confidence.LOW,
                        method="XposedOrNot API",
                        tags=["breach", "debug"],
                    ))

            elif resp.status == 404:
                results.append(Evidence(
                    source="breach_analysis",
                    finding_type=EvidenceType.METADATA,
                    value="XposedOrNot: clean (no breaches found)",
                    description="Email not found in XposedOrNot database (15B+ records checked)",
                    confidence=Confidence.MEDIUM,
                    method="XposedOrNot API (free)",
                    tags=["breach", "clean"],
                ))
            else:
                text = await resp.text(errors='ignore')
                _errors.append(f"XposedOrNot: HTTP {resp.status} — {text[:100]}")

    except asyncio.TimeoutError:
        _errors.append("XposedOrNot: timeout (15s)")
        _databases_checked.append("XposedOrNot (timeout)")
    except aiohttp.ClientConnectorError:
        _errors.append("XposedOrNot: connection refused (blocked by network?)")
        _databases_checked.append("XposedOrNot (connection refused)")
    except Exception as e:
        _errors.append(f"XposedOrNot: {type(e).__name__}: {str(e)[:80]}")
        _databases_checked.append(f"XposedOrNot ({type(e).__name__})")
    return results


async def _check_xposed_analytics(session: aiohttp.ClientSession, email: str) -> list[Evidence]:
    """
    XposedOrNot Analytics — gives breach summary stats.
    Different endpoint, sometimes works when check-email doesn't.
    """
    results = []
    try:
        url = f"https://api.xposedornot.com/v1/breach-analytics?email={email}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                               ssl=False) as resp:
            _databases_checked.append(f"XposedOrNot Analytics (HTTP {resp.status})")

            if resp.status == 200:
                data = await resp.json()

                # This endpoint returns detailed analytics
                exposed_breaches = data.get("ExposedBreaches", {})
                if isinstance(exposed_breaches, dict):
                    breaches_details = exposed_breaches.get("breaches_details", [])
                    for b in breaches_details[:25]:
                        if isinstance(b, dict):
                            name = b.get("breach", "Unknown")
                            # Only add if not already found
                            results.append(Evidence(
                                source="breach_analysis",
                                finding_type=EvidenceType.BREACH,
                                value=name,
                                description=(
                                    f"Breach: {name} | "
                                    f"Domain: {b.get('domain', 'N/A')} | "
                                    f"Date: {b.get('xposed_date', 'N/A')} | "
                                    f"Records: {b.get('xposed_records', 'N/A')} | "
                                    f"Data: {b.get('xposed_data', 'N/A')}"
                                ),
                                confidence=Confidence.CONFIRMED,
                                method="XposedOrNot Analytics API (free)",
                                raw_data=b,
                                tags=["breach", "xposed", "analytics"],
                            ))

                # Paste data
                pastes = data.get("PastesSummary", {})
                if isinstance(pastes, dict):
                    cnt = pastes.get("cnt", 0)
                    if cnt and int(cnt) > 0:
                        results.append(Evidence(
                            source="breach_analysis",
                            finding_type=EvidenceType.BREACH,
                            value=f"Found in {cnt} paste(s)",
                            description=f"Email appeared in {cnt} paste site(s) (Pastebin etc.)",
                            confidence=Confidence.HIGH,
                            method="XposedOrNot Analytics API (free)",
                            tags=["breach", "paste"],
                        ))

    except Exception as e:
        _errors.append(f"XposedOrNot Analytics: {type(e).__name__}: {str(e)[:60]}")
    return results


async def _check_leakcheck(session: aiohttp.ClientSession, email: str) -> list[Evidence]:
    """LeakCheck.io — free tier gives limited results."""
    results = []
    try:
        url = f"https://leakcheck.io/api/public?check={email}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                               ssl=False) as resp:
            _databases_checked.append(f"LeakCheck (HTTP {resp.status})")

            if resp.status == 200:
                data = await resp.json()
                found = data.get("found", 0)
                if found and int(found) > 0:
                    sources = data.get("sources", [])
                    if sources:
                        for src in sources[:10]:
                            name = src.get("name", "Unknown") if isinstance(src, dict) else str(src)
                            results.append(Evidence(
                                source="breach_analysis",
                                finding_type=EvidenceType.BREACH,
                                value=f"LeakCheck: {name}",
                                description=f"Found in leaked database: {name}",
                                confidence=Confidence.HIGH,
                                method="LeakCheck API (free tier)",
                                tags=["breach", "leakcheck"],
                            ))
                    else:
                        results.append(Evidence(
                            source="breach_analysis",
                            finding_type=EvidenceType.BREACH,
                            value=f"LeakCheck: {found} breach(es) found",
                            description="Email appears in breach databases (upgrade LeakCheck API for source names)",
                            confidence=Confidence.HIGH,
                            method="LeakCheck API (free tier)",
                            tags=["breach", "leakcheck"],
                        ))
            elif resp.status == 429:
                _errors.append("LeakCheck: rate limited (free tier)")
            else:
                _errors.append(f"LeakCheck: HTTP {resp.status}")
    except asyncio.TimeoutError:
        _errors.append("LeakCheck: timeout")
        _databases_checked.append("LeakCheck (timeout)")
    except aiohttp.ClientConnectorError:
        _errors.append("LeakCheck: connection refused")
        _databases_checked.append("LeakCheck (connection refused)")
    except Exception as e:
        _errors.append(f"LeakCheck: {type(e).__name__}")
    return results


async def _check_breach_directory(session: aiohttp.ClientSession, email: str) -> list[Evidence]:
    """BreachDirectory via RapidAPI — needs RAPIDAPI_KEY env var."""
    api_key = os.environ.get("RAPIDAPI_KEY", "")
    if not api_key:
        _databases_checked.append("BreachDirectory (skipped — no RAPIDAPI_KEY)")
        return []

    results = []
    try:
        url = f"https://breachdirectory.p.rapidapi.com/?func=auto&term={email}"
        headers = {
            **HEADERS,
            "X-RapidAPI-Key": api_key,
            "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com",
        }
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                               ssl=False, headers=headers) as resp:
            _databases_checked.append(f"BreachDirectory (HTTP {resp.status})")

            if resp.status == 200:
                data = await resp.json()
                if data.get("success") and data.get("found", 0) > 0:
                    for entry in data.get("result", [])[:10]:
                        sources = entry.get("sources", [])
                        for src in sources:
                            results.append(Evidence(
                                source="breach_analysis",
                                finding_type=EvidenceType.BREACH,
                                value=f"BreachDir: {src}",
                                description=f"Found in breach database: {src}",
                                confidence=Confidence.HIGH,
                                method="BreachDirectory API (RapidAPI)",
                                raw_data=entry,
                                tags=["breach", "breachdir"],
                            ))
            else:
                _errors.append(f"BreachDirectory: HTTP {resp.status}")
    except Exception as e:
        _errors.append(f"BreachDirectory: {type(e).__name__}")
    return results


async def _check_hibp_password(value: str) -> list[Evidence]:
    """
    HIBP Passwords API — FREE, no key, k-anonymity.
    Checks if the value was ever used AS A PASSWORD in any breach.
    Uses SHA1 k-anonymity: only first 5 chars of hash sent to API.
    """
    results = []
    try:
        sha1 = hashlib.sha1(value.encode()).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]

        async with aiohttp.ClientSession() as session:
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                                   ssl=False) as resp:
                _databases_checked.append(f"HIBP Passwords (HTTP {resp.status})")

                if resp.status == 200:
                    text = await resp.text()
                    for line in text.split('\n'):
                        if ':' in line:
                            hash_suffix, count = line.strip().split(':')
                            if hash_suffix == suffix:
                                results.append(Evidence(
                                    source="breach_analysis",
                                    finding_type=EvidenceType.BREACH,
                                    value=f"HIBP: value used as password {count}x",
                                    description=(
                                        f"This exact value was used as a password in {count} breached account(s). "
                                        f"Method: SHA1 k-anonymity (only hash prefix sent, privacy-safe)"
                                    ),
                                    confidence=Confidence.MEDIUM,
                                    method="HIBP Passwords API (k-anonymity, free)",
                                    tags=["breach", "hibp", "password"],
                                ))
                                break
    except Exception as e:
        _errors.append(f"HIBP Passwords: {type(e).__name__}")
        _databases_checked.append(f"HIBP Passwords ({type(e).__name__})")
    return results


async def run(input_value: str, input_type: str = "email") -> list[Evidence]:
    """Main entry — called by Engine."""
    global _errors, _databases_checked
    _errors = []
    _databases_checked = []

    value = input_value.strip().lower()
    results = []

    connector = aiohttp.TCPConnector(limit=5, ssl=False, enable_cleanup_closed=True)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = [
            _check_xposed_or_not(session, value),
            _check_xposed_analytics(session, value),
            _check_leakcheck(session, value),
            _check_breach_directory(session, value),
        ]
        all_results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in all_results:
        if isinstance(r, list):
            results.extend(r)
        elif isinstance(r, Exception):
            _errors.append(f"Exception: {type(r).__name__}: {str(r)[:80]}")

    # Deduplicate breaches by name
    seen_breaches = set()
    unique_results = []
    for ev in results:
        if ev.finding_type == EvidenceType.BREACH:
            # Normalize: strip prefixes like "XposedOrNot: " or "LeakCheck: "
            clean_name = ev.value.split(": ", 1)[-1] if ": " in ev.value else ev.value
            if clean_name.lower() not in seen_breaches:
                seen_breaches.add(clean_name.lower())
                unique_results.append(ev)
        else:
            unique_results.append(ev)
    results = unique_results

    # Also check HIBP password (separate session)
    pw_results = await _check_hibp_password(value)
    results.extend(pw_results)

    # ── Transparency report ──────────────────────────────────
    # Always show which databases were checked and what happened
    breach_count = sum(1 for r in results if r.finding_type == EvidenceType.BREACH)

    db_report = " | ".join(_databases_checked) if _databases_checked else "none reached"

    results.append(Evidence(
        source="breach_analysis",
        finding_type=EvidenceType.METADATA,
        value=f"Breach scan: {breach_count} breaches found, {len(_databases_checked)} databases checked",
        description=(
            f"Databases queried: {db_report}"
            + (f" | Errors: {'; '.join(_errors[:5])}" if _errors else "")
        ),
        confidence=Confidence.CONFIRMED,
        method="Breach scan summary",
        tags=["breach", "stats", "transparency"],
    ))

    return results
