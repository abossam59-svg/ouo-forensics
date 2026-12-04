"""
OUO-Forensics — Dark Web Monitor Module
Checks paste sites, Telegram channels, and dark web indicators.
"""

import asyncio
import aiohttp
import re
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
}


async def _check_pastebin(session: aiohttp.ClientSession, query: str) -> list[Evidence]:
    """Search Google for paste site leaks."""
    results = []

    paste_dorks = [
        f'site:pastebin.com "{query}"',
        f'site:ghostbin.com "{query}"',
        f'site:paste.ee "{query}"',
        f'site:dpaste.org "{query}"',
        f'site:hastebin.com "{query}"',
    ]

    # Use Google Custom Search if available, otherwise note the dorks
    for dork in paste_dorks:
        try:
            search_url = f"https://www.google.com/search?q={dork}&num=5"
            async with session.get(search_url, timeout=aiohttp.ClientTimeout(total=10),
                                   ssl=False) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # Count results (rough heuristic)
                    if 'did not match any documents' not in text and resp.status == 200:
                        # Extract paste site from dork
                        site = dork.split('site:')[1].split(' ')[0]
                        if f'{site}/' in text or 'result' in text.lower():
                            results.append(Evidence(
                                source="dark_monitor",
                                finding_type=EvidenceType.BREACH,
                                value=f"Potential paste leak on {site}",
                                description=f"Search dork: {dork}",
                                confidence=Confidence.LOW,
                                method="Paste site Google dorking",
                                raw_data={"dork": dork, "site": site},
                                tags=["dark", "paste", "leak"],
                            ))
        except Exception:
            pass

    return results


async def _check_telegram_exposure(session: aiohttp.ClientSession, query: str) -> list[Evidence]:
    """Check if target appears in public Telegram search."""
    results = []

    try:
        # Telegram search via t.me (public channels/groups)
        url = f"https://t.me/s/{query}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False) as resp:
            if resp.status == 200:
                text = await resp.text()
                if 'tgme_page_title' in text or 'tgme_channel_info' in text:
                    # Extract channel name
                    title_match = re.search(r'<meta property="og:title" content="([^"]+)"', text)
                    title = title_match.group(1) if title_match else query

                    desc_match = re.search(r'<meta property="og:description" content="([^"]+)"', text)
                    desc = desc_match.group(1) if desc_match else ""

                    members_match = re.search(r'(\d[\d\s]*(?:members|subscribers))', text)
                    members = members_match.group(1) if members_match else ""

                    results.append(Evidence(
                        source="dark_monitor",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"Telegram: @{query}",
                        description=f"Channel: {title}" +
                                    (f" | {desc[:100]}" if desc else "") +
                                    (f" | {members}" if members else ""),
                        confidence=Confidence.CONFIRMED,
                        method="Telegram public channel check",
                        raw_data={"username": query, "title": title},
                        tags=["dark", "telegram", "channel"],
                    ))
    except Exception:
        pass

    return results


async def _check_dehashed_dark(session: aiohttp.ClientSession, query: str) -> list[Evidence]:
    """Check DeHashed for dark web / combo list exposure."""
    results = []

    try:
        url = f"https://api.dehashed.com/search?query={query}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False,
                               headers={**HEADERS, "Accept": "application/json"}) as resp:
            if resp.status == 200:
                data = await resp.json()
                total = data.get("total", 0)
                if total > 0:
                    entries = data.get("entries", [])[:5]
                    databases = set()
                    for entry in entries:
                        db = entry.get("database_name", "unknown")
                        databases.add(db)

                    results.append(Evidence(
                        source="dark_monitor",
                        finding_type=EvidenceType.BREACH,
                        value=f"DeHashed: {total} records found",
                        description=f"Databases: {', '.join(list(databases)[:10])}",
                        confidence=Confidence.HIGH,
                        method="DeHashed dark web search",
                        raw_data={"total": total, "databases": list(databases)},
                        tags=["dark", "dehashed", "breach"],
                    ))
    except Exception:
        pass

    return results


async def _check_intelx(session: aiohttp.ClientSession, query: str) -> list[Evidence]:
    """Check IntelligenceX for dark web mentions."""
    results = []

    try:
        url = "https://2.intelx.io/intelligent/search"
        payload = {
            "term": query,
            "maxresults": 10,
            "media": 0,
            "terminate": [],
        }
        async with session.post(url, json=payload,
                                timeout=aiohttp.ClientTimeout(total=15),
                                ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                search_id = data.get("id")
                if search_id:
                    # Get results
                    await asyncio.sleep(2)
                    result_url = f"https://2.intelx.io/intelligent/search/result?id={search_id}"
                    async with session.get(result_url,
                                          timeout=aiohttp.ClientTimeout(total=10),
                                          ssl=False) as resp2:
                        if resp2.status == 200:
                            rdata = await resp2.json()
                            records = rdata.get("records", [])
                            if records:
                                sources = set()
                                for r in records[:10]:
                                    src = r.get("sourceshort", "")
                                    if src:
                                        sources.add(src)

                                results.append(Evidence(
                                    source="dark_monitor",
                                    finding_type=EvidenceType.BREACH,
                                    value=f"IntelX: {len(records)} dark web mentions",
                                    description=f"Found in: {', '.join(sources)}" if sources
                                                else f"{len(records)} records found",
                                    confidence=Confidence.MEDIUM,
                                    method="IntelligenceX search",
                                    raw_data={"count": len(records), "sources": list(sources)},
                                    tags=["dark", "intelx"],
                                ))
    except Exception:
        pass

    return results


async def _generate_dorks(query: str, query_type: str) -> list[Evidence]:
    """Generate useful Google dorks for dark web investigation."""
    results = []

    dorks = []
    if query_type == "email":
        dorks = [
            f'"{query}" site:pastebin.com',
            f'"{query}" "password" OR "passwd" OR "credentials"',
            f'"{query}" filetype:sql OR filetype:csv OR filetype:txt',
            f'"{query}" site:raidforums.com OR site:breachforums.is',
        ]
    elif query_type == "username":
        dorks = [
            f'"{query}" site:pastebin.com',
            f'inurl:"{query}" site:t.me',
            f'"{query}" "leaked" OR "dump" OR "breach"',
        ]
    elif query_type == "phone":
        dorks = [
            f'"{query}" site:pastebin.com',
            f'"{query}" "telegram" OR "whatsapp"',
        ]
    else:
        dorks = [
            f'"{query}" "leak" OR "breach" OR "dump"',
            f'"{query}" site:pastebin.com',
        ]

    if dorks:
        results.append(Evidence(
            source="dark_monitor",
            finding_type=EvidenceType.METADATA,
            value=f"OSINT dorks generated: {len(dorks)} queries",
            description="Manual investigation dorks:\n" + "\n".join(f"  • {d}" for d in dorks),
            confidence=Confidence.CONFIRMED,
            method="Google dork generation",
            raw_data={"dorks": dorks, "query_type": query_type},
            tags=["dark", "dork", "osint"],
        ))

    return results


async def run(input_value: str, input_type: str = "username") -> list[Evidence]:
    """Main entry — called by Engine."""
    query = input_value.strip()
    results = []

    connector = aiohttp.TCPConnector(limit=5, ssl=False)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = [
            _check_pastebin(session, query),
            _check_telegram_exposure(session, query),
            _check_dehashed_dark(session, query),
            _check_intelx(session, query),
        ]
        all_results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in all_results:
        if isinstance(r, list):
            results.extend(r)

    # Always generate investigation dorks
    results.extend(await _generate_dorks(query, input_type))

    return results
