"""
OUO-Forensics — Link Tracker Module
Analyzes URLs: redirects chain, embedded trackers, URL shortener expansion.
"""

import asyncio
import aiohttp
import re
from urllib.parse import urlparse, parse_qs
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
}

# Known URL shorteners
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "rb.gy", "cutt.ly", "shorturl.at",
    "tiny.cc", "v.gd", "bc.vc", "s.coop",
}

# Known tracking parameters
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "dclid", "msclkid", "twclid",
    "mc_cid", "mc_eid",  # Mailchimp
    "ref", "referrer", "source",
    "_ga", "_gl",  # Google Analytics
    "yclid",  # Yandex
    "wickedid",  # Wicked Reports
}


async def _follow_redirects(session: aiohttp.ClientSession, url: str) -> list[Evidence]:
    """Follow redirect chain and log every hop."""
    results = []
    chain = [url]
    current = url

    for _ in range(10):  # Max 10 redirects
        try:
            async with session.get(current, timeout=aiohttp.ClientTimeout(total=10),
                                   allow_redirects=False, ssl=False) as resp:
                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if location:
                        if not location.startswith("http"):
                            parsed = urlparse(current)
                            location = f"{parsed.scheme}://{parsed.netloc}{location}"
                        chain.append(location)
                        current = location
                    else:
                        break
                else:
                    break
        except Exception:
            break

    if len(chain) > 1:
        results.append(Evidence(
            source="link_tracker",
            finding_type=EvidenceType.NETWORK,
            value=f"Redirect chain: {len(chain)} hops",
            description=" → ".join(chain),
            confidence=Confidence.CONFIRMED,
            method="HTTP redirect following",
            raw_data={"chain": chain},
            tags=["url", "redirect"],
        ))

        # Final destination
        results.append(Evidence(
            source="link_tracker",
            finding_type=EvidenceType.DOMAIN,
            value=f"Final: {chain[-1]}",
            description=f"Shortened URL resolves to: {chain[-1]}",
            confidence=Confidence.CONFIRMED,
            method="URL expansion",
            tags=["url", "destination"],
        ))

    return results


def _analyze_tracking_params(url: str) -> list[Evidence]:
    """Extract tracking parameters from URL."""
    results = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    trackers_found = {}
    for key, values in params.items():
        if key.lower() in TRACKING_PARAMS:
            trackers_found[key] = values[0] if values else ""

    if trackers_found:
        results.append(Evidence(
            source="link_tracker",
            finding_type=EvidenceType.METADATA,
            value=f"Tracking params: {', '.join(trackers_found.keys())}",
            description=" | ".join(f"{k}={v}" for k, v in trackers_found.items()),
            confidence=Confidence.CONFIRMED,
            method="URL parameter analysis",
            raw_data=trackers_found,
            tags=["url", "tracking"],
        ))

    return results


def _analyze_url_structure(url: str) -> list[Evidence]:
    """Analyze the URL itself."""
    results = []
    parsed = urlparse(url)

    # Domain info
    results.append(Evidence(
        source="link_tracker",
        finding_type=EvidenceType.DOMAIN,
        value=f"Domain: {parsed.netloc}",
        description=f"Scheme: {parsed.scheme} | Host: {parsed.hostname} | "
                    f"Port: {parsed.port or 'default'} | Path: {parsed.path}",
        confidence=Confidence.CONFIRMED,
        method="URL parsing",
        tags=["url", "domain"],
    ))

    # Check if URL shortener
    if parsed.hostname and any(s in parsed.hostname for s in SHORTENERS):
        results.append(Evidence(
            source="link_tracker",
            finding_type=EvidenceType.METADATA,
            value=f"URL Shortener: {parsed.hostname}",
            description="This is a shortened URL — following redirects for real destination",
            confidence=Confidence.CONFIRMED,
            method="URL shortener detection",
            tags=["url", "shortener"],
        ))

    return results


async def run(input_value: str, input_type: str = "url") -> list[Evidence]:
    """Main entry — called by Engine."""
    url = input_value.strip()
    if not url.startswith("http"):
        url = "https://" + url

    results = []

    # 1. URL structure analysis
    results.extend(_analyze_url_structure(url))

    # 2. Tracking parameter analysis
    results.extend(_analyze_tracking_params(url))

    # 3. Follow redirects
    connector = aiohttp.TCPConnector(limit=5, ssl=False)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        results.extend(await _follow_redirects(session, url))

    return results
