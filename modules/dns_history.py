"""
OUO-Forensics — Passive DNS / DNS History Module
Looks up historical DNS records, subdomains, and certificate transparency logs.
"""

import asyncio
import aiohttp
import subprocess
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {"User-Agent": "OUO-Forensics/1.0"}


async def _crtsh_lookup(session: aiohttp.ClientSession, domain: str) -> list[Evidence]:
    """Certificate Transparency log search via crt.sh (free, no key)."""
    results = []
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=20),
                               ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                seen_names = set()
                for entry in data[:50]:  # Limit to 50 entries
                    name = entry.get("name_value", "")
                    for n in name.split('\n'):
                        n = n.strip().lower()
                        if n and n not in seen_names and '*' not in n:
                            seen_names.add(n)

                if seen_names:
                    # Group as subdomains
                    subs = sorted(seen_names)
                    results.append(Evidence(
                        source="dns_history",
                        finding_type=EvidenceType.DOMAIN,
                        value=f"CT subdomains: {len(subs)} found for {domain}",
                        description=f"Subdomains: {', '.join(subs[:20])}" +
                                    (f" ... and {len(subs)-20} more" if len(subs) > 20 else ""),
                        confidence=Confidence.CONFIRMED,
                        method="crt.sh Certificate Transparency",
                        raw_data={"subdomains": subs[:100]},
                        tags=["dns", "subdomain", "ct"],
                    ))

                    # Each unique subdomain as separate evidence for cross-referencing
                    for sub in subs[:30]:
                        if sub != domain:
                            results.append(Evidence(
                                source="dns_history",
                                finding_type=EvidenceType.DOMAIN,
                                value=sub,
                                description=f"Subdomain of {domain} (via Certificate Transparency)",
                                confidence=Confidence.CONFIRMED,
                                method="crt.sh CT log",
                                tags=["dns", "subdomain"],
                            ))
    except Exception:
        pass
    return results


async def _securitytrails_lookup(session: aiohttp.ClientSession, domain: str) -> list[Evidence]:
    """SecurityTrails free API — DNS history."""
    results = []
    try:
        url = f"https://api.securitytrails.com/v1/domain/{domain}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False, headers={**HEADERS, "APIKEY": ""}) as resp:
            if resp.status == 200:
                data = await resp.json()
                current_dns = data.get("current_dns", {})

                for record_type in ["a", "aaaa", "mx", "ns", "txt"]:
                    records = current_dns.get(record_type, {})
                    values = records.get("values", [])
                    if values:
                        vals = [v.get("ip", v.get("value", "")) for v in values[:5]]
                        results.append(Evidence(
                            source="dns_history",
                            finding_type=EvidenceType.DOMAIN,
                            value=f"{record_type.upper()}: {', '.join(vals)}",
                            description=f"Current {record_type.upper()} records for {domain}",
                            confidence=Confidence.HIGH,
                            method="SecurityTrails API",
                            raw_data=records,
                            tags=["dns", record_type],
                        ))
    except Exception:
        pass
    return results


def _local_dns_lookup(domain: str) -> list[Evidence]:
    """Local dig queries for current DNS records."""
    results = []
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    for rtype in record_types:
        try:
            out = subprocess.run(
                ["dig", "+short", rtype, domain],
                capture_output=True, text=True, timeout=5
            )
            if out.stdout.strip():
                values = out.stdout.strip().split('\n')
                results.append(Evidence(
                    source="dns_history",
                    finding_type=EvidenceType.DOMAIN,
                    value=f"{rtype}: {', '.join(values[:5])}",
                    description=f"Current {rtype} record for {domain}",
                    confidence=Confidence.CONFIRMED,
                    method=f"dig {rtype} lookup",
                    raw_data={"type": rtype, "values": values},
                    tags=["dns", rtype.lower()],
                ))

                # Extract IPs from A/AAAA records
                if rtype in ("A", "AAAA"):
                    for ip in values:
                        ip = ip.strip()
                        if ip:
                            results.append(Evidence(
                                source="dns_history",
                                finding_type=EvidenceType.IP,
                                value=ip,
                                description=f"IP from {rtype} record of {domain}",
                                confidence=Confidence.CONFIRMED,
                                method=f"DNS {rtype} resolution",
                                tags=["ip", "dns"],
                            ))
        except Exception:
            pass

    return results


def _extract_domain(input_value: str) -> str:
    """Extract domain from various inputs (email, URL, raw domain)."""
    value = input_value.strip().lower()
    if '@' in value:
        return value.split('@')[1]
    if '://' in value:
        value = value.split('://')[1]
    value = value.split('/')[0]
    value = value.split(':')[0]
    return value


async def run(input_value: str, input_type: str = "domain") -> list[Evidence]:
    """Main entry — called by Engine."""
    domain = _extract_domain(input_value)
    results = []

    # 1. Local DNS
    results.extend(_local_dns_lookup(domain))

    # 2. API lookups
    connector = aiohttp.TCPConnector(limit=5, ssl=False)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        all_results = await asyncio.gather(
            _crtsh_lookup(session, domain),
            _securitytrails_lookup(session, domain),
        )

    for r in all_results:
        results.extend(r)

    return results
