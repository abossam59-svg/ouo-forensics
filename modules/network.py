"""
OUO-Forensics — Network Intelligence Module
Analyzes IP addresses: geolocation, ASN, open ports, reverse DNS, threat feeds.
"""

import asyncio
import aiohttp
import subprocess
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {"User-Agent": "OUO-Forensics/1.0"}


async def _geoip_lookup(session: aiohttp.ClientSession, ip: str) -> list[Evidence]:
    """Free GeoIP lookup via ip-api.com."""
    results = []
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query,reverse,mobile,proxy,hosting"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("status") == "success":
                    results.append(Evidence(
                        source="network_intel",
                        finding_type=EvidenceType.LOCATION,
                        value=f"{data.get('city','')}, {data.get('regionName','')}, {data.get('country','')}",
                        description=f"GeoIP: {data.get('isp','')} | ASN: {data.get('as','')} | "
                                    f"Lat: {data.get('lat')} Lon: {data.get('lon')}",
                        confidence=Confidence.MEDIUM,
                        method="ip-api.com geolocation",
                        raw_data=data,
                        tags=["ip", "geolocation"],
                    ))
                    if data.get("org"):
                        results.append(Evidence(
                            source="network_intel",
                            finding_type=EvidenceType.NETWORK,
                            value=f"Org: {data['org']}",
                            description=f"ISP: {data.get('isp','')} | ASN: {data.get('as','')}",
                            confidence=Confidence.HIGH,
                            method="ip-api.com ASN lookup",
                            raw_data=data,
                            tags=["ip", "asn", "org"],
                        ))
                    if data.get("proxy"):
                        results.append(Evidence(
                            source="network_intel",
                            finding_type=EvidenceType.NETWORK,
                            value=f"Proxy/VPN detected: {ip}",
                            description="This IP is flagged as a proxy, VPN, or Tor exit node",
                            confidence=Confidence.MEDIUM,
                            method="ip-api.com proxy detection",
                            tags=["ip", "proxy", "vpn"],
                        ))
                    if data.get("hosting"):
                        results.append(Evidence(
                            source="network_intel",
                            finding_type=EvidenceType.NETWORK,
                            value=f"Hosting/datacenter IP: {ip}",
                            description="This IP belongs to a hosting/cloud provider",
                            confidence=Confidence.MEDIUM,
                            method="ip-api.com hosting detection",
                            tags=["ip", "hosting", "datacenter"],
                        ))
                    if data.get("reverse"):
                        results.append(Evidence(
                            source="network_intel",
                            finding_type=EvidenceType.DOMAIN,
                            value=f"rDNS: {data['reverse']}",
                            description=f"Reverse DNS for {ip}",
                            confidence=Confidence.CONFIRMED,
                            method="Reverse DNS",
                            raw_data={"rdns": data["reverse"]},
                            tags=["ip", "rdns", "domain"],
                        ))
    except Exception:
        pass
    return results


async def _ipinfo_lookup(session: aiohttp.ClientSession, ip: str) -> list[Evidence]:
    """Backup GeoIP via ipinfo.io (free tier: 50k/month)."""
    results = []
    try:
        url = f"https://ipinfo.io/{ip}/json"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("bogon"):
                    results.append(Evidence(
                        source="network_intel",
                        finding_type=EvidenceType.NETWORK,
                        value=f"Bogon/Private IP: {ip}",
                        description="This is a private/reserved IP address",
                        confidence=Confidence.CONFIRMED,
                        method="ipinfo.io",
                        tags=["ip", "bogon", "private"],
                    ))
                if data.get("hostname") and not any(e.value.startswith("rDNS:") for e in results):
                    results.append(Evidence(
                        source="network_intel",
                        finding_type=EvidenceType.DOMAIN,
                        value=f"Hostname: {data['hostname']}",
                        description=f"Hostname for {ip}",
                        confidence=Confidence.HIGH,
                        method="ipinfo.io hostname",
                        tags=["ip", "hostname"],
                    ))
    except Exception:
        pass
    return results


async def _abuseipdb_check(session: aiohttp.ClientSession, ip: str) -> list[Evidence]:
    """Check AbuseIPDB (free tier: 1000 checks/day)."""
    results = []
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}"
        headers = {**HEADERS, "Key": "", "Accept": "application/json"}
        async with session.get(url, headers=headers,
                               timeout=aiohttp.ClientTimeout(total=10), ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                abuse_data = data.get("data", {})
                score = abuse_data.get("abuseConfidenceScore", 0)
                if score > 0:
                    results.append(Evidence(
                        source="network_intel",
                        finding_type=EvidenceType.NETWORK,
                        value=f"Abuse score: {score}% for {ip}",
                        description=f"Reported {abuse_data.get('totalReports', 0)} times | "
                                    f"ISP: {abuse_data.get('isp', '')} | "
                                    f"Usage: {abuse_data.get('usageType', '')}",
                        confidence=Confidence.HIGH if score > 50 else Confidence.MEDIUM,
                        method="AbuseIPDB check",
                        raw_data=abuse_data,
                        tags=["ip", "abuse", "threat"],
                    ))
    except Exception:
        pass
    return results


def _reverse_dns(ip: str) -> list[Evidence]:
    """Local reverse DNS lookup."""
    results = []
    try:
        out = subprocess.run(
            ["dig", "+short", "-x", ip],
            capture_output=True, text=True, timeout=5
        )
        if out.stdout.strip():
            rdns = out.stdout.strip().rstrip('.')
            results.append(Evidence(
                source="network_intel",
                finding_type=EvidenceType.DOMAIN,
                value=f"rDNS: {rdns}",
                description=f"Reverse DNS for {ip}",
                confidence=Confidence.CONFIRMED,
                method="dig -x reverse lookup",
                tags=["ip", "rdns"],
            ))
    except Exception:
        pass
    return results


async def run(input_value: str, input_type: str = "ip") -> list[Evidence]:
    """Main entry — called by Engine."""
    ip = input_value.strip()
    results = []

    # 1. Local reverse DNS
    results.extend(_reverse_dns(ip))

    # 2. API lookups
    connector = aiohttp.TCPConnector(limit=5, ssl=False)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        all_results = await asyncio.gather(
            _geoip_lookup(session, ip),
            _ipinfo_lookup(session, ip),
            _abuseipdb_check(session, ip),
        )

    for r in all_results:
        results.extend(r)

    return results
