"""
OUO-Forensics — Identity Resolver Module
Builds a complete target profile from all discovered evidence.
"""

import re
from collections import Counter, defaultdict
from core.evidence import Evidence, EvidenceType, Confidence


def _extract_names(evidence_list: list[Evidence]) -> list[str]:
    """Try to extract real names from evidence."""
    names = []
    name_pattern = re.compile(r'\b([A-Z][a-z]+(?:\s+[A-Z][a-z]+)+)\b')

    for ev in evidence_list:
        # Check descriptions and raw_data for names
        texts = [ev.description or "", ev.value]
        if ev.raw_data:
            for v in ev.raw_data.values():
                if isinstance(v, str):
                    texts.append(v)

        for text in texts:
            matches = name_pattern.findall(text)
            for m in matches:
                # Filter out common false positives
                lower = m.lower()
                skip_words = {'not found', 'no data', 'user agent', 'mozilla firefox',
                              'google chrome', 'windows nt', 'mac os', 'http error',
                              'new york', 'los angeles', 'united states', 'united kingdom'}
                if lower not in skip_words and len(m.split()) <= 4:
                    names.append(m)

    return names


def _extract_locations(evidence_list: list[Evidence]) -> list[str]:
    """Extract location information from evidence."""
    locations = []

    for ev in evidence_list:
        if ev.finding_type == EvidenceType.LOCATION:
            locations.append(ev.value)
        elif ev.raw_data:
            for key in ['city', 'region', 'country', 'country_name', 'regionName']:
                if key in ev.raw_data:
                    val = ev.raw_data[key]
                    if isinstance(val, str) and val.strip():
                        locations.append(val)

    return locations


def _build_profile(evidence_list: list[Evidence]) -> dict:
    """Build a structured profile from all evidence."""
    profile = {
        "usernames": set(),
        "emails": set(),
        "phones": set(),
        "ips": set(),
        "accounts": [],
        "breaches": [],
        "locations": [],
        "names": [],
        "metadata": [],
        "domains": [],
    }

    for ev in evidence_list:
        if ev.finding_type == EvidenceType.ACCOUNT:
            profile["accounts"].append({
                "url": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            })
            # Extract username from account URL
            parts = ev.value.rstrip('/').split('/')
            if len(parts) > 1:
                username = parts[-1]
                if username and len(username) >= 2:
                    profile["usernames"].add(username.lower())

        elif ev.finding_type == EvidenceType.EMAIL:
            profile["emails"].add(ev.value)

        elif ev.finding_type == EvidenceType.PHONE:
            profile["phones"].add(ev.value)

        elif ev.finding_type == EvidenceType.IP:
            profile["ips"].add(ev.value)

        elif ev.finding_type == EvidenceType.BREACH:
            profile["breaches"].append(ev.value)

        elif ev.finding_type == EvidenceType.LOCATION:
            profile["locations"].append(ev.value)

        elif ev.finding_type == EvidenceType.DOMAIN:
            profile["domains"].append(ev.value)

        elif ev.finding_type == EvidenceType.USERNAME:
            profile["usernames"].add(ev.value.lower())

    # Extract names and locations from free text
    names = _extract_names(evidence_list)
    if names:
        profile["names"] = list(Counter(names).most_common(5))

    extra_locations = _extract_locations(evidence_list)
    profile["locations"].extend(extra_locations)
    profile["locations"] = list(set(profile["locations"]))

    # Convert sets to sorted lists
    profile["usernames"] = sorted(profile["usernames"])
    profile["emails"] = sorted(profile["emails"])
    profile["phones"] = sorted(profile["phones"])
    profile["ips"] = sorted(profile["ips"])

    return profile


def _assess_risk(profile: dict) -> Evidence:
    """Assess overall exposure/risk level."""
    risk_score = 0
    risk_factors = []

    # Breach count
    bc = len(profile["breaches"])
    if bc > 0:
        risk_score += min(bc * 10, 40)
        risk_factors.append(f"{bc} data breaches")

    # Account spread
    ac = len(profile["accounts"])
    if ac > 10:
        risk_score += 20
        risk_factors.append(f"{ac} online accounts (large footprint)")
    elif ac > 5:
        risk_score += 10
        risk_factors.append(f"{ac} online accounts")

    # Shared usernames
    uc = len(profile["usernames"])
    if uc <= 2 and ac > 5:
        risk_score += 15
        risk_factors.append("Few usernames across many accounts (easy correlation)")

    # IP exposure
    if profile["ips"]:
        risk_score += 10
        risk_factors.append(f"{len(profile['ips'])} IPs exposed")

    # Location data
    if profile["locations"]:
        risk_score += 10
        risk_factors.append("Location data exposed")

    # Cap at 100
    risk_score = min(risk_score, 100)

    if risk_score >= 70:
        level = "CRITICAL"
    elif risk_score >= 50:
        level = "HIGH"
    elif risk_score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"

    return Evidence(
        source="identity",
        finding_type=EvidenceType.METADATA,
        value=f"Risk Score: {risk_score}/100 ({level})",
        description=f"Risk factors: {' | '.join(risk_factors)}" if risk_factors
                    else "Minimal digital exposure detected",
        confidence=Confidence.HIGH,
        method="Automated risk assessment",
        raw_data={
            "score": risk_score,
            "level": level,
            "factors": risk_factors,
        },
        tags=["identity", "risk", "assessment"],
    )


async def run(input_value: str, input_type: str = "evidence",
              evidence_list: list[Evidence] | None = None) -> list[Evidence]:
    """
    Main entry — called by Engine.
    Takes all evidence, builds identity profile.
    """
    if not evidence_list:
        return []

    results = []

    # Build profile
    profile = _build_profile(evidence_list)

    # Identity summary
    summary_parts = []
    if profile["usernames"]:
        summary_parts.append(f"Usernames: {', '.join(profile['usernames'][:5])}")
    if profile["emails"]:
        summary_parts.append(f"Emails: {', '.join(profile['emails'][:3])}")
    if profile["phones"]:
        summary_parts.append(f"Phones: {', '.join(profile['phones'][:3])}")
    if profile["names"]:
        summary_parts.append(f"Possible names: {', '.join(n for n, _ in profile['names'][:3])}")
    if profile["locations"]:
        summary_parts.append(f"Locations: {', '.join(profile['locations'][:3])}")

    results.append(Evidence(
        source="identity",
        finding_type=EvidenceType.RELATIONSHIP,
        value=f"Identity Profile: {len(profile['accounts'])} accounts, "
              f"{len(profile['usernames'])} usernames, {len(profile['emails'])} emails",
        description=" | ".join(summary_parts) if summary_parts else "Limited identity data",
        confidence=Confidence.HIGH,
        method="Identity aggregation",
        raw_data={
            "usernames": profile["usernames"][:20],
            "emails": list(profile["emails"])[:10],
            "phones": list(profile["phones"])[:5],
            "account_count": len(profile["accounts"]),
            "breach_count": len(profile["breaches"]),
            "names": [n for n, _ in profile.get("names", [])[:5]],
            "locations": profile["locations"][:5],
        },
        tags=["identity", "profile"],
    ))

    # Platform breakdown
    platform_counts = Counter()
    for acc in profile["accounts"]:
        try:
            domain = acc["url"].split('/')[2].replace('www.', '').split('.')[0]
            platform_counts[domain] += 1
        except (IndexError, AttributeError):
            platform_counts[acc.get("source", "unknown")] += 1

    if platform_counts:
        top_platforms = platform_counts.most_common(10)
        results.append(Evidence(
            source="identity",
            finding_type=EvidenceType.METADATA,
            value=f"Platform footprint: {len(platform_counts)} platforms",
            description=", ".join(f"{p}: {c}" for p, c in top_platforms),
            confidence=Confidence.CONFIRMED,
            method="Platform enumeration",
            raw_data={"platforms": dict(platform_counts)},
            tags=["identity", "platforms"],
        ))

    # Risk assessment
    results.append(_assess_risk(profile))

    return results
