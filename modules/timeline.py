"""
OUO-Forensics — Timeline Module
Arranges all evidence chronologically and detects patterns.
"""

import re
from datetime import datetime
from core.evidence import Evidence, EvidenceType, Confidence


def _extract_dates(evidence_list: list[Evidence]) -> list[dict]:
    """Extract dates from evidence items."""
    dated_items = []

    # Patterns to find dates in evidence
    date_patterns = [
        # ISO format: 2024-01-15, 2024-01-15T10:30:00
        (r'(\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2})?)', "%Y-%m-%d"),
        # Common: Jan 15, 2024
        (r'(\w{3}\s+\d{1,2},?\s+\d{4})', None),
        # DD/MM/YYYY or MM/DD/YYYY
        (r'(\d{1,2}/\d{1,2}/\d{4})', None),
        # Timestamps from EXIF: 2024:01:15 10:30:00
        (r'(\d{4}:\d{2}:\d{2}\s+\d{2}:\d{2}:\d{2})', "%Y:%m:%d %H:%M:%S"),
    ]

    for ev in evidence_list:
        # Check value, description, and raw_data
        search_texts = [ev.value, ev.description or ""]
        if ev.raw_data:
            for v in ev.raw_data.values():
                if isinstance(v, str):
                    search_texts.append(v)

        for text in search_texts:
            for pattern, fmt in date_patterns:
                matches = re.findall(pattern, text)
                for match in matches:
                    parsed_date = None
                    if fmt:
                        try:
                            parsed_date = datetime.strptime(match.split('T')[0] if 'T' in match else match, fmt.split('T')[0])
                        except ValueError:
                            pass
                    else:
                        # Try multiple formats
                        for try_fmt in ["%b %d, %Y", "%b %d %Y", "%m/%d/%Y", "%d/%m/%Y"]:
                            try:
                                parsed_date = datetime.strptime(match.replace(',', ''), try_fmt.replace(',', ''))
                                break
                            except ValueError:
                                continue

                    if parsed_date and parsed_date.year > 1990 and parsed_date.year < 2100:
                        dated_items.append({
                            "date": parsed_date,
                            "date_str": match,
                            "evidence_id": ev.id,
                            "source": ev.source,
                            "type": ev.finding_type.value,
                            "value": ev.value[:100],
                            "description": (ev.description or "")[:200],
                        })
                        break  # One date per evidence per pattern
                if dated_items and dated_items[-1]["evidence_id"] == ev.id:
                    break  # Found a date for this evidence, move on

    # Sort by date
    dated_items.sort(key=lambda x: x["date"])
    return dated_items


def _detect_patterns(dated_items: list[dict]) -> list[Evidence]:
    """Detect temporal patterns in evidence."""
    results = []

    if len(dated_items) < 2:
        return results

    # Date range
    earliest = dated_items[0]
    latest = dated_items[-1]
    span_days = (latest["date"] - earliest["date"]).days

    results.append(Evidence(
        source="timeline",
        finding_type=EvidenceType.METADATA,
        value=f"Activity span: {span_days} days",
        description=f"Earliest: {earliest['date_str']} ({earliest['source']}) → "
                    f"Latest: {latest['date_str']} ({latest['source']})",
        confidence=Confidence.HIGH,
        method="Timeline date range analysis",
        raw_data={
            "earliest": earliest["date_str"],
            "latest": latest["date_str"],
            "span_days": span_days,
        },
        tags=["timeline", "range"],
    ))

    # Activity clusters — group by month
    monthly = {}
    for item in dated_items:
        key = item["date"].strftime("%Y-%m")
        if key not in monthly:
            monthly[key] = []
        monthly[key].append(item)

    if len(monthly) > 1:
        busiest_month = max(monthly, key=lambda k: len(monthly[k]))
        results.append(Evidence(
            source="timeline",
            finding_type=EvidenceType.METADATA,
            value=f"Activity peaks in {busiest_month} ({len(monthly[busiest_month])} events)",
            description=f"Monthly distribution: " +
                        ", ".join(f"{k}: {len(v)}" for k, v in sorted(monthly.items())),
            confidence=Confidence.MEDIUM,
            method="Temporal clustering",
            raw_data={"monthly": {k: len(v) for k, v in monthly.items()}},
            tags=["timeline", "pattern"],
        ))

    # Breach timeline — when breaches happened
    breach_items = [i for i in dated_items if i["type"] == "breach"]
    if breach_items:
        results.append(Evidence(
            source="timeline",
            finding_type=EvidenceType.METADATA,
            value=f"Breach timeline: {len(breach_items)} dated breaches",
            description=" → ".join(
                f"{b['date_str']}: {b['value'][:50]}" for b in breach_items[:10]
            ),
            confidence=Confidence.HIGH,
            method="Breach timeline extraction",
            tags=["timeline", "breach"],
        ))

    return results


def _build_timeline_text(dated_items: list[dict]) -> str:
    """Build a human-readable timeline."""
    if not dated_items:
        return "No dated events found."

    lines = []
    current_year = None
    for item in dated_items:
        year = item["date"].year
        if year != current_year:
            lines.append(f"\n── {year} ──")
            current_year = year
        lines.append(
            f"  {item['date_str']:20s} │ [{item['source']:15s}] {item['value'][:60]}"
        )
    return "\n".join(lines)


async def run(input_value: str, input_type: str = "evidence",
              evidence_list: list[Evidence] | None = None) -> list[Evidence]:
    """
    Main entry — called by Engine.
    Takes existing evidence, extracts dates, builds timeline.
    """
    if not evidence_list:
        return []

    results = []

    # Extract all dates from evidence
    dated_items = _extract_dates(evidence_list)

    if not dated_items:
        results.append(Evidence(
            source="timeline",
            finding_type=EvidenceType.METADATA,
            value="No timestamps found in evidence",
            description="None of the collected evidence contained parseable dates",
            confidence=Confidence.CONFIRMED,
            method="Timeline extraction",
            tags=["timeline"],
        ))
        return results

    # Timeline summary
    timeline_text = _build_timeline_text(dated_items)
    results.append(Evidence(
        source="timeline",
        finding_type=EvidenceType.METADATA,
        value=f"Timeline: {len(dated_items)} dated events",
        description=timeline_text[:500],
        confidence=Confidence.CONFIRMED,
        method="Chronological evidence ordering",
        raw_data={"events": [
            {"date": i["date_str"], "source": i["source"],
             "type": i["type"], "value": i["value"]}
            for i in dated_items
        ]},
        tags=["timeline", "chronology"],
    ))

    # Detect patterns
    results.extend(_detect_patterns(dated_items))

    return results
