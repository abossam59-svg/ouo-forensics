"""
OUO-Forensics — Social Graph Module
Links discovered accounts, emails, phones and builds a relationship map.
"""

import re
from collections import defaultdict
from core.evidence import Evidence, EvidenceType, Confidence


def _build_graph(evidence_list: list[Evidence]) -> dict:
    """Build adjacency graph from existing evidence."""
    nodes = {}   # id -> {type, value, sources}
    edges = []   # [{from, to, relation}]

    # Extract all identities
    for ev in evidence_list:
        node_id = ev.value.lower().strip()

        if ev.finding_type == EvidenceType.ACCOUNT:
            nodes[node_id] = {
                "type": "account",
                "value": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            }
        elif ev.finding_type == EvidenceType.EMAIL:
            nodes[node_id] = {
                "type": "email",
                "value": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            }
        elif ev.finding_type == EvidenceType.USERNAME:
            nodes[node_id] = {
                "type": "username",
                "value": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            }
        elif ev.finding_type == EvidenceType.PHONE:
            nodes[node_id] = {
                "type": "phone",
                "value": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            }
        elif ev.finding_type == EvidenceType.IP:
            nodes[node_id] = {
                "type": "ip",
                "value": ev.value,
                "source": ev.source,
                "confidence": ev.confidence.value,
            }

        # Build edges from links_to
        if ev.links_to:
            for linked in ev.links_to:
                edges.append({
                    "from": node_id,
                    "to": linked.lower().strip(),
                    "relation": f"linked via {ev.source}",
                })

    return {"nodes": nodes, "edges": edges}


def _find_shared_usernames(evidence_list: list[Evidence]) -> list[Evidence]:
    """Find accounts that share the same username across platforms."""
    results = []

    # Group accounts by extracted username
    username_to_accounts = defaultdict(list)
    for ev in evidence_list:
        if ev.finding_type == EvidenceType.ACCOUNT:
            # Extract username from URL or value
            value = ev.value

            # Skip API/query URLs — extract username from clean profile URLs only
            if '?' in value:
                # For URLs like https://example.com/page?username=foo
                # Try to extract from query param
                match = re.search(r'[?&](?:username|user|id|name)=([^&]+)', value, re.IGNORECASE)
                if match:
                    username = match.group(1).lower()
                else:
                    continue  # Skip unparseable API URLs
            else:
                # Clean profile URLs: take the last path segment
                parts = value.rstrip('/').split('/')
                if len(parts) > 1:
                    username = parts[-1].lower()
                    # Handle @username format (TikTok, YouTube, Medium)
                    username = username.lstrip('@')
                else:
                    username = value.lower()

            # Clean username
            username = re.sub(r'[^a-z0-9._-]', '', username)
            if username and len(username) >= 2:
                username_to_accounts[username].append(ev)

    # Find usernames that appear on multiple platforms
    for username, accounts in username_to_accounts.items():
        if len(accounts) >= 2:
            platforms = []
            for acc in accounts:
                # Extract platform name from source or URL
                if 'http' in acc.value:
                    try:
                        domain = acc.value.split('/')[2].replace('www.', '')
                        platforms.append(domain.split('.')[0])
                    except (IndexError, AttributeError):
                        platforms.append(acc.source)
                else:
                    platforms.append(acc.source)

            results.append(Evidence(
                source="social_graph",
                finding_type=EvidenceType.RELATIONSHIP,
                value=f"Shared username '{username}' on {len(accounts)} platforms",
                description=f"Username '{username}' found on: {', '.join(platforms)}",
                confidence=Confidence.HIGH if len(accounts) >= 3 else Confidence.MEDIUM,
                method="Cross-platform username correlation",
                raw_data={
                    "username": username,
                    "platforms": platforms,
                    "urls": [a.value for a in accounts],
                },
                links_to=[a.value for a in accounts],
                tags=["social_graph", "correlation", "username"],
            ))

    return results


def _find_email_account_links(evidence_list: list[Evidence]) -> list[Evidence]:
    """Link emails to accounts via username matching."""
    results = []

    emails = [ev for ev in evidence_list if ev.finding_type == EvidenceType.EMAIL]
    accounts = [ev for ev in evidence_list if ev.finding_type == EvidenceType.ACCOUNT]

    for email_ev in emails:
        email_prefix = email_ev.value.split('@')[0].lower()
        linked_accounts = []

        for acc_ev in accounts:
            acc_value = acc_ev.value.lower()
            if email_prefix in acc_value:
                linked_accounts.append(acc_ev.value)

        if linked_accounts:
            results.append(Evidence(
                source="social_graph",
                finding_type=EvidenceType.RELATIONSHIP,
                value=f"Email '{email_ev.value}' linked to {len(linked_accounts)} accounts",
                description=f"Email prefix '{email_prefix}' matches accounts: "
                            f"{', '.join(linked_accounts[:5])}",
                confidence=Confidence.MEDIUM,
                method="Email-to-account username correlation",
                raw_data={
                    "email": email_ev.value,
                    "prefix": email_prefix,
                    "accounts": linked_accounts,
                },
                links_to=[email_ev.value] + linked_accounts[:10],
                tags=["social_graph", "email", "correlation"],
            ))

    return results


def _find_breach_connections(evidence_list: list[Evidence]) -> list[Evidence]:
    """Find connections between breached data and discovered accounts."""
    results = []

    breaches = [ev for ev in evidence_list if ev.finding_type == EvidenceType.BREACH]
    accounts = [ev for ev in evidence_list if ev.finding_type == EvidenceType.ACCOUNT]

    if breaches and accounts:
        breach_names = [b.value for b in breaches]
        account_count = len(accounts)

        results.append(Evidence(
            source="social_graph",
            finding_type=EvidenceType.RELATIONSHIP,
            value=f"Breach exposure: {len(breaches)} breaches, {account_count} active accounts",
            description=f"Target has {len(breaches)} known breaches and {account_count} "
                        f"discovered accounts — credentials may be reused",
            confidence=Confidence.MEDIUM,
            method="Breach-to-account risk correlation",
            raw_data={
                "breaches": breach_names[:20],
                "account_count": account_count,
            },
            tags=["social_graph", "breach", "risk"],
        ))

    return results


def _compute_stats(evidence_list: list[Evidence], graph: dict) -> Evidence:
    """Compute graph statistics."""
    type_counts = defaultdict(int)
    for ev in evidence_list:
        type_counts[ev.finding_type.value] += 1

    source_counts = defaultdict(int)
    for ev in evidence_list:
        source_counts[ev.source] += 1

    return Evidence(
        source="social_graph",
        finding_type=EvidenceType.RELATIONSHIP,
        value=f"Graph: {len(graph['nodes'])} nodes, {len(graph['edges'])} edges",
        description=f"Evidence types: {dict(type_counts)} | "
                    f"Sources: {dict(source_counts)}",
        confidence=Confidence.CONFIRMED,
        method="Graph analysis",
        raw_data={
            "node_count": len(graph["nodes"]),
            "edge_count": len(graph["edges"]),
            "type_distribution": dict(type_counts),
            "source_distribution": dict(source_counts),
        },
        tags=["social_graph", "stats"],
    )


async def run(input_value: str, input_type: str = "evidence",
              evidence_list: list[Evidence] | None = None) -> list[Evidence]:
    """
    Main entry — called by Engine.
    Unlike other modules, this one takes existing evidence and builds a graph.
    If no evidence_list provided, returns empty.
    """
    if not evidence_list:
        return []

    results = []

    # Build the graph
    graph = _build_graph(evidence_list)

    # Find shared usernames across platforms
    results.extend(_find_shared_usernames(evidence_list))

    # Find email-to-account links
    results.extend(_find_email_account_links(evidence_list))

    # Find breach connections
    results.extend(_find_breach_connections(evidence_list))

    # Graph statistics
    results.append(_compute_stats(evidence_list, graph))

    return results
