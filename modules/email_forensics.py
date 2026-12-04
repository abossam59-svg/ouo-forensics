"""
OUO-Forensics — Email Forensics Module
Analyzes email: provider, linked services, DNS records.

Working free checks:
  - GitHub API (email → user lookup)
  - Gravatar (MD5 hash check)
  - DNS (MX, SPF via dig)
  - Provider analysis (local, no network)
"""

import asyncio
import aiohttp
import hashlib
import subprocess
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
}

_errors = []


async def _check_github(session: aiohttp.ClientSession, email: str) -> Evidence | None:
    """GitHub API — search users by email (free, no key, 10 req/min)."""
    try:
        url = f"https://api.github.com/search/users?q={email}+in:email"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("total_count", 0) > 0:
                    users = data.get("items", [])
                    user_names = [u.get("login", "?") for u in users[:3]]
                    return Evidence(
                        source="email_forensics",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"GitHub: {', '.join(user_names)}",
                        description=f"GitHub account(s) linked to this email: {', '.join(user_names)}",
                        confidence=Confidence.HIGH,
                        method="GitHub API email search",
                        raw_data={"users": [u.get("login") for u in users[:5]]},
                        links_to=[f"https://github.com/{u.get('login')}" for u in users[:3]],
                        tags=["email", "github", "account"],
                    )
            elif resp.status == 403:
                _errors.append("GitHub: rate limited (10 req/min without token)")
            else:
                _errors.append(f"GitHub: HTTP {resp.status}")
    except asyncio.TimeoutError:
        _errors.append("GitHub: timeout")
    except aiohttp.ClientConnectorError:
        _errors.append("GitHub: connection refused")
    except Exception as e:
        _errors.append(f"GitHub: {type(e).__name__}")
    return None


async def _check_gravatar(session: aiohttp.ClientSession, email: str) -> Evidence | None:
    """Gravatar — check if email has a profile (free, no key)."""
    try:
        email_hash = hashlib.md5(email.lower().strip().encode()).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                entry = data.get("entry", [{}])[0]
                display_name = entry.get("displayName", "")
                profile_url = entry.get("profileUrl", "")
                photos = entry.get("photos", [])
                accounts = entry.get("accounts", [])

                desc_parts = []
                if display_name:
                    desc_parts.append(f"Name: {display_name}")
                if profile_url:
                    desc_parts.append(f"Profile: {profile_url}")
                if photos:
                    desc_parts.append(f"Has profile photo")
                if accounts:
                    acct_names = [a.get("shortname", "") for a in accounts[:5]]
                    desc_parts.append(f"Linked: {', '.join(acct_names)}")

                return Evidence(
                    source="email_forensics",
                    finding_type=EvidenceType.ACCOUNT,
                    value=f"Gravatar: {display_name or email_hash}",
                    description=" | ".join(desc_parts) if desc_parts else "Gravatar profile exists",
                    confidence=Confidence.CONFIRMED,
                    method="Gravatar API (MD5 hash lookup)",
                    raw_data={"hash": email_hash, "name": display_name,
                              "accounts": [a.get("shortname") for a in accounts[:5]]},
                    tags=["email", "gravatar", "account"],
                )
    except asyncio.TimeoutError:
        _errors.append("Gravatar: timeout")
    except aiohttp.ClientConnectorError:
        _errors.append("Gravatar: connection refused")
    except Exception as e:
        _errors.append(f"Gravatar: {type(e).__name__}")
    return None


async def _check_disqus(session: aiohttp.ClientSession, email: str) -> Evidence | None:
    """Disqus — check if email has an account (public API)."""
    try:
        email_hash = hashlib.md5(email.lower().strip().encode()).hexdigest()
        # Disqus uses MD5 of email for avatar
        url = f"https://disqus.com/api/3.0/users/details.json?user=email:{email}&api_key=E8Uh5l5fHZ6gD8U3KycjAIAk46f68Zw7C6eW8WSjZvCLXebZ7p0r1yrYDrLilk2F"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False) as resp:
            if resp.status == 200:
                data = await resp.json()
                if data.get("code") == 0:
                    user = data.get("response", {})
                    name = user.get("name", "")
                    username = user.get("username", "")
                    return Evidence(
                        source="email_forensics",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"Disqus: {username or name}",
                        description=f"Disqus account found | Name: {name} | Username: {username}",
                        confidence=Confidence.HIGH,
                        method="Disqus API",
                        raw_data={"name": name, "username": username},
                        tags=["email", "disqus", "account"],
                    )
    except Exception:
        pass  # Disqus is optional, don't clutter errors
    return None


def _analyze_provider(email: str) -> Evidence:
    """Identify email provider and what it tells us."""
    domain = email.split('@')[1].lower()

    providers = {
        "gmail.com": ("Google/Gmail", "Free consumer account — linked to Google services (Drive, YouTube, Maps, etc.)"),
        "yahoo.com": ("Yahoo", "Free consumer account"),
        "hotmail.com": ("Microsoft/Hotmail", "Free consumer account — linked to Microsoft services"),
        "outlook.com": ("Microsoft/Outlook", "Free consumer account — linked to Microsoft services"),
        "live.com": ("Microsoft/Live", "Free consumer account"),
        "protonmail.com": ("ProtonMail", "Privacy-focused encrypted email — user values anonymity"),
        "proton.me": ("ProtonMail", "Privacy-focused encrypted email — user values anonymity"),
        "tutanota.com": ("Tutanota", "Privacy-focused encrypted email"),
        "tuta.io": ("Tutanota", "Privacy-focused encrypted email"),
        "icloud.com": ("Apple/iCloud", "Apple ecosystem user (iPhone/Mac likely)"),
        "me.com": ("Apple/iCloud", "Apple ecosystem user"),
        "aol.com": ("AOL", "Legacy free email — long-time internet user"),
        "yandex.com": ("Yandex", "Russian email service"),
        "yandex.ru": ("Yandex", "Russian email service"),
        "mail.ru": ("Mail.ru", "Russian email service"),
        "zoho.com": ("Zoho", "Business email — likely small business user"),
        "pm.me": ("ProtonMail", "Privacy-focused (short domain)"),
        "fastmail.com": ("Fastmail", "Privacy-conscious, tech-savvy user"),
        "hey.com": ("HEY", "Tech-forward user (Basecamp ecosystem)"),
        "gmx.com": ("GMX", "Free email — popular in Germany"),
        "web.de": ("Web.de", "German email provider"),
    }

    if domain in providers:
        name, desc = providers[domain]
    else:
        name = domain
        desc = f"Custom/corporate domain: {domain} — likely organizational email"

    return Evidence(
        source="email_forensics",
        finding_type=EvidenceType.EMAIL,
        value=f"Provider: {name}",
        description=desc,
        confidence=Confidence.CONFIRMED,
        method="Domain analysis",
        raw_data={"domain": domain, "provider": name},
        tags=["email", "provider"],
    )


def _analyze_dns(email: str) -> list[Evidence]:
    """Check MX, SPF, DMARC records for the email domain."""
    domain = email.split('@')[1]
    results = []

    # MX records
    try:
        mx_out = subprocess.run(
            ["dig", "+short", "MX", domain],
            capture_output=True, text=True, timeout=5
        )
        if mx_out.stdout.strip():
            mx_records = [r.strip() for r in mx_out.stdout.strip().split('\n') if r.strip()]
            results.append(Evidence(
                source="email_forensics",
                finding_type=EvidenceType.DOMAIN,
                value=f"MX: {', '.join(mx_records[:3])}",
                description=f"Mail servers for {domain}",
                confidence=Confidence.CONFIRMED,
                method="DNS MX lookup (dig)",
                raw_data={"mx_records": mx_records},
                tags=["dns", "mx"],
            ))
    except FileNotFoundError:
        _errors.append("dig: command not found (install dnsutils)")
    except Exception as e:
        _errors.append(f"DNS MX: {type(e).__name__}")

    # SPF record
    try:
        spf_out = subprocess.run(
            ["dig", "+short", "TXT", domain],
            capture_output=True, text=True, timeout=5
        )
        for line in spf_out.stdout.strip().split('\n'):
            if 'spf' in line.lower():
                results.append(Evidence(
                    source="email_forensics",
                    finding_type=EvidenceType.DOMAIN,
                    value=f"SPF: {line[:100]}",
                    description=f"SPF policy for {domain}",
                    confidence=Confidence.CONFIRMED,
                    method="DNS TXT lookup (dig)",
                    raw_data={"spf": line},
                    tags=["dns", "spf"],
                ))
                break

        # DMARC
        dmarc_out = subprocess.run(
            ["dig", "+short", "TXT", f"_dmarc.{domain}"],
            capture_output=True, text=True, timeout=5
        )
        if dmarc_out.stdout.strip():
            results.append(Evidence(
                source="email_forensics",
                finding_type=EvidenceType.DOMAIN,
                value=f"DMARC: {dmarc_out.stdout.strip()[:100]}",
                description=f"DMARC policy for {domain}",
                confidence=Confidence.CONFIRMED,
                method="DNS TXT lookup (dig)",
                tags=["dns", "dmarc"],
            ))
    except Exception:
        pass

    return results


async def run(input_value: str, input_type: str = "email") -> list[Evidence]:
    """Main entry — called by Engine."""
    global _errors
    _errors = []

    email = input_value.strip().lower()
    results = []

    # 1. Provider analysis (local, instant)
    results.append(_analyze_provider(email))

    # 2. DNS analysis (local dig commands)
    results.extend(_analyze_dns(email))

    # 3. Service existence checks (network)
    connector = aiohttp.TCPConnector(limit=10, ssl=False, enable_cleanup_closed=True)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        checks = await asyncio.gather(
            _check_github(session, email),
            _check_gravatar(session, email),
            _check_disqus(session, email),
            return_exceptions=True,
        )

    for r in checks:
        if isinstance(r, Evidence):
            results.append(r)
        elif isinstance(r, Exception):
            _errors.append(f"Check: {type(r).__name__}")

    # 4. Extract username for cross-reference
    username = email.split('@')[0]
    # Clean: remove dots and plus addressing (Gmail-style)
    clean_username = username.split('+')[0].replace('.', '')

    if len(username) > 2:
        results.append(Evidence(
            source="email_forensics",
            finding_type=EvidenceType.USERNAME,
            value=username,
            description=f"Username extracted from email: {email}",
            confidence=Confidence.LOW,
            method="Email prefix extraction",
            tags=["username", "derived"],
        ))

    # Also add cleaned version if different
    if clean_username != username and len(clean_username) > 2:
        results.append(Evidence(
            source="email_forensics",
            finding_type=EvidenceType.USERNAME,
            value=clean_username,
            description=f"Cleaned username (no dots/plus): {clean_username}",
            confidence=Confidence.LOW,
            method="Email prefix normalization",
            tags=["username", "derived"],
        ))

    # 5. Error report
    if _errors:
        results.append(Evidence(
            source="email_forensics",
            finding_type=EvidenceType.METADATA,
            value=f"Email scan: {len(results)} findings, {len(_errors)} errors",
            description="Errors: " + "; ".join(_errors),
            confidence=Confidence.CONFIRMED,
            method="Scan summary",
            tags=["scan", "stats"],
        ))

    return results
