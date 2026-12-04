"""
OUO-Forensics — Deep Scan Module
Phase 2 of investigation: takes found accounts and digs DEEPER.

For each found account, extracts:
  - Full name, bio, location, company
  - Profile photo URL
  - Connected accounts / links in bio
  - Additional emails and phone numbers
  - Account creation date, follower count
  - Any other linked identities

This is the "tree branching" — each account found becomes
a new node with more connections to discover.
"""

import asyncio
import aiohttp
import re
import json
import hashlib
from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_errors = []


# ══════════════════════════════════════════════════════════════
# API-based deep extractors — structured data, most reliable
# ══════════════════════════════════════════════════════════════

async def _deep_github(session, username) -> list[Evidence]:
    """GitHub API — rich profile data, repos, emails from commits."""
    results = []
    try:
        # 1. Profile data
        url = f"https://api.github.com/users/{username}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=12),
                               ssl=False) as resp:
            if resp.status != 200:
                return results
            data = await resp.json()

        name = data.get("name", "")
        email = data.get("email", "")
        bio = data.get("bio", "")
        company = data.get("company", "")
        location = data.get("location", "")
        blog = data.get("blog", "")
        twitter = data.get("twitter_username", "")
        avatar = data.get("avatar_url", "")
        created = data.get("created_at", "")
        repos = data.get("public_repos", 0)
        followers = data.get("followers", 0)

        profile_parts = []
        if name:
            profile_parts.append(f"Name: {name}")
        if email:
            profile_parts.append(f"Email: {email}")
        if bio:
            profile_parts.append(f"Bio: {bio[:150]}")
        if company:
            profile_parts.append(f"Company: {company}")
        if location:
            profile_parts.append(f"Location: {location}")
        if blog:
            profile_parts.append(f"Blog: {blog}")
        if twitter:
            profile_parts.append(f"Twitter: @{twitter}")
        if created:
            profile_parts.append(f"Joined: {created[:10]}")
        profile_parts.append(f"Repos: {repos} | Followers: {followers}")

        if profile_parts:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.ACCOUNT,
                value=f"GitHub profile: {username}",
                description=" | ".join(profile_parts),
                confidence=Confidence.CONFIRMED,
                method="GitHub API deep scan",
                raw_data=data,
                tags=["github", "deep", "profile"],
            ))

        # Extract additional identities
        if email and email.strip():
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.EMAIL,
                value=email,
                description=f"Email found on GitHub profile of {username}",
                confidence=Confidence.HIGH,
                method="GitHub API profile",
                tags=["email", "github", "discovered"],
            ))

        if twitter:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.USERNAME,
                value=twitter,
                description=f"Twitter username found on GitHub profile of {username}",
                confidence=Confidence.HIGH,
                method="GitHub API profile",
                links_to=[f"https://x.com/{twitter}"],
                tags=["username", "twitter", "discovered"],
            ))

        if blog and ('http' in blog or '.' in blog):
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.DOMAIN,
                value=blog if blog.startswith('http') else f"https://{blog}",
                description=f"Personal website/blog from GitHub profile",
                confidence=Confidence.HIGH,
                method="GitHub API profile",
                tags=["domain", "blog", "discovered"],
            ))

        if location:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.LOCATION,
                value=location,
                description=f"Location from GitHub profile: {location}",
                confidence=Confidence.MEDIUM,
                method="GitHub API profile",
                tags=["location", "github"],
            ))

        if avatar:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.IMAGE,
                value=avatar,
                description=f"GitHub avatar/profile photo",
                confidence=Confidence.CONFIRMED,
                method="GitHub API profile",
                tags=["image", "avatar", "github"],
            ))

        # 2. Check recent repos for commit emails
        try:
            repos_url = f"https://api.github.com/users/{username}/repos?sort=updated&per_page=5"
            async with session.get(repos_url, timeout=aiohttp.ClientTimeout(total=10),
                                   ssl=False) as resp:
                if resp.status == 200:
                    repos_data = await resp.json()
                    for repo in repos_data[:3]:
                        repo_name = repo.get("full_name", "")
                        if not repo_name:
                            continue
                        # Get recent commits
                        commits_url = f"https://api.github.com/repos/{repo_name}/commits?per_page=5"
                        async with session.get(commits_url, timeout=aiohttp.ClientTimeout(total=8),
                                               ssl=False) as cresp:
                            if cresp.status == 200:
                                commits = await cresp.json()
                                for commit in commits[:3]:
                                    author = commit.get("commit", {}).get("author", {})
                                    commit_email = author.get("email", "")
                                    commit_name = author.get("name", "")
                                    if (commit_email and
                                        "@users.noreply.github.com" not in commit_email and
                                        commit_email != email):
                                        results.append(Evidence(
                                            source="deep_scan",
                                            finding_type=EvidenceType.EMAIL,
                                            value=commit_email,
                                            description=f"Email from git commits in {repo_name} (author: {commit_name})",
                                            confidence=Confidence.HIGH,
                                            method="GitHub commits API",
                                            tags=["email", "git", "commit", "discovered"],
                                        ))
        except Exception:
            pass

    except asyncio.TimeoutError:
        _errors.append("GitHub deep: timeout")
    except Exception as e:
        _errors.append(f"GitHub deep: {type(e).__name__}")
    return results


async def _deep_gravatar(session, email) -> list[Evidence]:
    """Gravatar — profile photo, linked accounts, display name."""
    results = []
    try:
        email_hash = hashlib.md5(email.lower().strip().encode()).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False) as resp:
            if resp.status != 200:
                return results
            data = await resp.json()

        entry = data.get("entry", [{}])[0]
        display_name = entry.get("displayName", "")
        about = entry.get("aboutMe", "")
        profile_url = entry.get("profileUrl", "")
        photos = entry.get("photos", [])
        accounts = entry.get("accounts", [])
        urls = entry.get("urls", [])
        name_data = entry.get("name", {})
        location = entry.get("currentLocation", "")

        # Full name
        full_name = ""
        if name_data:
            parts = [name_data.get("givenName", ""), name_data.get("familyName", "")]
            full_name = " ".join(p for p in parts if p)

        # Profile photo
        if photos:
            for photo in photos:
                photo_url = photo.get("value", "")
                if photo_url:
                    results.append(Evidence(
                        source="deep_scan",
                        finding_type=EvidenceType.IMAGE,
                        value=photo_url,
                        description=f"Gravatar profile photo for {email}",
                        confidence=Confidence.CONFIRMED,
                        method="Gravatar API",
                        tags=["image", "gravatar", "photo"],
                    ))

        # Linked accounts — THIS IS GOLD
        for acct in accounts:
            shortname = acct.get("shortname", "")
            acct_url = acct.get("url", "")
            acct_username = acct.get("username", "")
            acct_display = acct.get("display", "")

            if acct_url:
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.ACCOUNT,
                    value=acct_url,
                    description=f"Gravatar linked account: {shortname} — {acct_display or acct_username}",
                    confidence=Confidence.CONFIRMED,
                    method="Gravatar linked accounts",
                    tags=["account", "gravatar", shortname.lower(), "discovered"],
                ))

            if acct_username and len(acct_username) > 1:
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.USERNAME,
                    value=acct_username,
                    description=f"Username on {shortname} from Gravatar link",
                    confidence=Confidence.HIGH,
                    method="Gravatar linked accounts",
                    tags=["username", shortname.lower(), "discovered"],
                ))

        # URLs in profile
        for u in urls:
            link = u.get("value", "")
            title = u.get("title", "")
            if link:
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.DOMAIN,
                    value=link,
                    description=f"Link from Gravatar profile: {title or link}",
                    confidence=Confidence.HIGH,
                    method="Gravatar profile URLs",
                    tags=["domain", "gravatar", "discovered"],
                ))

        if location:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.LOCATION,
                value=location,
                description=f"Location from Gravatar profile",
                confidence=Confidence.MEDIUM,
                method="Gravatar API",
                tags=["location", "gravatar"],
            ))

        if full_name or display_name:
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.METADATA,
                value=f"Name: {full_name or display_name}",
                description=f"Real name from Gravatar: {full_name or display_name}" +
                            (f" | About: {about[:100]}" if about else ""),
                confidence=Confidence.HIGH,
                method="Gravatar API",
                tags=["name", "gravatar"],
            ))

    except Exception as e:
        _errors.append(f"Gravatar deep: {type(e).__name__}")
    return results


async def _deep_reddit(session, username) -> list[Evidence]:
    """Reddit — account age, karma, subreddit activity."""
    results = []
    try:
        url = f"https://www.reddit.com/user/{username}/about.json"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               ssl=False, headers={**HEADERS, "Accept": "application/json"}) as resp:
            if resp.status != 200:
                return results
            data = await resp.json()

        user_data = data.get("data", {})
        created_utc = user_data.get("created_utc", 0)
        karma = user_data.get("total_karma", user_data.get("link_karma", 0) + user_data.get("comment_karma", 0))
        subreddit = user_data.get("subreddit", {})
        title = subreddit.get("title", "")
        description = subreddit.get("public_description", "")
        icon = user_data.get("icon_img", "")
        snoovatar = user_data.get("snoovatar_img", "")

        import datetime
        created_date = ""
        if created_utc:
            created_date = datetime.datetime.fromtimestamp(created_utc).strftime("%Y-%m-%d")

        parts = [f"Karma: {karma}"]
        if created_date:
            parts.append(f"Joined: {created_date}")
        if title:
            parts.append(f"Display: {title}")
        if description:
            parts.append(f"Bio: {description[:100]}")

        results.append(Evidence(
            source="deep_scan",
            finding_type=EvidenceType.ACCOUNT,
            value=f"Reddit profile: u/{username}",
            description=" | ".join(parts),
            confidence=Confidence.CONFIRMED,
            method="Reddit API deep scan",
            tags=["reddit", "deep", "profile"],
        ))

        if icon and "default" not in icon.lower():
            results.append(Evidence(
                source="deep_scan",
                finding_type=EvidenceType.IMAGE,
                value=icon.split('?')[0],
                description=f"Reddit profile picture",
                confidence=Confidence.HIGH,
                method="Reddit API",
                tags=["image", "reddit", "avatar"],
            ))

    except Exception as e:
        _errors.append(f"Reddit deep: {type(e).__name__}")
    return results


async def _deep_html_profile(session, site_name, url) -> list[Evidence]:
    """
    Generic HTML profile extractor — scrapes meta tags and structured data
    from any found account page. Extracts og:image, og:description, etc.
    """
    results = []
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               allow_redirects=True, ssl=False) as resp:
            if resp.status != 200:
                return results
            text = await resp.text(errors='ignore')

        # Extract og:image — profile photo
        img_match = re.search(
            r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']',
            text, re.IGNORECASE
        )
        if not img_match:
            img_match = re.search(
                r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image["\']',
                text, re.IGNORECASE
            )
        if img_match:
            img_url = img_match.group(1)
            if img_url and 'default' not in img_url.lower() and 'placeholder' not in img_url.lower():
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.IMAGE,
                    value=img_url,
                    description=f"Profile photo from {site_name}",
                    confidence=Confidence.HIGH,
                    method=f"{site_name} og:image extraction",
                    tags=["image", site_name.lower().replace(" ", "_"), "photo"],
                ))

        # Extract og:description — bio/about
        desc_match = re.search(
            r'<meta[^>]+(?:property|name)=["\'](?:og:description|description)["\'][^>]+content=["\']([^"\']+)["\']',
            text, re.IGNORECASE
        )
        if desc_match:
            desc = desc_match.group(1).strip()
            if len(desc) > 10 and 'sign up' not in desc.lower() and 'join' not in desc.lower():
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.METADATA,
                    value=f"{site_name} bio: {desc[:200]}",
                    description=f"Profile description from {site_name}",
                    confidence=Confidence.MEDIUM,
                    method=f"{site_name} meta description",
                    tags=["bio", site_name.lower().replace(" ", "_")],
                ))

        # Extract emails from page text
        emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
        for email in set(emails[:5]):
            if not any(x in email.lower() for x in ['noreply', 'example.com', 'email.com', 'sentry',
                                                       'webpack', 'javascript', '.png', '.jpg']):
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.EMAIL,
                    value=email,
                    description=f"Email found on {site_name} profile page",
                    confidence=Confidence.LOW,
                    method=f"{site_name} HTML scraping",
                    tags=["email", "scraped", "discovered"],
                ))

        # Extract phone numbers from page
        phones = re.findall(r'(?:\+\d{1,3}[\s-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}', text)
        # Filter obvious non-phone numbers (too short, all same digit, etc.)
        for phone in set(phones[:3]):
            digits = re.sub(r'\D', '', phone)
            if 7 <= len(digits) <= 15 and len(set(digits)) > 2:
                results.append(Evidence(
                    source="deep_scan",
                    finding_type=EvidenceType.PHONE,
                    value=phone.strip(),
                    description=f"Phone number found on {site_name} profile",
                    confidence=Confidence.LOW,
                    method=f"{site_name} HTML scraping",
                    tags=["phone", "scraped", "discovered"],
                ))

        # Extract links that look like social media profiles
        social_patterns = [
            (r'(?:href|content)=["\']?(https?://(?:www\.)?twitter\.com/[a-zA-Z0-9_]+)', "Twitter"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?x\.com/[a-zA-Z0-9_]+)', "X/Twitter"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?instagram\.com/[a-zA-Z0-9_.]+)', "Instagram"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?facebook\.com/[a-zA-Z0-9.]+)', "Facebook"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?linkedin\.com/in/[a-zA-Z0-9_-]+)', "LinkedIn"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?youtube\.com/@?[a-zA-Z0-9_-]+)', "YouTube"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?tiktok\.com/@[a-zA-Z0-9_.]+)', "TikTok"),
            (r'(?:href|content)=["\']?(https?://t\.me/[a-zA-Z0-9_]+)', "Telegram"),
            (r'(?:href|content)=["\']?(https?://(?:www\.)?github\.com/[a-zA-Z0-9_-]+)', "GitHub"),
        ]
        found_links = set()
        for pattern, platform in social_patterns:
            matches = re.findall(pattern, text, re.IGNORECASE)
            for link in matches[:2]:
                # Skip generic/navigation links
                if link not in found_links and '/search' not in link and '/share' not in link:
                    found_links.add(link)
                    results.append(Evidence(
                        source="deep_scan",
                        finding_type=EvidenceType.ACCOUNT,
                        value=link,
                        description=f"{platform} link found on {site_name} profile",
                        confidence=Confidence.MEDIUM,
                        method=f"{site_name} link extraction",
                        tags=["account", platform.lower(), "discovered"],
                    ))

    except asyncio.TimeoutError:
        _errors.append(f"{site_name} deep: timeout")
    except Exception as e:
        _errors.append(f"{site_name} deep: {type(e).__name__}")
    return results


# ══════════════════════════════════════════════════════════════
# Main entry point
# ══════════════════════════════════════════════════════════════

# Sites with dedicated API extractors
API_EXTRACTORS = {
    "github":   _deep_github,
    "reddit":   _deep_reddit,
}

# Sites where HTML profile scraping is worthwhile
HTML_SCRAPE_SITES = {
    "instagram", "twitter", "x", "tiktok", "linkedin", "youtube",
    "twitch", "medium", "steam", "soundcloud", "deviantart",
    "behance", "dribbble", "vimeo", "flickr", "last.fm",
    "about.me", "linktree", "fiverr", "telegram", "pinterest",
    "strava", "letterboxd", "pastebin", "myanimelist",
}


async def run(input_value: str, input_type: str = "auto",
              evidence_list: list[Evidence] = None) -> list[Evidence]:
    """
    Deep scan — takes existing evidence and extracts more data.
    This is a POST-PROCESSING module (needs evidence_list).
    """
    global _errors
    _errors = []

    if not evidence_list:
        return []

    results = []

    # Collect accounts found by account discovery
    accounts_to_scan = []
    emails_to_scan = set()

    for ev in evidence_list:
        if ev.finding_type == EvidenceType.ACCOUNT and ev.source == "account_discovery":
            url = ev.value
            site_name = ev.description.replace("Account found on ", "").strip()
            accounts_to_scan.append((site_name, url))
        elif ev.finding_type == EvidenceType.EMAIL:
            emails_to_scan.add(ev.value)

    if not accounts_to_scan and not emails_to_scan:
        return []

    connector = aiohttp.TCPConnector(limit=10, ssl=False, enable_cleanup_closed=True)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = []

        # 1. API-based deep scans
        for site_name, url in accounts_to_scan:
            site_key = site_name.lower().replace("/", "").replace(" ", "")
            if site_key in API_EXTRACTORS:
                # Extract username from URL
                username = url.rstrip('/').split('/')[-1].split('?')[0].lstrip('@')
                tasks.append(API_EXTRACTORS[site_key](session, username))

        # 2. HTML profile scraping for other found accounts
        for site_name, url in accounts_to_scan:
            site_key = site_name.lower().replace("/", "_").replace(" ", "_")
            # Skip API sites (already handled above) and known blocked sites
            if site_key not in API_EXTRACTORS and any(s in site_key for s in HTML_SCRAPE_SITES):
                tasks.append(_deep_html_profile(session, site_name, url))

        # 3. Gravatar deep scan for all emails
        for email in emails_to_scan:
            tasks.append(_deep_gravatar(session, email))

        # Run all in parallel
        all_results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in all_results:
        if isinstance(r, list):
            results.extend(r)
        elif isinstance(r, Exception):
            _errors.append(f"Deep scan: {type(r).__name__}")

    # Deduplicate by value
    seen = set()
    unique = []
    for ev in results:
        key = (ev.finding_type, ev.value.lower().rstrip('/'))
        if key not in seen:
            seen.add(key)
            unique.append(ev)
    results = unique

    # Summary
    new_emails = sum(1 for r in results if r.finding_type == EvidenceType.EMAIL)
    new_usernames = sum(1 for r in results if r.finding_type == EvidenceType.USERNAME)
    new_images = sum(1 for r in results if r.finding_type == EvidenceType.IMAGE)
    new_accounts = sum(1 for r in results if r.finding_type == EvidenceType.ACCOUNT)

    if results:
        results.append(Evidence(
            source="deep_scan",
            finding_type=EvidenceType.METADATA,
            value=f"Deep scan: {len(results)} new findings from {len(accounts_to_scan)} accounts",
            description=(
                f"Discovered: {new_emails} emails, {new_usernames} usernames, "
                f"{new_images} photos, {new_accounts} linked accounts"
                + (f" | Errors: {'; '.join(_errors[:5])}" if _errors else "")
            ),
            confidence=Confidence.CONFIRMED,
            method="Deep profile extraction",
            tags=["deep", "stats"],
        ))

    return results
