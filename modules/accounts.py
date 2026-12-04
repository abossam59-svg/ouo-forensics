"""
OUO-Forensics — Account Discovery Module v3
Checks username existence across platforms.

Detection strategy (ranked by reliability):
  1. JSON API  — site has a public API returning JSON (best)
  2. Status    — 404 for missing, 200 for existing (good if site uses proper codes)
  3. Meta tags — check og:title, og:url in raw HTML (works even with JS-rendered body)
  4. Contains  — server-rendered HTML contains a known string
  5. Redirect  — site redirects to login/homepage for missing users

NEVER use "not_contains" for JS-rendered error messages — aiohttp can't execute JS.
"""

import asyncio
import aiohttp
import json
import re
from core.evidence import Evidence, EvidenceType, Confidence

# ── Site database ───────────────────────────────────────────────
# Format: (name, url_template, check_function_name)
# Each check function returns True if account EXISTS

TIMEOUT = 12
MAX_CONCURRENT = 30
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
}

_errors = []


# ── Detection helpers ─────────────────────────────────────────

def _api_status(expect=200):
    """Account exists if HTTP status == expect. Best for real APIs."""
    async def check(resp, text):
        return resp.status == expect
    return check

def _api_json_has(key):
    """Account exists if JSON response contains a truthy value for key."""
    async def check(resp, text):
        if resp.status != 200:
            return False
        try:
            data = json.loads(text)
            if isinstance(data, list):
                return len(data) > 0
            return bool(data.get(key))
        except (json.JSONDecodeError, AttributeError):
            return False
    return check

def _api_json_not_null():
    """Account exists if JSON response is not 'null' (HackerNews style)."""
    async def check(resp, text):
        return resp.status == 200 and text.strip() != 'null'
    return check

def _html_has_meta(property_name, must_contain=None):
    """
    Account exists if HTML contains a specific meta tag.
    Meta tags are server-rendered for SEO — works even on JS-heavy sites!
    """
    async def check(resp, text):
        if resp.status == 404:
            return False
        # Look for <meta property="og:title" content="...">
        pattern = rf'<meta[^>]+(?:property|name)=["\']?{re.escape(property_name)}["\']?[^>]+content=["\']([^"\']*)["\']'
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            content = match.group(1)
            if must_contain:
                return must_contain.lower() in content.lower()
            # If meta tag exists and has content, user probably exists
            return bool(content.strip())
        return False
    return check

def _html_has_string(needle):
    """Account exists if the raw HTML contains this string (server-rendered only!)."""
    async def check(resp, text):
        if resp.status == 404:
            return False
        return needle.lower() in text.lower()
    return check

def _html_has_json_key(key):
    """
    Account exists if raw HTML contains a JSON key in a <script> tag.
    TikTok, Instagram etc embed user data as JSON in script tags for SEO.
    This is NOT affected by JavaScript rendering!
    """
    async def check(resp, text):
        if resp.status == 404:
            return False
        # Look for the key in any JSON-like structure in the HTML
        # e.g., "uniqueId":"username" or "username":"xyz"
        return f'"{key}"' in text
    return check

def _status_not_404():
    """Account exists if status is not 404 (and not a server error)."""
    async def check(resp, text):
        return resp.status == 200
    return check

def _keybase_check():
    """Keybase API returns JSON with status code."""
    async def check(resp, text):
        if resp.status != 200:
            return False
        try:
            data = json.loads(text)
            return data.get("status", {}).get("code", -1) == 0
        except (json.JSONDecodeError, AttributeError):
            return False
    return check

def _gitlab_check():
    """GitLab API returns array of users."""
    async def check(resp, text):
        if resp.status != 200:
            return False
        try:
            data = json.loads(text)
            return isinstance(data, list) and len(data) > 0
        except json.JSONDecodeError:
            return False
    return check

def _duolingo_check():
    """Duolingo API returns users array."""
    async def check(resp, text):
        if resp.status != 200:
            return False
        try:
            data = json.loads(text)
            users = data.get("users", [])
            return len(users) > 0
        except (json.JSONDecodeError, AttributeError):
            return False
    return check

def _imgur_check():
    """Imgur API returns account data."""
    async def check(resp, text):
        if resp.status != 200:
            return False
        try:
            data = json.loads(text)
            return bool(data.get("data", {}).get("id"))
        except (json.JSONDecodeError, AttributeError):
            return False
    return check


# ── Site definitions ──────────────────────────────────────────
# (Name, URL template, checker function, confidence if found)

SITES = [
    # Format: (Name, URL_template, checker, confidence, display_url_template)
    # display_url_template is optional (None = use the probe URL as-is)
    # It's used when the probe URL is an ugly API URL but we want to show
    # the clean profile URL in results.

    # ══════════════════════════════════════════════════════════
    # TIER 1: JSON APIs — most reliable, return structured data
    # ══════════════════════════════════════════════════════════
    ("GitHub",      "https://api.github.com/users/{}",                              _api_status(200),    Confidence.CONFIRMED, "https://github.com/{}"),
    ("GitLab",      "https://gitlab.com/api/v4/users?username={}",                  _gitlab_check(),     Confidence.CONFIRMED, "https://gitlab.com/{}"),
    ("Bitbucket",   "https://api.bitbucket.org/2.0/users/{}",                       _api_status(200),    Confidence.CONFIRMED, "https://bitbucket.org/{}"),
    ("Chess.com",   "https://api.chess.com/pub/player/{}",                          _api_status(200),    Confidence.CONFIRMED, "https://chess.com/member/{}"),
    ("Dev.to",      "https://dev.to/api/users/by_username?url={}",                  _api_status(200),    Confidence.CONFIRMED, "https://dev.to/{}"),
    ("Docker Hub",  "https://hub.docker.com/v2/users/{}/",                          _api_status(200),    Confidence.CONFIRMED, "https://hub.docker.com/u/{}"),
    ("Reddit",      "https://www.reddit.com/user/{}/about.json",                    _api_json_has("data"), Confidence.CONFIRMED, "https://www.reddit.com/user/{}"),
    ("HackerNews",  "https://hacker-news.firebaseio.com/v0/user/{}.json",           _api_json_not_null(), Confidence.CONFIRMED, "https://news.ycombinator.com/user?id={}"),
    ("Keybase",     "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}",   _keybase_check(),    Confidence.CONFIRMED, "https://keybase.io/{}"),
    ("Duolingo",    "https://www.duolingo.com/2017-06-30/users?username={}",        _duolingo_check(),   Confidence.CONFIRMED, "https://www.duolingo.com/profile/{}"),
    ("Gravatar",    "https://en.gravatar.com/{}.json",                              _api_status(200),    Confidence.CONFIRMED, "https://gravatar.com/{}"),
    ("Wattpad",     "https://www.wattpad.com/api/v3/users/{}",                      _api_status(200),    Confidence.HIGH,      "https://www.wattpad.com/user/{}"),
    ("Imgur",       "https://api.imgur.com/account/v1/accounts/{}?client_id=546c25a59c58ad7", _imgur_check(), Confidence.HIGH, "https://imgur.com/user/{}"),
    ("Disqus",      "https://disqus.com/api/3.0/users/details.json?user=username:{}&api_key=E8Uh5l5fHZ6gD8U3KycjAIAk46f68Zw7C6eW8WSjZvCLXebZ7p0r1yrYDrLilk2F",
                                                                                     _api_status(200),    Confidence.HIGH,      "https://disqus.com/by/{}"),

    # ══════════════════════════════════════════════════════════
    # TIER 2: Meta tags / JSON in HTML — works on JS-rendered sites!
    # These sites embed user data in <meta> tags or <script> JSON
    # for SEO, so we can detect users without executing JavaScript.
    # ══════════════════════════════════════════════════════════
    ("TikTok",      "https://www.tiktok.com/@{}",         _html_has_json_key("uniqueId"),    Confidence.HIGH,   None),
    ("Instagram",   "https://www.instagram.com/{}/",      _html_has_meta("og:title"),        Confidence.HIGH,   None),
    ("Twitter/X",   "https://x.com/{}",                   _html_has_meta("og:title"),        Confidence.MEDIUM, None),
    ("YouTube",     "https://www.youtube.com/@{}",         _html_has_meta("og:title"),        Confidence.HIGH,   None),
    ("Pinterest",   "https://www.pinterest.com/{}/",       _html_has_meta("og:url"),          Confidence.HIGH,   None),
    ("Medium",      "https://medium.com/@{}",              _html_has_meta("og:title"),        Confidence.HIGH,   None),
    ("Twitch",      "https://www.twitch.tv/{}",            _html_has_meta("og:title"),        Confidence.HIGH,   None),

    # ══════════════════════════════════════════════════════════
    # TIER 3: Server-rendered HTML — string matching works
    # ══════════════════════════════════════════════════════════
    ("Telegram",    "https://t.me/{}",                     _html_has_string("tgme_page_title"), Confidence.HIGH,  None),
    ("Steam",       "https://steamcommunity.com/id/{}",    _html_has_string("Steam Community :: "), Confidence.HIGH, None),
    ("Last.fm",     "https://www.last.fm/user/{}",         _html_has_string("charts-section"),  Confidence.HIGH,  None),
    ("MyAnimeList", "https://myanimelist.net/profile/{}",  _html_has_string("profile-info"),    Confidence.HIGH,  None),
    ("Linktree",    "https://linktr.ee/{}",                _html_has_meta("og:title"),          Confidence.HIGH,  None),
    ("About.me",    "https://about.me/{}",                 _html_has_meta("og:title"),          Confidence.HIGH,  None),

    # ══════════════════════════════════════════════════════════
    # TIER 4: HTTP status code — 200 = exists, 404 = not
    # Less reliable (some sites always return 200)
    # ══════════════════════════════════════════════════════════
    ("npm",         "https://registry.npmjs.org/-/user/org.couchdb.user:{}",  _api_status(200), Confidence.CONFIRMED, "https://www.npmjs.com/~{}"),
    ("PyPI",        "https://pypi.org/user/{}/",                               _status_not_404(), Confidence.MEDIUM,   None),
    ("Replit",      "https://replit.com/@{}",                                   _status_not_404(), Confidence.MEDIUM,   None),
    ("SoundCloud",  "https://soundcloud.com/{}",                               _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Flickr",      "https://www.flickr.com/people/{}/",                       _html_has_meta("og:title"), Confidence.HIGH, None),
    ("DeviantArt",  "https://www.deviantart.com/{}",                           _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Dribbble",    "https://dribbble.com/{}",                                 _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Behance",     "https://www.behance.net/{}",                              _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Vimeo",       "https://vimeo.com/{}",                                    _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Strava",      "https://www.strava.com/athletes/{}",                      _html_has_meta("og:title"), Confidence.MEDIUM, None),
    ("Fiverr",      "https://www.fiverr.com/{}",                               _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Pastebin",    "https://pastebin.com/u/{}",                               _html_has_string("'s Pastebin"),    Confidence.HIGH, None),
    ("Letterboxd",  "https://letterboxd.com/{}/",                              _html_has_meta("og:title"), Confidence.HIGH, None),
    ("Goodreads",   "https://www.goodreads.com/{}",                            _html_has_meta("og:title"), Confidence.MEDIUM, None),
    ("Giphy",       "https://giphy.com/{}",                                    _html_has_meta("og:title"), Confidence.MEDIUM, None),
    ("Roblox",      "https://www.roblox.com/user.aspx?username={}",            _html_has_string("data-userid"),    Confidence.HIGH, None),
    ("Kaggle",      "https://www.kaggle.com/{}",                               _html_has_meta("og:title"), Confidence.MEDIUM, None),
]

_errors = []


async def _check_site(session: aiohttp.ClientSession, semaphore: asyncio.Semaphore,
                       site_name: str, url: str, checker, confidence: Confidence,
                       display_url: str = None) -> dict | None:
    """Check a single site using its custom checker function."""
    async with semaphore:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=TIMEOUT),
                                   allow_redirects=True, ssl=False) as resp:
                # Read body for checkers that need it
                text = await resp.text(errors='ignore')

                # Run the checker
                exists = await checker(resp, text)

                if exists:
                    return {
                        "site": site_name,
                        "url": display_url or url,  # Use clean display URL if available
                        "status": resp.status,
                        "confidence": confidence,
                    }
        except asyncio.TimeoutError:
            _errors.append(f"{site_name}: timeout ({TIMEOUT}s)")
        except aiohttp.ClientConnectorError:
            _errors.append(f"{site_name}: connection refused")
        except aiohttp.ClientError as e:
            _errors.append(f"{site_name}: {type(e).__name__}")
        except Exception as e:
            _errors.append(f"{site_name}: {type(e).__name__}: {str(e)[:60]}")
    return None


async def run(input_value: str, input_type: str = "username") -> list[Evidence]:
    """Main entry point — called by Engine."""
    global _errors
    _errors = []

    username = input_value.strip().lstrip('@')

    # If email, extract the part before @
    if '@' in username:
        username = username.split('@')[0]

    results = []
    semaphore = asyncio.Semaphore(MAX_CONCURRENT)

    connector = aiohttp.TCPConnector(limit=MAX_CONCURRENT, ssl=False,
                                      enable_cleanup_closed=True)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector) as session:
        tasks = []
        for site_name, url_template, checker, confidence, display_url_template in SITES:
            url = url_template.format(username)
            display_url = display_url_template.format(username) if display_url_template else None
            tasks.append(_check_site(session, semaphore, site_name, url, checker, confidence, display_url))

        findings = await asyncio.gather(*tasks)

    found_count = 0
    for f in findings:
        if f is None:
            continue
        found_count += 1

        ev = Evidence(
            source="account_discovery",
            finding_type=EvidenceType.ACCOUNT,
            value=f["url"],
            description=f"Account found on {f['site']}",
            confidence=f["confidence"],
            method=f"HTTP probe (status: {f.get('status')})",
            raw_data=f,
            tags=[f["site"].lower().replace("/", "_").replace(" ", "_"), "account"],
        )
        results.append(ev)

    # Report errors as metadata so user knows what happened
    if _errors:
        err_summary = "; ".join(_errors[:15])
        if len(_errors) > 15:
            err_summary += f" ... and {len(_errors) - 15} more"
        results.append(Evidence(
            source="account_discovery",
            finding_type=EvidenceType.METADATA,
            value=f"Scan: {found_count}/{len(SITES)} found, {len(_errors)} errors",
            description=f"Errors: {err_summary}",
            confidence=Confidence.CONFIRMED,
            method="Scan summary",
            tags=["scan", "stats"],
        ))

    # Always add a summary even if nothing found
    if found_count == 0 and not _errors:
        results.append(Evidence(
            source="account_discovery",
            finding_type=EvidenceType.METADATA,
            value=f"No accounts found for '{username}' across {len(SITES)} sites",
            description="Username not detected on any checked platform",
            confidence=Confidence.CONFIRMED,
            method="Full scan completed",
            tags=["scan", "clean"],
        ))

    return results
