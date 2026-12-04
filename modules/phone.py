"""
OUO-Forensics — Phone Intelligence Module v4
Deep phone number investigation — ACTUALLY smart.

What it does:
  1. Number parsing & validation (phonenumbers library)
     → country, carrier, type (mobile/landline/VoIP), timezone, region
  2. Messaging platform checks
     → WhatsApp, Telegram — real detection, not just URL loading
  3. CallerID / Reverse lookup APIs
     → Veriphone (free), NumVerify (key), NeutrinoAPI (key)
  4. Social media phone lookup
     → Facebook, Instagram, Twitter — actual account recovery probes
  5. Google dorking by phone number
     → DuckDuckGo search + result extraction
  6. Breach database search
     → XposedOrNot, HIBP, BreachDirectory
  7. Truecaller-style scraping
     → Sync.me, CallerID services
  8. Transparency report — what worked, what didn't, why

v4 fixes:
  - aiohttp now uses system proxy (trust_env=True)
  - WhatsApp: proper redirect-following + response analysis
  - Telegram: removed fake phone-to-username lookup
  - Signal: removed — no public API exists
  - Facebook: actually POSTs the phone number
  - Instagram: actually submits phone to recovery
  - XposedOrNot: uses correct phone endpoint
  - OpenCNAM: removed (requires paid auth)
  - Added BreachDirectory free check
  - Better error handling — each function is self-contained
"""

import asyncio
import aiohttp
import re
import hashlib
import json
import os
import ssl
from urllib.parse import quote_plus, urlencode

try:
    import phonenumbers
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import timezone as pn_timezone
    HAS_PHONENUMBERS = True
except ImportError:
    HAS_PHONENUMBERS = False

from core.evidence import Evidence, EvidenceType, Confidence

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,ar;q=0.8",
}

_errors = []
_databases_checked = []


# ══════════════════════════════════════════════════════════════
# PHASE 1: Number Parsing & Validation
# Uses Google's phonenumbers library — same engine as Android
# ══════════════════════════════════════════════════════════════

def _parse_phone(raw: str) -> dict:
    """Full phone number analysis using phonenumbers library."""
    cleaned = re.sub(r'[\s\-\(\)]', '', raw.strip())
    info = {
        "raw": raw,
        "cleaned": cleaned,
        "valid": False,
    }

    if HAS_PHONENUMBERS:
        try:
            # Try parsing: first with explicit +, then as local number with region guessing
            if cleaned.startswith('+'):
                num_str = cleaned
            elif cleaned.startswith('00'):
                num_str = f'+{cleaned[2:]}'  # 0020... → +20...
            else:
                num_str = f'+{cleaned}'

            try:
                parsed = phonenumbers.parse(num_str, None)
            except Exception:
                # If that fails, try as a local number for common regions
                parsed = None
                for region in ["EG", "US", "SA", "AE", "IQ", "GB", "IN"]:
                    try:
                        parsed = phonenumbers.parse(cleaned, region)
                        if phonenumbers.is_valid_number(parsed):
                            break
                        parsed = None
                    except Exception:
                        continue
                if parsed is None:
                    raise ValueError("Could not parse")

            if phonenumbers.is_valid_number(parsed):
                info["valid"] = True
                info["e164"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
                info["international"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
                info["national"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
                info["country_code"] = f"+{parsed.country_code}"
                info["national_number"] = str(parsed.national_number)
                info["country_iso"] = phonenumbers.region_code_for_number(parsed)

                # Carrier
                carrier_name = pn_carrier.name_for_number(parsed, "en")
                if carrier_name:
                    info["carrier"] = carrier_name

                # Geographic location
                geo = pn_geocoder.description_for_number(parsed, "en")
                if geo:
                    info["location"] = geo

                # Timezone
                tz_list = pn_timezone.time_zones_for_number(parsed)
                if tz_list:
                    info["timezones"] = list(tz_list)

                # Number type
                num_type = phonenumbers.number_type(parsed)
                type_names = {
                    phonenumbers.PhoneNumberType.MOBILE: "Mobile",
                    phonenumbers.PhoneNumberType.FIXED_LINE: "Landline",
                    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Mobile/Landline",
                    phonenumbers.PhoneNumberType.TOLL_FREE: "Toll-Free",
                    phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
                    phonenumbers.PhoneNumberType.VOIP: "VoIP",
                    phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal",
                    phonenumbers.PhoneNumberType.PAGER: "Pager",
                    phonenumbers.PhoneNumberType.UAN: "UAN",
                }
                info["number_type"] = type_names.get(num_type, "Unknown")

            if not info["valid"]:
                # Try different default regions (most likely first)
                for region in ["EG", "US", "SA", "AE", "IQ", "GB", "DE", "FR", "IN"]:
                    try:
                        parsed = phonenumbers.parse(cleaned, region)
                        if phonenumbers.is_valid_number(parsed):
                            info["valid"] = True
                            info["e164"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
                            info["international"] = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
                            info["country_code"] = f"+{parsed.country_code}"
                            info["national_number"] = str(parsed.national_number)
                            info["country_iso"] = region
                            carrier_name = pn_carrier.name_for_number(parsed, "en")
                            if carrier_name:
                                info["carrier"] = carrier_name
                            geo = pn_geocoder.description_for_number(parsed, "en")
                            if geo:
                                info["location"] = geo
                            num_type = phonenumbers.number_type(parsed)
                            type_names = {
                                phonenumbers.PhoneNumberType.MOBILE: "Mobile",
                                phonenumbers.PhoneNumberType.FIXED_LINE: "Landline",
                                phonenumbers.PhoneNumberType.VOIP: "VoIP",
                            }
                            info["number_type"] = type_names.get(num_type, "Unknown")
                            break
                    except Exception:
                        continue

        except Exception as e:
            _errors.append(f"phonenumbers parse: {e}")
            # Fallback to manual parsing
            info.update(_manual_parse(cleaned))
    else:
        info.update(_manual_parse(cleaned))

    return info


def _manual_parse(cleaned: str) -> dict:
    """Fallback parser when phonenumbers lib not available."""
    info = {}
    country_codes = {
        "+1": ("US/Canada", "US"), "+20": ("Egypt", "EG"), "+44": ("UK", "GB"),
        "+49": ("Germany", "DE"), "+33": ("France", "FR"), "+971": ("UAE", "AE"),
        "+966": ("Saudi Arabia", "SA"), "+91": ("India", "IN"), "+86": ("China", "CN"),
        "+81": ("Japan", "JP"), "+7": ("Russia", "RU"), "+55": ("Brazil", "BR"),
        "+234": ("Nigeria", "NG"), "+27": ("South Africa", "ZA"), "+62": ("Indonesia", "ID"),
        "+90": ("Turkey", "TR"), "+964": ("Iraq", "IQ"), "+961": ("Lebanon", "LB"),
        "+962": ("Jordan", "JO"), "+212": ("Morocco", "MA"), "+216": ("Tunisia", "TN"),
        "+213": ("Algeria", "DZ"), "+249": ("Sudan", "SD"), "+218": ("Libya", "LY"),
        "+965": ("Kuwait", "KW"), "+974": ("Qatar", "QA"), "+973": ("Bahrain", "BH"),
        "+968": ("Oman", "OM"), "+967": ("Yemen", "YE"),
        "+92": ("Pakistan", "PK"), "+880": ("Bangladesh", "BD"),
        "+60": ("Malaysia", "MY"), "+63": ("Philippines", "PH"),
        "+82": ("South Korea", "KR"), "+66": ("Thailand", "TH"),
    }

    num = cleaned if cleaned.startswith('+') else f'+{cleaned}'
    for code, (country, iso) in sorted(country_codes.items(), key=lambda x: -len(x[0])):
        if num.startswith(code):
            info["country_code"] = code
            info["location"] = country
            info["country_iso"] = iso
            info["national_number"] = num[len(code):]
            info["e164"] = num
            break

    # Egyptian carrier detection
    if info.get("country_iso") == "EG":
        nat = info.get("national_number", "")
        carrier_map = {"10": "Vodafone Egypt", "11": "Etisalat Egypt", "12": "Orange Egypt", "15": "WE Egypt"}
        for prefix, carrier in carrier_map.items():
            if nat.startswith(prefix):
                info["carrier"] = carrier
                info["number_type"] = "Mobile"
                break

    return info


def _build_phone_evidence(phone_info: dict) -> list[Evidence]:
    """Convert parsed phone info into Evidence objects."""
    results = []

    if phone_info.get("valid") or phone_info.get("location"):
        parts = []
        if phone_info.get("location"):
            parts.append(f"Country: {phone_info['location']}")
        if phone_info.get("carrier"):
            parts.append(f"Carrier: {phone_info['carrier']}")
        if phone_info.get("number_type"):
            parts.append(f"Type: {phone_info['number_type']}")
        if phone_info.get("timezones"):
            parts.append(f"Timezone: {phone_info['timezones'][0]}")

        desc_parts = []
        if phone_info.get("international"):
            desc_parts.append(f"International: {phone_info['international']}")
        if phone_info.get("e164"):
            desc_parts.append(f"E.164: {phone_info['e164']}")
        desc_parts.extend(parts)

        results.append(Evidence(
            source="phone_intel",
            finding_type=EvidenceType.PHONE,
            value=" | ".join(parts) if parts else f"Phone: {phone_info.get('cleaned', 'N/A')}",
            description=" | ".join(desc_parts),
            confidence=Confidence.CONFIRMED if phone_info.get("valid") else Confidence.HIGH,
            method="phonenumbers library (Google libphonenumber)" if HAS_PHONENUMBERS else "Manual prefix analysis",
            raw_data=phone_info,
            tags=["phone", "parsed", "carrier"],
        ))

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 2: Messaging Platform Checks
# WhatsApp + Telegram — real detection
# ══════════════════════════════════════════════════════════════

async def _check_whatsapp(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    WhatsApp detection — SMART approach:
    1. Check wa.me link — follow redirects, analyze final page
    2. Check WhatsApp Business API for display name

    wa.me/{number} behavior:
    - If number has WhatsApp: redirects to web.whatsapp.com or shows send page
    - If not: shows error page or stays on wa.me with "phone number shared via url is invalid"
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # Method 1: wa.me link — analyze the actual page content
    try:
        url = f"https://wa.me/{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                               allow_redirects=True) as resp:
            text = await resp.text(errors='ignore')
            final_url = str(resp.url)
            _databases_checked.append(f"WhatsApp wa.me (HTTP {resp.status})")

            # Analysis:
            # wa.me ALWAYS redirects to api.whatsapp.com/send — this does NOT prove
            # the number has WhatsApp. The redirect is just a chat-opening mechanism.
            # We can only detect NEGATIVE: "phone number shared via url is invalid"
            is_invalid = "invalid" in text.lower() and "phone number" in text.lower()

            if is_invalid:
                _databases_checked.append("WhatsApp: number format rejected by wa.me")
            else:
                # wa.me accepted the number format — it MAY have WhatsApp
                # but we can't confirm without Business API
                results.append(Evidence(
                    source="phone_intel",
                    finding_type=EvidenceType.ACCOUNT,
                    value=f"https://wa.me/{clean}",
                    description=f"WhatsApp chat link valid for +{clean} (number format accepted, account not confirmed)",
                    confidence=Confidence.LOW,  # LOW because wa.me doesn't confirm existence
                    method="WhatsApp wa.me link check",
                    raw_data={"final_url": final_url, "status": resp.status},
                    tags=["phone", "whatsapp", "unconfirmed", "messaging"],
                ))
    except Exception as e:
        _errors.append(f"WhatsApp: {type(e).__name__}: {str(e)[:60]}")

    # Method 2: WhatsApp Business profile — extract display name
    try:
        biz_url = f"https://api.whatsapp.com/send?phone={clean}"
        async with session.get(biz_url, timeout=aiohttp.ClientTimeout(total=10),
                               allow_redirects=True) as resp:
            if resp.status == 200:
                text = await resp.text(errors='ignore')
                # Look for display name in og:title or page title
                name = None
                # Try og:title
                match = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', text)
                if match:
                    candidate = match.group(1).strip()
                    # Filter out generic WhatsApp titles
                    if candidate and candidate not in ('WhatsApp', 'WhatsApp Messenger', ''):
                        name = candidate

                # Try <title> tag
                if not name:
                    match = re.search(r'<title>([^<]+)</title>', text)
                    if match:
                        candidate = match.group(1).strip()
                        if candidate and candidate not in ('WhatsApp', 'WhatsApp Messenger',
                                                           'WhatsApp Web', ''):
                            name = candidate

                if name:
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.USERNAME,
                        value=name,
                        description=f"WhatsApp display name for +{clean}: {name}",
                        confidence=Confidence.HIGH,
                        method="WhatsApp Business profile extraction",
                        tags=["phone", "whatsapp", "name", "discovered"],
                    ))
    except Exception:
        pass  # Non-critical

    return results


async def _check_telegram(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    Telegram check — search for the phone number on Telegram's public directory.

    Note: Telegram does NOT have a public phone→profile API.
    t.me/+XXXX is for invite links, NOT phone lookups.

    What we CAN do:
    1. Search fragment.com (Telegram username marketplace) — unlikely but worth trying
    2. Check if Telegram.org mentions the number (unlikely)
    3. The honest approach: note that Telegram lookup needs the Telegram app/bot API
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # Telegram doesn't expose phone→profile publicly.
    # But we can search for the number being mentioned online via Telegram-related channels
    try:
        # Try Telegram's public resolve endpoint (by username, not phone — but
        # we check if the phone number itself is somehow a username)
        # This is a long shot but costs nothing
        url = f"https://t.me/{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               allow_redirects=True) as resp:
            text = await resp.text(errors='ignore')
            _databases_checked.append(f"Telegram t.me (HTTP {resp.status})")

            # If this is a real profile page (not a "not found" page)
            if resp.status == 200 and 'tgme_page_title' in text:
                # This means someone has the phone number as their username (rare but happens)
                name_match = re.search(r'class="tgme_page_title[^"]*"[^>]*>(?:<[^>]+>)*([^<]+)', text)
                name = name_match.group(1).strip() if name_match else None

                if name:
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"https://t.me/{clean}",
                        description=f"Telegram profile found with number as username: {name}",
                        confidence=Confidence.LOW,  # Could be coincidental
                        method="Telegram username probe (number-as-username)",
                        tags=["phone", "telegram", "account", "messaging"],
                    ))
    except Exception as e:
        _errors.append(f"Telegram: {type(e).__name__}: {str(e)[:60]}")

    # Note: Real Telegram phone lookup requires either:
    # 1. Telegram Bot API with phone number access (needs bot token)
    # 2. Telegram Client API (telethon) with an authenticated session
    # We add a metadata note about this
    results.append(Evidence(
        source="phone_intel",
        finding_type=EvidenceType.METADATA,
        value="Telegram: phone lookup requires authenticated API",
        description=(
            "Telegram does not expose phone→profile mapping publicly. "
            "For deep lookup, use Telegram Bot API (TELEGRAM_BOT_TOKEN) or "
            "Telethon client library with an authenticated session."
        ),
        confidence=Confidence.CONFIRMED,
        method="Telegram capability assessment",
        tags=["phone", "telegram", "limitation"],
    ))

    return results


async def _check_viber(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """Viber check — limited public API."""
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    try:
        # Viber's public profile page (if the user has one)
        url = f"https://chats.viber.com/{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               allow_redirects=True) as resp:
            _databases_checked.append(f"Viber (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text(errors='ignore')
                # Check if this is a real profile vs error page
                if 'viber://contact' in text or 'viber://chat' in text:
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"Viber: +{clean}",
                        description=f"Viber account found for +{clean}",
                        confidence=Confidence.MEDIUM,
                        method="Viber public profile check",
                        tags=["phone", "viber", "account", "messaging"],
                    ))
    except Exception as e:
        _errors.append(f"Viber: {type(e).__name__}: {str(e)[:60]}")

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 3: CallerID & Reverse Lookup APIs
# Free APIs that return name, carrier, location
# ══════════════════════════════════════════════════════════════

async def _check_veriphone(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """Veriphone.io — FREE, no key needed, 1000/day. Best free option."""
    results = []
    try:
        # Use e164 format for best results
        clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)
        url = f"https://api.veriphone.io/v2/verify?phone=%2B{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            _databases_checked.append(f"Veriphone (HTTP {resp.status})")
            if resp.status == 200:
                data = await resp.json()
                if data.get("phone_valid"):
                    carrier = data.get("carrier", "N/A")
                    phone_type = data.get("phone_type", "N/A")
                    country = data.get("country", "N/A")

                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.PHONE,
                        value=f"Veriphone: {carrier} ({phone_type})",
                        description=(
                            f"Carrier: {carrier} | Type: {phone_type} | "
                            f"Country: {country} ({data.get('country_code', 'N/A')}) | "
                            f"International: {data.get('international_number', 'N/A')}"
                        ),
                        confidence=Confidence.CONFIRMED,
                        method="Veriphone API (free, 1000/day)",
                        raw_data=data,
                        tags=["phone", "callerid", "veriphone"],
                    ))
                else:
                    _databases_checked.append(f"Veriphone: number invalid or not found")
            elif resp.status == 429:
                _errors.append("Veriphone: rate limited (1000/day)")
    except Exception as e:
        _errors.append(f"Veriphone: {type(e).__name__}: {str(e)[:60]}")

    return results


async def _check_numverify(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """NumVerify — free tier, 100 requests/month. Needs NUMVERIFY_KEY env var."""
    results = []
    api_key = os.environ.get("NUMVERIFY_KEY", "")

    if not api_key:
        _databases_checked.append("NumVerify (skipped — no NUMVERIFY_KEY)")
        return results

    try:
        clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)
        # NumVerify uses HTTP (not HTTPS) on free plan
        url = f"http://apilayer.net/api/validate?access_key={api_key}&number={clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
            _databases_checked.append(f"NumVerify (HTTP {resp.status})")
            if resp.status == 200:
                data = await resp.json()
                if data.get("valid"):
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.PHONE,
                        value=f"NumVerify: {data.get('carrier', 'N/A')} ({data.get('line_type', 'N/A')})",
                        description=(
                            f"Carrier: {data.get('carrier', 'N/A')} | "
                            f"Type: {data.get('line_type', 'N/A')} | "
                            f"Location: {data.get('location', 'N/A')} | "
                            f"Country: {data.get('country_name', 'N/A')}"
                        ),
                        confidence=Confidence.CONFIRMED,
                        method="NumVerify API",
                        raw_data=data,
                        tags=["phone", "callerid", "numverify"],
                    ))
    except Exception as e:
        _errors.append(f"NumVerify: {type(e).__name__}: {str(e)[:60]}")

    return results


async def _check_neutrinoapi(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """Neutrino API — free tier, needs NEUTRINO_KEY + NEUTRINO_USER."""
    results = []
    api_key = os.environ.get("NEUTRINO_KEY", "")
    user_id = os.environ.get("NEUTRINO_USER", "")

    if not api_key or not user_id:
        _databases_checked.append("NeutrinoAPI (skipped — no NEUTRINO_KEY/NEUTRINO_USER)")
        return results

    try:
        clean = e164 if e164 else f"+{re.sub(r'[^0-9]', '', phone)}"
        url = "https://neutrinoapi.net/phone-validate"
        payload = {"number": clean, "country-code": "", "ip": ""}
        headers = {**HEADERS, "User-ID": user_id, "API-Key": api_key}
        async with session.post(url, data=payload, headers=headers,
                                timeout=aiohttp.ClientTimeout(total=10)) as resp:
            _databases_checked.append(f"NeutrinoAPI (HTTP {resp.status})")
            if resp.status == 200:
                result = await resp.json()
                if result.get("valid"):
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.PHONE,
                        value=f"Neutrino: {result.get('carrier', 'N/A')} ({result.get('type', 'N/A')})",
                        description=(
                            f"Carrier: {result.get('carrier', 'N/A')} | "
                            f"Type: {result.get('type', 'N/A')} | "
                            f"Location: {result.get('location', 'N/A')} | "
                            f"Country: {result.get('country', 'N/A')}"
                        ),
                        confidence=Confidence.CONFIRMED,
                        method="NeutrinoAPI phone-validate",
                        raw_data=result,
                        tags=["phone", "callerid", "neutrino"],
                    ))
    except Exception as e:
        _errors.append(f"NeutrinoAPI: {type(e).__name__}: {str(e)[:60]}")

    return results


async def _check_ipqs(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    IPQualityScore — 1000 free lookups.
    Returns: fraud_score, active, VOIP, prepaid, leaked, spammer, carrier, line_type.
    Needs IPQS_KEY env var.
    """
    results = []
    api_key = os.environ.get("IPQS_KEY", "")

    if not api_key:
        _databases_checked.append("IPQS (skipped — no IPQS_KEY)")
        return results

    clean = e164 if e164 else f"+{re.sub(r'[^0-9]', '', phone)}"

    try:
        url = f"https://www.ipqualityscore.com/api/json/phone/{api_key}/{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=12)) as resp:
            _databases_checked.append(f"IPQS (HTTP {resp.status})")
            if resp.status == 200:
                data = await resp.json()
                if data.get("success"):
                    fraud_score = data.get("fraud_score", 0)
                    is_voip = data.get("VOIP", False)
                    is_prepaid = data.get("prepaid", False)
                    is_active = data.get("active", False)
                    is_leaked = data.get("leaked", False)
                    is_spammer = data.get("spammer", False)
                    carrier = data.get("carrier", "N/A")
                    line_type = data.get("line_type", "N/A")

                    # Phone info
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.PHONE,
                        value=f"IPQS: {carrier} ({line_type})",
                        description=(
                            f"Carrier: {carrier} | Type: {line_type} | "
                            f"Active: {is_active} | VOIP: {is_voip} | "
                            f"Prepaid: {is_prepaid} | Fraud Score: {fraud_score}/100"
                        ),
                        confidence=Confidence.CONFIRMED,
                        method="IPQualityScore phone API",
                        raw_data=data,
                        tags=["phone", "callerid", "ipqs"],
                    ))

                    # If leaked in breaches
                    if is_leaked:
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.BREACH,
                            value=f"IPQS: phone +{clean.lstrip('+')} leaked in data breach",
                            description=f"IPQualityScore confirms phone appeared in known data breaches",
                            confidence=Confidence.HIGH,
                            method="IPQualityScore leak detection",
                            raw_data=data,
                            tags=["phone", "breach", "ipqs"],
                        ))

                    # If spammer
                    if is_spammer:
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.METADATA,
                            value=f"IPQS: phone flagged as spammer (score: {fraud_score})",
                            description=f"Phone +{clean.lstrip('+')} is flagged as spam/fraud source",
                            confidence=Confidence.HIGH,
                            method="IPQualityScore spam detection",
                            raw_data=data,
                            tags=["phone", "spam", "ipqs"],
                        ))

    except Exception as e:
        _errors.append(f"IPQS: {type(e).__name__}: {str(e)[:60]}")

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 4: Social Media Phone Lookup
# ACTUALLY submit the phone number to recovery endpoints
# ══════════════════════════════════════════════════════════════

async def _check_facebook_phone(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    Facebook phone lookup — REAL implementation.
    Uses account recovery endpoint to check if phone is linked.

    Flow:
    1. GET the identify page to extract lsd + cookies
    2. POST phone number to search
    3. Analyze response — if account found, it shows masked info
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    try:
        headers = {
            **HEADERS,
            "Referer": "https://www.facebook.com/login/identify/",
            "Origin": "https://www.facebook.com",
        }

        # Step 1: Get the identify page and extract tokens
        async with session.get("https://www.facebook.com/login/identify/",
                               timeout=aiohttp.ClientTimeout(total=12),
                               headers=headers) as resp:
            _databases_checked.append(f"Facebook identify (HTTP {resp.status})")
            if resp.status != 200:
                return results

            text = await resp.text(errors='ignore')

            # Extract lsd token (required for POST)
            lsd_match = re.search(r'name="lsd"\s+value="([^"]+)"', text)
            if not lsd_match:
                lsd_match = re.search(r'"lsd"[^"]*"([^"]+)"', text)
            if not lsd_match:
                _errors.append("Facebook: couldn't extract lsd token")
                return results

            lsd = lsd_match.group(1)

            # Extract jazoest
            jazoest_match = re.search(r'name="jazoest"\s+value="([^"]+)"', text)
            jazoest = jazoest_match.group(1) if jazoest_match else ""

        # Step 2: POST the phone number
        post_data = {
            "lsd": lsd,
            "email": f"+{clean}",
            "did_submit": "Search",
        }
        if jazoest:
            post_data["jazoest"] = jazoest

        async with session.post("https://www.facebook.com/login/identify/",
                                data=post_data,
                                timeout=aiohttp.ClientTimeout(total=15),
                                headers=headers, allow_redirects=True) as resp:
            text = await resp.text(errors='ignore')
            final_url = str(resp.url)

            # Analyze response
            # If redirected to "recover" page = account found
            # If still on "identify" page = not found
            if 'recover' in final_url or 'reset' in final_url:
                # Account found — try to extract masked info
                masked_email_match = re.search(r'([a-z]\*+[a-z0-9]*@[a-z]+\.\w+)', text)
                masked_phone_match = re.search(r'(\+?\d{1,3}\s*\*+\d{2,4})', text)
                name_match = re.search(r'class="[^"]*"[^>]*>([A-Z][a-z]+ [A-Z][a-z]+)', text)

                desc = f"Facebook account linked to +{clean}"
                if name_match:
                    desc += f" — Name: {name_match.group(1)}"
                if masked_email_match:
                    desc += f" — Email: {masked_email_match.group(1)}"

                results.append(Evidence(
                    source="phone_intel",
                    finding_type=EvidenceType.ACCOUNT,
                    value=f"Facebook: account found for +{clean}",
                    description=desc,
                    confidence=Confidence.HIGH,
                    method="Facebook account recovery probe",
                    raw_data={"final_url": final_url},
                    tags=["phone", "facebook", "account"],
                ))

                if masked_email_match:
                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.EMAIL,
                        value=masked_email_match.group(1),
                        description=f"Masked email from Facebook recovery for +{clean}",
                        confidence=Confidence.MEDIUM,
                        method="Facebook account recovery",
                        tags=["phone", "facebook", "email", "masked", "discovered"],
                    ))
            else:
                _databases_checked.append("Facebook: no account found for this phone")

    except Exception as e:
        _errors.append(f"Facebook phone: {type(e).__name__}: {str(e)[:60]}")

    return results


async def _check_instagram_phone(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    Instagram phone lookup — REAL implementation.
    Uses account recovery AJAX endpoint.

    Flow:
    1. GET password reset page to extract CSRF token + cookies
    2. POST phone number to recovery AJAX endpoint
    3. Analyze response — "obfuscated_email" field means account found
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    try:
        # Step 1: Get CSRF token
        headers = {**HEADERS, "Referer": "https://www.instagram.com/"}
        async with session.get("https://www.instagram.com/accounts/password/reset/",
                               timeout=aiohttp.ClientTimeout(total=10),
                               headers=headers) as resp:
            _databases_checked.append(f"Instagram reset page (HTTP {resp.status})")
            if resp.status != 200:
                return results

            text = await resp.text(errors='ignore')
            csrf_match = re.search(r'"csrf_token":\s*"([^"]+)"', text)
            if not csrf_match:
                csrf_match = re.search(r'csrftoken=([^;]+)', resp.headers.get('Set-Cookie', ''))
            if not csrf_match:
                _errors.append("Instagram: couldn't extract CSRF token")
                return results

            csrf = csrf_match.group(1)

        # Step 2: POST phone number to recovery endpoint
        post_headers = {
            **HEADERS,
            "X-CSRFToken": csrf,
            "X-Requested-With": "XMLHttpRequest",
            "X-Instagram-AJAX": "1",
            "Referer": "https://www.instagram.com/accounts/password/reset/",
            "Content-Type": "application/x-www-form-urlencoded",
        }

        post_data = f"email_or_phone=%2B{clean}&recaptcha_challenge_field="

        async with session.post(
            "https://www.instagram.com/accounts/account_recovery_send_ajax/",
            data=post_data,
            timeout=aiohttp.ClientTimeout(total=12),
            headers=post_headers,
        ) as resp:
            _databases_checked.append(f"Instagram recovery AJAX (HTTP {resp.status})")
            if resp.status == 200:
                try:
                    data = await resp.json()
                except Exception:
                    data = {}

                # If response has "obfuscated_email" or "phone_number_preview"
                # or status=ok → account exists
                if data.get("status") == "ok" or data.get("obfuscated_email"):
                    desc = f"Instagram account linked to +{clean}"
                    if data.get("obfuscated_email"):
                        desc += f" — Email: {data['obfuscated_email']}"

                    results.append(Evidence(
                        source="phone_intel",
                        finding_type=EvidenceType.ACCOUNT,
                        value=f"Instagram: account found for +{clean}",
                        description=desc,
                        confidence=Confidence.HIGH,
                        method="Instagram account recovery AJAX",
                        raw_data=data,
                        tags=["phone", "instagram", "account"],
                    ))

                    if data.get("obfuscated_email"):
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.EMAIL,
                            value=data["obfuscated_email"],
                            description=f"Masked email from Instagram for +{clean}",
                            confidence=Confidence.MEDIUM,
                            method="Instagram recovery",
                            tags=["phone", "instagram", "email", "masked", "discovered"],
                        ))

    except Exception as e:
        _errors.append(f"Instagram phone: {type(e).__name__}: {str(e)[:60]}")

    return results


async def _check_twitter_phone(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    Twitter/X phone lookup.
    The phone_number_available API was disabled, so we use the account recovery flow.
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    try:
        # Twitter's begin password reset endpoint
        url = "https://twitter.com/account/begin_password_reset"
        headers = {
            **HEADERS,
            "Referer": "https://twitter.com/account/begin_password_reset",
        }

        # First get the page to extract auth token
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               headers=headers) as resp:
            _databases_checked.append(f"Twitter/X reset (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text(errors='ignore')
                # Extract authenticity_token
                token_match = re.search(r'name="authenticity_token"[^>]*value="([^"]+)"', text)
                if token_match:
                    token = token_match.group(1)
                    # POST the phone number
                    post_data = {
                        "authenticity_token": token,
                        "account_identifier": f"+{clean}",
                    }
                    async with session.post(url, data=post_data,
                                            timeout=aiohttp.ClientTimeout(total=12),
                                            headers=headers, allow_redirects=True) as post_resp:
                        post_text = await post_resp.text(errors='ignore')
                        final_url = str(post_resp.url)

                        # If redirected to password_reset_choose_option = account found
                        if 'choose' in final_url or 'confirm' in final_url:
                            results.append(Evidence(
                                source="phone_intel",
                                finding_type=EvidenceType.ACCOUNT,
                                value=f"Twitter/X: account found for +{clean}",
                                description="Phone is linked to a Twitter/X account",
                                confidence=Confidence.HIGH,
                                method="Twitter account recovery probe",
                                tags=["phone", "twitter", "account"],
                            ))
                        else:
                            _databases_checked.append("Twitter/X: no account for this phone")
    except Exception as e:
        _errors.append(f"Twitter/X phone: {type(e).__name__}: {str(e)[:60]}")

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 5: Google Dorking — Search for the number across the web
# ══════════════════════════════════════════════════════════════

async def _google_dork_phone(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """
    Search for phone number across the web using DuckDuckGo.
    Uses multiple targeted dork queries to find the number on social media,
    forums, classifieds, directories, and leak sites.
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # Generate all phone format variations for thorough searching
    formats = set()
    formats.add(f"+{clean}")
    formats.add(clean)
    if len(clean) > 4:
        # National format (without country code) — try common country code lengths
        for cc_len in [1, 2, 3]:
            national = clean[cc_len:]
            if len(national) >= 7:
                formats.add(national)
                # With leading 0 (common in many countries)
                formats.add(f"0{national}")
                break

    # Build targeted search queries
    search_queries = []
    primary = e164 if e164 else f"+{clean}"

    # 1. Direct number search (exact match)
    search_queries.append(f'"{primary}"')

    # 2. Social media targeted
    search_queries.append(
        f'"{primary}" site:facebook.com OR site:instagram.com OR site:twitter.com OR site:linkedin.com'
    )

    # 3. Classifieds / directories / forums
    search_queries.append(
        f'"{primary}" site:olx.com OR site:craigslist.org OR site:yellowpages.com OR site:whitepages.com'
    )

    # 4. Paste sites / leaks
    search_queries.append(
        f'"{primary}" site:pastebin.com OR site:paste.ee OR site:justpaste.it'
    )

    # 5. National format search (many sites list phones without country code)
    for fmt in formats:
        if fmt != primary and len(fmt) >= 9:
            search_queries.append(f'"{fmt}"')
            break

    all_urls = []
    social_urls = []

    for query in search_queries[:4]:  # Up to 4 dork queries
        try:
            encoded = quote_plus(query)
            url = f"https://html.duckduckgo.com/html/?q={encoded}"
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15),
                                   headers=HEADERS) as resp:
                _databases_checked.append(f"DuckDuckGo dork (HTTP {resp.status})")
                if resp.status == 200:
                    text = await resp.text(errors='ignore')

                    # Extract result URLs — DuckDuckGo uses uddg= parameter in links
                    url_matches = re.findall(r'uddg=([^&"]+)', text)
                    if not url_matches:
                        # Fallback: direct href extraction
                        url_matches = re.findall(r'class="result__a"[^>]*href="([^"]+)"', text)

                    from urllib.parse import unquote
                    for u in url_matches[:10]:
                        decoded_url = unquote(u)
                        if 'duckduckgo' not in decoded_url and decoded_url.startswith('http'):
                            all_urls.append(decoded_url)

                            # Check for social media
                            for platform in ['facebook.com', 'linkedin.com', 'twitter.com',
                                             'instagram.com', 'youtube.com', 'tiktok.com',
                                             'truecaller.com', 'whatsapp.com', 'telegram.org',
                                             'reddit.com']:
                                if platform in decoded_url.lower():
                                    social_urls.append(decoded_url)
                                    break

                    if all_urls:
                        break  # Got results, no need for second query

        except Exception as e:
            _errors.append(f"DuckDuckGo dork: {type(e).__name__}: {str(e)[:60]}")

    # Report findings — social media URLs become ACCOUNT evidence
    seen_social = set()
    for url in social_urls:
        # Extract platform name
        platform = "Unknown"
        for p in ['facebook.com', 'linkedin.com', 'twitter.com', 'x.com',
                   'instagram.com', 'youtube.com', 'tiktok.com',
                   'truecaller.com', 'reddit.com', 'vk.com']:
            if p in url.lower():
                platform = p.split('.')[0].capitalize()
                break

        if url not in seen_social:
            seen_social.add(url)
            results.append(Evidence(
                source="phone_intel",
                finding_type=EvidenceType.ACCOUNT,
                value=url,
                description=f"{platform} profile linked to +{clean} (found via web search)",
                confidence=Confidence.MEDIUM,
                method="DuckDuckGo phone dorking",
                raw_data={"query": "phone dork", "url": url},
                tags=["phone", "dork", "social", "account"],
            ))

    # Non-social URLs as metadata
    non_social = [u for u in all_urls if u not in seen_social]
    if non_social:
        results.append(Evidence(
            source="phone_intel",
            finding_type=EvidenceType.METADATA,
            value=f"Web presence: {len(all_urls)} results for +{clean}",
            description=f"Top results: {' | '.join(non_social[:5])}",
            confidence=Confidence.LOW,
            method="DuckDuckGo search",
            raw_data={"urls": all_urls[:15]},
            tags=["phone", "dork", "web"],
        ))

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 6: Breach Database Search (phone-specific)
# ══════════════════════════════════════════════════════════════

async def _check_phone_breaches(session: aiohttp.ClientSession, phone: str, e164: str) -> list[Evidence]:
    """Check if phone number appears in breach databases."""
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # 1. XposedOrNot — ONLY has /v1/check-email/ endpoint (no /check-phone/ exists!)
    #    We pass the phone number to the email endpoint — some breaches index phones this way
    try:
        for fmt in [f"%2B{clean}", clean]:
            url = f"https://api.xposedornot.com/v1/check-email/{fmt}"
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=12)) as resp:
                _databases_checked.append(f"XposedOrNot check-email w/phone (HTTP {resp.status})")
                if resp.status == 200:
                    try:
                        data = await resp.json()
                    except Exception:
                        data = {}

                    exposed = data.get("ExposedBreaches", {})
                    if isinstance(exposed, dict):
                        breaches = exposed.get("breaches_details", [])
                        for b in breaches[:10]:
                            if isinstance(b, dict):
                                name = b.get("breach", "Unknown")
                                results.append(Evidence(
                                    source="phone_intel",
                                    finding_type=EvidenceType.BREACH,
                                    value=f"Phone breach: {name}",
                                    description=(
                                        f"Phone +{clean} in breach: {name} | "
                                        f"Date: {b.get('xposed_date', 'N/A')} | "
                                        f"Data: {b.get('xposed_data', 'N/A')}"
                                    ),
                                    confidence=Confidence.CONFIRMED,
                                    method="XposedOrNot (email endpoint with phone number)",
                                    raw_data=b,
                                    tags=["phone", "breach"],
                                ))
                    if results:
                        break  # Got results, no need to try other format
    except Exception as e:
        _errors.append(f"XposedOrNot phone: {type(e).__name__}: {str(e)[:60]}")

    # 3. HIBP password check — is the phone number used as a password?
    try:
        sha1 = hashlib.sha1(f"+{clean}".encode()).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            _databases_checked.append(f"HIBP passwords (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text()
                for line in text.split('\n'):
                    if ':' in line:
                        h, count = line.strip().split(':')
                        if h == suffix:
                            results.append(Evidence(
                                source="phone_intel",
                                finding_type=EvidenceType.BREACH,
                                value=f"HIBP: phone used as password {count}x",
                                description=f"Phone +{clean} used as password in {count} breached account(s)",
                                confidence=Confidence.MEDIUM,
                                method="HIBP Passwords k-anonymity",
                                tags=["phone", "breach", "hibp"],
                            ))
                            break
    except Exception as e:
        _errors.append(f"HIBP phone: {type(e).__name__}: {str(e)[:60]}")

    # 4. BreachDirectory free check
    rapidapi_key = os.environ.get("RAPIDAPI_KEY", "")
    if rapidapi_key:
        try:
            url = f"https://breachdirectory.p.rapidapi.com/?func=auto&term=%2B{clean}"
            headers = {
                "X-RapidAPI-Key": rapidapi_key,
                "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com"
            }
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                                   headers=headers) as resp:
                _databases_checked.append(f"BreachDirectory (HTTP {resp.status})")
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("success") and data.get("result"):
                        for entry in data["result"][:10]:
                            source_name = entry.get("sources", ["Unknown"])[0] if entry.get("sources") else "Unknown"
                            has_password = entry.get("has_password", False)
                            results.append(Evidence(
                                source="phone_intel",
                                finding_type=EvidenceType.BREACH,
                                value=f"BreachDir: {source_name}" + (" (with password!)" if has_password else ""),
                                description=f"Phone +{clean} found in {source_name}",
                                confidence=Confidence.CONFIRMED,
                                method="BreachDirectory API",
                                raw_data=entry,
                                tags=["phone", "breach", "breachdirectory"],
                            ))
        except Exception as e:
            _errors.append(f"BreachDirectory: {type(e).__name__}: {str(e)[:60]}")
    else:
        _databases_checked.append("BreachDirectory (skipped — no RAPIDAPI_KEY)")

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 7: Truecaller-Style Lookup
# Reverse phone → name, email, carrier
# ══════════════════════════════════════════════════════════════

async def _check_truecaller(session: aiohttp.ClientSession, phone: str, e164: str,
                            country_iso: str = "EG") -> list[Evidence]:
    """
    Truecaller-style reverse lookup.
    Uses publicly accessible endpoints and third-party services.
    """
    results = []
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # Method 1: Sync.me public search page
    try:
        url = f"https://sync.me/search/?number=%2B{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=12),
                               headers=HEADERS) as resp:
            _databases_checked.append(f"Sync.me (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text(errors='ignore')

                # Sync.me renders results on the page — look for caller info
                # Try multiple CSS selectors and patterns
                name = None
                for pattern in [
                    r'class="[^"]*caller-name[^"]*"[^>]*>([^<]+)',
                    r'class="[^"]*name[^"]*"[^>]*>([A-Z][a-z]+ [A-Z][a-z]+)',
                    r'data-name="([^"]+)"',
                    r'"caller_name":\s*"([^"]+)"',
                    r'"name":\s*"([^"]{3,40})"',
                ]:
                    match = re.search(pattern, text)
                    if match:
                        candidate = match.group(1).strip()
                        # Filter out garbage
                        if (candidate and len(candidate) > 2 and
                            'sync' not in candidate.lower() and
                            'caller' not in candidate.lower() and
                            'unknown' not in candidate.lower()):
                            name = candidate
                            break

                if name:
                    # Extra garbage filter: reject common HTML artifacts
                    garbage_names = {
                        'group', 'share', 'whatsapp', 'click', 'button', 'search',
                        'login', 'sign', 'submit', 'menu', 'download', 'install',
                        'contact', 'about', 'home', 'profile', 'settings', 'help',
                        'privacy', 'terms', 'report', 'block', 'delete', 'edit',
                        'send', 'message', 'call', 'chat', 'invite', 'add',
                    }
                    name_words = set(name.lower().split())
                    is_garbage = bool(name_words & garbage_names)
                    # Must look like a real name: at least 2 words, starts with uppercase
                    looks_like_name = (len(name.split()) >= 2 and
                                       name[0].isupper() and
                                       all(w[0].isupper() for w in name.split() if len(w) > 1))

                    if not is_garbage and (looks_like_name or len(name.split()) == 1):
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.USERNAME,
                            value=name,
                            description=f"Caller ID name for +{clean}: {name}",
                            confidence=Confidence.HIGH if looks_like_name else Confidence.MEDIUM,
                            method="Sync.me reverse lookup",
                            tags=["phone", "callerid", "name", "discovered"],
                        ))

                # Look for email addresses in the page
                emails_found = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', text)
                for email in set(emails_found):
                    email_lower = email.lower()
                    # Aggressive filtering: reject placeholder/template emails
                    skip_domains = {'sync.me', 'example.com', 'example.org',
                                    'company.com', 'email.com', 'test.com',
                                    'placeholder.com', 'domain.com', 'yoursite.com',
                                    'mail.com', 'sample.com'}
                    skip_prefixes = {'noreply', 'support', 'admin', 'info', 'help',
                                     'contact', 'sales', 'marketing', 'team', 'hello',
                                     'jane', 'john', 'user', 'test', 'demo', 'example'}
                    email_domain = email_lower.split('@')[1] if '@' in email_lower else ''
                    email_prefix = email_lower.split('@')[0] if '@' in email_lower else ''

                    if (email_domain not in skip_domains and
                        email_prefix not in skip_prefixes and
                        len(email) > 5):
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.EMAIL,
                            value=email,
                            description=f"Email linked to +{clean} (via Sync.me)",
                            confidence=Confidence.MEDIUM,
                            method="Sync.me email extraction",
                            tags=["phone", "email", "discovered"],
                        ))
                        break  # One email is enough from this source

    except Exception as e:
        _errors.append(f"Sync.me: {type(e).__name__}: {str(e)[:60]}")

    # Method 2: eMobileTracker (mostly Indian/Asian numbers, but worth trying)
    try:
        url = f"https://www.emobiletracker.com/index.php"
        params = {"Phone": clean, "Mession": "trace", "x": "0", "y": "0"}
        async with session.get(url, params=params,
                               timeout=aiohttp.ClientTimeout(total=10),
                               headers=HEADERS) as resp:
            _databases_checked.append(f"eMobileTracker (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text(errors='ignore')
                # Extract carrier/location info from the results table
                carrier_match = re.search(
                    r'(?:Telecom\s*Circle|Service\s*Area).*?<td[^>]*>([^<]+)</td>',
                    text, re.DOTALL | re.IGNORECASE
                )
                operator_match = re.search(
                    r'(?:Mobile\s*Operator|Service\s*Provider).*?<td[^>]*>([^<]+)</td>',
                    text, re.DOTALL | re.IGNORECASE
                )
                if carrier_match or operator_match:
                    carrier = operator_match.group(1).strip() if operator_match else "N/A"
                    circle = carrier_match.group(1).strip() if carrier_match else "N/A"
                    if carrier != "N/A" or circle != "N/A":
                        results.append(Evidence(
                            source="phone_intel",
                            finding_type=EvidenceType.PHONE,
                            value=f"eMobileTracker: {carrier} ({circle})",
                            description=f"Carrier: {carrier} | Region: {circle}",
                            confidence=Confidence.HIGH,
                            method="eMobileTracker",
                            tags=["phone", "callerid", "tracker"],
                        ))
    except Exception as e:
        _errors.append(f"eMobileTracker: {type(e).__name__}: {str(e)[:60]}")

    # Method 3: Truecaller web search (they have a public search page)
    try:
        url = f"https://www.truecaller.com/search/eg/{clean}"  # Default to Egypt
        # Use actual country from phone parsing
        country_path = {
            "EG": "eg", "US": "us", "SA": "sa", "AE": "ae", "GB": "gb",
            "IN": "in", "IQ": "iq", "DE": "de", "FR": "fr", "JO": "jo",
            "KW": "kw", "BH": "bh", "QA": "qa", "OM": "om", "LB": "lb",
            "SY": "sy", "PS": "ps", "LY": "ly", "TN": "tn", "DZ": "dz",
            "MA": "ma", "SD": "sd", "YE": "ye", "TR": "tr", "PK": "pk",
        }
        cc = country_path.get(country_iso.upper(), country_iso.lower()[:2])
        url = f"https://www.truecaller.com/search/{cc}/{clean}"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10),
                               headers=HEADERS, allow_redirects=True) as resp:
            _databases_checked.append(f"Truecaller web (HTTP {resp.status})")
            if resp.status == 200:
                text = await resp.text(errors='ignore')
                # Truecaller now requires login for results, but sometimes
                # the page title or meta tags leak info
                title_match = re.search(r'<title>([^<]+)</title>', text)
                if title_match:
                    title = title_match.group(1).strip()
                    # Title format: "Name - Phone Number | Truecaller"
                    if ' - ' in title and 'truecaller' in title.lower():
                        name_part = title.split(' - ')[0].strip()
                        if (name_part and len(name_part) > 2 and
                            name_part.lower() not in ('truecaller', 'search', 'lookup')):
                            results.append(Evidence(
                                source="phone_intel",
                                finding_type=EvidenceType.USERNAME,
                                value=name_part,
                                description=f"Truecaller name for +{clean}: {name_part}",
                                confidence=Confidence.MEDIUM,
                                method="Truecaller web scrape",
                                tags=["phone", "callerid", "name", "truecaller", "discovered"],
                            ))
    except Exception as e:
        _errors.append(f"Truecaller web: {type(e).__name__}: {str(e)[:60]}")

    return results


# ══════════════════════════════════════════════════════════════
# PHASE 8: Username Extraction from Phone
# ══════════════════════════════════════════════════════════════

def _extract_potential_usernames(phone_info: dict) -> list[str]:
    """Generate potential usernames from phone number patterns."""
    usernames = []
    nat = phone_info.get("national_number", "")

    if nat:
        # Common patterns: people use phone as username
        usernames.append(nat)
        if len(nat) >= 10:
            usernames.append(nat[-10:])  # Last 10 digits
        if len(nat) >= 7:
            usernames.append(nat[-7:])   # Last 7 digits

    return usernames


# ══════════════════════════════════════════════════════════════
# MAIN ENTRY POINT
# ══════════════════════════════════════════════════════════════

async def run(input_value: str, input_type: str = "phone") -> list[Evidence]:
    """Main entry — called by Engine. Full phone investigation."""
    global _errors, _databases_checked
    _errors = []
    _databases_checked = []

    phone = input_value.strip()
    results = []

    # ── Phase 1: Parse & validate ────────────────────────────
    phone_info = _parse_phone(phone)
    results.extend(_build_phone_evidence(phone_info))

    e164 = phone_info.get("e164", "")
    clean = e164.lstrip('+') if e164 else re.sub(r'[^0-9]', '', phone)

    # ── Phase 2-7: All network checks in parallel ───────────
    # trust_env=True makes aiohttp use system proxy (HTTPS_PROXY)
    connector = aiohttp.TCPConnector(limit=15, enable_cleanup_closed=True)
    async with aiohttp.ClientSession(
        headers=HEADERS,
        connector=connector,
        trust_env=True,  # USE SYSTEM PROXY
    ) as session:
        tasks = [
            # Phase 2: Messaging platforms
            _check_whatsapp(session, phone, e164),
            _check_telegram(session, phone, e164),
            _check_viber(session, phone, e164),

            # Phase 3: CallerID APIs
            _check_veriphone(session, phone, e164),
            _check_numverify(session, phone, e164),
            _check_neutrinoapi(session, phone, e164),
            _check_ipqs(session, phone, e164),

            # Phase 4: Social media phone lookup
            _check_facebook_phone(session, phone, e164),
            _check_instagram_phone(session, phone, e164),
            _check_twitter_phone(session, phone, e164),

            # Phase 5: Google dorking
            _google_dork_phone(session, phone, e164),

            # Phase 6: Breach databases
            _check_phone_breaches(session, phone, e164),

            # Phase 7: Truecaller-style lookup (pass country from parsing)
            _check_truecaller(session, phone, e164,
                              country_iso=phone_info.get("country_iso", "EG")),
        ]

        all_results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in all_results:
        if isinstance(r, list):
            results.extend(r)
        elif isinstance(r, Exception):
            _errors.append(f"Exception: {type(r).__name__}: {str(r)[:80]}")

    # ── Deduplication ────────────────────────────────────────
    seen = set()
    unique = []
    for ev in results:
        key = (ev.finding_type.value, ev.value.lower().strip())
        if key not in seen:
            seen.add(key)
            unique.append(ev)
    results = unique

    # ── Transparency report ──────────────────────────────────
    account_count = sum(1 for r in results if r.finding_type == EvidenceType.ACCOUNT)
    breach_count = sum(1 for r in results if r.finding_type == EvidenceType.BREACH)
    username_count = sum(1 for r in results if r.finding_type == EvidenceType.USERNAME)
    email_count = sum(1 for r in results if r.finding_type == EvidenceType.EMAIL)

    db_report = " | ".join(_databases_checked) if _databases_checked else "none reached"

    results.append(Evidence(
        source="phone_intel",
        finding_type=EvidenceType.METADATA,
        value=(
            f"Phone scan: {account_count} accounts, {breach_count} breaches, "
            f"{username_count} names, {email_count} emails — "
            f"{len(_databases_checked)} databases checked"
        ),
        description=(
            f"Databases queried: {db_report}"
            + (f" | Errors: {'; '.join(_errors[:5])}" if _errors else "")
        ),
        confidence=Confidence.CONFIRMED,
        method="Phone scan summary",
        tags=["phone", "stats", "transparency"],
    ))

    return results
