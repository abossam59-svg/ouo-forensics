#!/usr/bin/env python3
"""
Test each phone module function INDIVIDUALLY.
Tests parsing locally + documents what each network function does.
"""
import asyncio
import aiohttp
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.phone import (
    _parse_phone, _build_phone_evidence,
    _check_whatsapp, _check_telegram, _check_viber,
    _check_veriphone, _check_numverify, _check_neutrinoapi, _check_ipqs,
    _check_facebook_phone, _check_instagram_phone, _check_twitter_phone,
    _google_dork_phone, _check_phone_breaches, _check_truecaller,
    HEADERS, _errors, _databases_checked
)

G = "\033[1;32m"
R = "\033[1;31m"
Y = "\033[1;33m"
C = "\033[1;36m"
W = "\033[1;37m"
D = "\033[2m"
N = "\033[0m"
B = "\033[1m"


def print_header(name):
    print(f"\n{'='*60}")
    print(f"  {C}{B}{name}{N}")
    print(f"{'='*60}")

def print_evidence(ev_list):
    if not ev_list:
        print(f"  {Y}→ No evidence returned{N}")
        return
    for ev in ev_list:
        print(f"  {G}✓{N} [{ev.finding_type.value}] {ev.value}")
        if ev.description:
            print(f"    {D}{ev.description[:150]}{N}")

async def test_all():
    # ═══════════════════════════════════════════════════
    # TEST 1: Phone Parsing — comprehensive test
    # ═══════════════════════════════════════════════════
    print_header("TEST 1: _parse_phone() — Number Parsing (LOCAL, no network)")

    test_numbers = [
        ("+201000000000", "Egyptian with +"),
        ("01000000000", "Egyptian local (no prefix)"),
        ("00201000000000", "Egyptian with 00"),
        ("1000000000", "Egyptian without 0"),
        ("+201112345678", "Egyptian Etisalat"),
        ("+201212345678", "Egyptian Orange"),
        ("+201512345678", "Egyptian WE"),
        ("+14155552671", "US San Francisco"),
        ("+447911123456", "UK mobile"),
        ("+966501234567", "Saudi Arabia STC"),
        ("+971501234567", "UAE Du/Etisalat"),
        ("+9647701234567", "Iraq mobile"),
        ("+33612345678", "France mobile"),
        ("+919876543210", "India mobile"),
        ("invalid", "Invalid input"),
        ("123", "Too short"),
    ]

    print(f"  {'Input':25s} {'Valid':7s} {'E.164':20s} {'Country':15s} {'Carrier':20s} {'Type':10s}")
    print(f"  {'-'*25} {'-'*7} {'-'*20} {'-'*15} {'-'*20} {'-'*10}")

    for num, label in test_numbers:
        info = _parse_phone(num)
        valid = f"{G}YES{N}" if info.get("valid") else f"{R}NO{N}"
        carrier = info.get("carrier", "-")[:20]
        country = info.get("location", info.get("country_iso", "-"))[:15]
        e164 = info.get("e164", "-")[:20]
        ntype = info.get("number_type", "-")[:10]
        print(f"  {num:25s} {valid:17s} {e164:20s} {country:15s} {carrier:20s} {ntype}")

    # ═══════════════════════════════════════════════════
    # TEST 2: Evidence building
    # ═══════════════════════════════════════════════════
    print_header("TEST 2: _build_phone_evidence() — Evidence Object Creation")
    info = _parse_phone("+201000000000")
    evidence = _build_phone_evidence(info)
    print_evidence(evidence)

    # ═══════════════════════════════════════════════════
    # TEST 3: Network functions — test with actual connections
    # ═══════════════════════════════════════════════════
    phone = "+201000000000"
    info = _parse_phone(phone)
    e164 = info.get("e164", "")

    print_header("TEST 3-14: Network Functions (require internet)")
    print(f"  {W}Testing with: {phone} → {e164}{N}")
    print(f"  {Y}Note: These need internet. DNS/proxy errors = network issue, not code bug.{N}\n")

    connector = aiohttp.TCPConnector(limit=15, enable_cleanup_closed=True)
    async with aiohttp.ClientSession(headers=HEADERS, connector=connector, trust_env=True) as session:

        functions = [
            ("WhatsApp", _check_whatsapp, (session, phone, e164)),
            ("Telegram", _check_telegram, (session, phone, e164)),
            ("Viber", _check_viber, (session, phone, e164)),
            ("Veriphone (FREE)", _check_veriphone, (session, phone, e164)),
            ("NumVerify", _check_numverify, (session, phone, e164)),
            ("NeutrinoAPI", _check_neutrinoapi, (session, phone, e164)),
            ("IPQS (1000 free)", _check_ipqs, (session, phone, e164)),
            ("Facebook", _check_facebook_phone, (session, phone, e164)),
            ("Instagram", _check_instagram_phone, (session, phone, e164)),
            ("Twitter/X", _check_twitter_phone, (session, phone, e164)),
            ("DuckDuckGo Dork", _google_dork_phone, (session, phone, e164)),
            ("Breach DBs", _check_phone_breaches, (session, phone, e164)),
            ("Truecaller-style", _check_truecaller, (session, phone, e164)),
        ]

        for name, func, args in functions:
            try:
                results = await func(*args)
                if results:
                    status = f"{G}✓ {len(results)} results{N}"
                else:
                    status = f"{Y}○ 0 results{N}"
                print(f"  {status:35s} {name}")
                for ev in results:
                    print(f"    {D}→ [{ev.finding_type.value}] {ev.value[:80]}{N}")
            except Exception as e:
                print(f"  {R}✗ ERROR{N}        {name}: {type(e).__name__}")

    # Summary
    print_header("ERRORS")
    if _errors:
        for err in _errors:
            print(f"  {R}✗{N} {err}")
    else:
        print(f"  {G}No errors!{N}")

    print_header("DATABASES CHECKED")
    for db in _databases_checked:
        color = G if "200" in db else Y if "skip" in db.lower() else R
        print(f"  {color}→{N} {db}")

    print(f"\n  {W}{B}Total: {len(_databases_checked)} databases queried, {len(_errors)} errors{N}\n")


if __name__ == "__main__":
    asyncio.run(test_all())
