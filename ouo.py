#!/usr/bin/env python3
"""
OUO-Forensics — Digital Investigation Suite
Main CLI entry point.
"""

import asyncio
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.engine import Engine
from core.evidence import EvidenceType
from core.reporter import generate_html_report, generate_json_report

# ── Colors ──────────────────────────────────────────────────────
G = "\033[1;32m"   # Green
C = "\033[1;36m"   # Cyan
Y = "\033[1;33m"   # Yellow
R = "\033[1;31m"   # Red
W = "\033[1;37m"   # White
D = "\033[2m"      # Dim
N = "\033[0m"      # Reset
B = "\033[1m"      # Bold


def logo():
    os.system('clear' if os.name != 'nt' else 'cls')
    print(f"""{G}{B}
  ╔══════════════════════════════════════════════════╗
  ║           OUO-FORENSICS v3.1                    ║
  ║       Deep Digital Investigation Suite           ║
  ╚══════════════════════════════════════════════════╝{N}
""")


def progress_callback(event: str, *args):
    """Real-time feedback during investigation."""
    if event == "phase":
        print(f"\n  {W}{B}{'─' * 48}{N}")
        print(f"  {W}{B}  {args[0]}{N}")
        print(f"  {W}{B}{'─' * 48}{N}")
    elif event == "module_start":
        print(f"  {C}[*] Running: {args[0]}...{N}")
    elif event == "module_done":
        print(f"  {G}[✓] {args[0]}: {args[1]} findings{N}")
    elif event == "module_error":
        print(f"  {R}[✗] {args[0]}: {args[1]}{N}")
    elif event == "crossref":
        print(f"  {Y}[↻] Cross-reference: {args[0]}{N}")


def print_results(inv):
    """Print investigation results."""
    summary = inv.summary
    print(f"\n{G}{'═' * 54}{N}")
    print(f"{G} INVESTIGATION COMPLETE{N}")
    print(f"{G}{'─' * 54}{N}")
    print(f" Case:     {W}{inv.case_id}{N}")
    print(f" Target:   {W}{inv.target_input}{N} ({inv.target_type})")
    print(f" Findings: {W}{summary['total_findings']}{N}")
    print()

    # By type
    for t, count in summary["by_type"].items():
        icon = {
            "account": "👤", "email": "📧", "phone": "📱",
            "ip": "🌐", "breach": "🔓", "username": "🏷️",
            "domain": "🌍", "image": "🖼️", "location": "📍",
        }.get(t, "📌")
        print(f"  {icon} {t}: {G}{count}{N}")

    print(f"\n{G}{'─' * 54}{N}")

    # Show accounts found
    accounts = inv.find_by_type(EvidenceType.ACCOUNT)
    if accounts:
        print(f"\n  {C}Accounts Found ({len(accounts)}):{N}")
        for a in accounts:
            conf_color = {
                "low": Y, "medium": C, "high": G, "confirmed": G
            }.get(a.confidence.value, D)
            print(f"    {G}├─{N} {a.description}")
            print(f"    {D}│  {a.value}{N}")

    # Show breaches
    breaches = inv.find_by_type(EvidenceType.BREACH)
    if breaches:
        print(f"\n  {R}Breaches ({len(breaches)}):{N}")
        for b in breaches:
            print(f"    {R}├─{N} {b.value}")
            if b.description:
                print(f"    {D}│  {b.description}{N}")

    # Show discovered emails
    emails = inv.find_by_type(EvidenceType.EMAIL)
    discovered_emails = [e for e in emails if "discovered" in e.tags]
    if discovered_emails:
        print(f"\n  {C}📧 Discovered Emails ({len(discovered_emails)}):{N}")
        for e in discovered_emails:
            print(f"    {C}├─{N} {e.value}")
            print(f"    {D}│  {e.description}{N}")

    # Show discovered usernames
    usernames = inv.find_by_type(EvidenceType.USERNAME)
    if usernames:
        print(f"\n  {C}🏷️  Discovered Usernames ({len(usernames)}):{N}")
        for u in usernames:
            print(f"    {C}├─{N} {u.value} — {u.description}")

    # Show photos / images
    images = inv.find_by_type(EvidenceType.IMAGE)
    if images:
        print(f"\n  {G}🖼️  Photos Found ({len(images)}):{N}")
        for img in images:
            print(f"    {G}├─{N} {img.description}")
            print(f"    {D}│  {img.value[:100]}{N}")

    # Show IPs
    ips = inv.find_by_type(EvidenceType.IP)
    if ips:
        print(f"\n  {Y}🌐 IPs Found ({len(ips)}):{N}")
        for ip in ips:
            print(f"    {Y}├─{N} {ip.value} — {ip.description}")

    # Show locations
    locations = inv.find_by_type(EvidenceType.LOCATION)
    if locations:
        print(f"\n  {Y}📍 Locations ({len(locations)}):{N}")
        for loc in locations:
            print(f"    {Y}├─{N} {loc.value} — {loc.description}")

    # Show domains / websites
    domains = inv.find_by_type(EvidenceType.DOMAIN)
    if domains:
        print(f"\n  {C}🌍 Domains / Websites ({len(domains)}):{N}")
        for d in domains:
            print(f"    {C}├─{N} {d.value}")
            if d.description:
                print(f"    {D}│  {d.description}{N}")

    # Show relationships (social graph / identity)
    rels = inv.find_by_type(EvidenceType.RELATIONSHIP)
    if rels:
        print(f"\n  {W}🔗 Analysis ({len(rels)}):{N}")
        for r in rels:
            print(f"    {C}├─{N} {r.value}")
            if r.description:
                print(f"    {D}│  {r.description[:120]}{N}")

    # Show metadata / stats / errors
    metas = inv.find_by_type(EvidenceType.METADATA)
    if metas:
        print(f"\n  {D}Metadata / Stats ({len(metas)}):{N}")
        for m in metas:
            # Highlight errors/stats differently
            if "error" in (m.description or "").lower() or "Error" in m.value:
                print(f"    {R}├─{N} {m.value}")
            else:
                print(f"    {D}├─{N} {m.value}")

    print(f"\n{G}{'═' * 54}{N}")


async def new_investigation(engine: Engine):
    """Start a new investigation."""
    logo()
    print(f" {W}{B}─── NEW INVESTIGATION ─────────────────────────────{N}\n")
    print(f" {C}[?] What do you have?{N}\n")
    print(f" {G}[1]{N} Email address")
    print(f" {G}[2]{N} Phone number")
    print(f" {G}[3]{N} Username")
    print(f" {G}[4]{N} Full name")
    print(f" {G}[5]{N} IP address")
    print(f" {Y}[6]{N} Auto-detect")
    print()

    choice = input(f" > ").strip()
    type_map = {"1": "email", "2": "phone", "3": "username", "4": "name", "5": "ip", "6": "auto"}
    target_type = type_map.get(choice, "auto")

    target = input(f"\n {C}[?] Enter target:{N} ").strip()
    if not target:
        print(f" {R}[!] No target provided{N}")
        return

    if target_type == "auto":
        target_type = engine.detect_input_type(target)
        print(f" {Y}[*] Detected type: {target_type}{N}")

    print(f"\n {G}[*] Starting investigation on: {W}{target}{N}")
    print(f" {D}─────────────────────────────────────────────────{N}\n")

    inv = await engine.investigate(target, target_type, callback=progress_callback)
    print_results(inv)

    # Export options
    print(f"\n {C}[?] Export:{N}")
    print(f" {G}[1]{N} HTML Report")
    print(f" {G}[2]{N} JSON Export")
    print(f" {G}[3]{N} Both")
    print(f" {Y}[0]{N} Skip")

    exp = input(f" > ").strip()
    if exp in ("1", "3"):
        path = generate_html_report(inv)
        print(f" {G}[✓] HTML: {path}{N}")
    if exp in ("2", "3"):
        path = generate_json_report(inv)
        print(f" {G}[✓] JSON: {path}{N}")

    input(f"\n Press Enter...")


async def quick_lookup(engine: Engine):
    """Single quick query."""
    logo()
    print(f" {W}{B}─── QUICK LOOKUP ──────────────────────────────────{N}\n")
    target = input(f" {C}[?] Enter anything (email/phone/username/IP):{N} ").strip()
    if not target:
        return

    target_type = engine.detect_input_type(target)
    print(f" {Y}[*] Type: {target_type}{N}\n")

    inv = await engine.investigate(target, target_type, callback=progress_callback)
    print_results(inv)
    input(f"\n Press Enter...")


def view_cases(engine: Engine):
    """List past investigations."""
    logo()
    print(f" {W}{B}─── PAST INVESTIGATIONS ────────────────────────────{N}\n")
    cases = engine.list_cases()
    if not cases:
        print(f" {Y}[!] No investigations yet{N}")
        input(f"\n Press Enter...")
        return

    for i, c in enumerate(cases):
        status_color = G if c["status"] == "completed" else Y
        print(f" {G}[{i+1}]{N} {c['case_id']} | {c['target_input']} "
              f"| {status_color}{c['status']}{N} | Findings: {c['findings']}")

    print(f"\n {Y}[0]{N} Back")
    choice = input(f" > ").strip()
    if choice == "0" or not choice:
        return

    try:
        idx = int(choice) - 1
        case = cases[idx]
        inv = engine.resume_investigation(case["case_id"])
        if inv:
            print_results(inv)
    except (ValueError, IndexError):
        print(f" {R}[!] Invalid selection{N}")

    input(f"\n Press Enter...")


async def main():
    engine = Engine()

    while True:
        logo()
        print(f" {W}{B}─── Investigation Menu ─────────────────────────────{N}\n")
        print(f" {G}[1]{N}  New Investigation")
        print(f" {G}[2]{N}  Quick Lookup")
        print(f" {G}[3]{N}  Past Investigations")
        print(f" {G}[4]{N}  Available Modules")
        print(f" {R}[0]{N}  Exit")

        # Show active investigation if any
        if engine.investigation:
            s = engine.investigation.summary
            print(f"\n {C}Active: {s['case_id']} | Findings: {s['total_findings']}{N}")

        print()
        choice = input(f" > ").strip()

        if choice == "1":
            await new_investigation(engine)
        elif choice == "2":
            await quick_lookup(engine)
        elif choice == "3":
            view_cases(engine)
        elif choice == "4":
            logo()
            print(f" {W}{B}─── Available Modules ─────────────────────────────{N}\n")
            for m in engine.available_modules():
                print(f"  {G}✓{N} {m}")
            print()
            input(f" Press Enter...")
        elif choice == "0":
            print(f"\n {Y}[!] Bye.{N}\n")
            break


if __name__ == "__main__":
    asyncio.run(main())
