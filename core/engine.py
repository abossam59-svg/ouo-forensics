"""
OUO-Forensics — Core Engine v3.1
Multi-round investigation pipeline with deduplication:

  Phase 1: Initial scan (email_forensics, accounts, breaches, etc.)
  Phase 2: Cross-reference (found usernames → accounts scan, SKIPS already-scanned)
  Phase 3: Deep scan (extract profiles, photos, links from found accounts)
  Phase 4: Second cross-reference (new discoveries → more scanning)
  Phase 5: Post-processing (social_graph, timeline, identity)

Each phase feeds the next — like a tree branching out.
Dedup: tracks (module, input) pairs so the same scan never runs twice.
"""

import asyncio
import importlib
import re
from typing import Optional
from .evidence import Evidence, Investigation, EvidenceType, Confidence
from . import database as db


class Engine:
    """Main orchestrator — feeds input to modules, collects evidence."""

    MODULES = {
        "accounts":        "modules.accounts",
        "email_forensics": "modules.email_forensics",
        "phone":           "modules.phone",
        "breaches":        "modules.breaches",
        "image":           "modules.image",
        "network":         "modules.network",
        "dns_history":     "modules.dns_history",
        "doc_forensics":   "modules.doc_forensics",
        "tracker":         "modules.tracker",
        "dark_monitor":    "modules.dark_monitor",
        "wifi_probe":      "modules.wifi_probe",
        "deep_scan":       "modules.deep_scan",
        # Post-processing modules (need existing evidence)
        "social_graph":    "modules.social_graph",
        "timeline":        "modules.timeline",
        "identity":        "modules.identity",
    }

    # Modules that run AFTER all others and receive the evidence list
    POST_MODULES = {"social_graph", "timeline", "identity", "deep_scan"}

    def __init__(self):
        self.conn = db.get_db()
        self.investigation: Optional[Investigation] = None
        self._loaded_modules = {}
        # Track (module, input) pairs to avoid duplicate scans
        self._scanned = set()

    # ── Investigation lifecycle ──────────────────────────────────

    def new_investigation(self, target: str, target_type: str) -> Investigation:
        inv = Investigation(target_input=target, target_type=target_type)
        db.save_investigation(self.conn, inv)
        self.investigation = inv
        self._scanned = set()  # Reset for new investigation
        return inv

    def resume_investigation(self, case_id: str) -> Optional[Investigation]:
        inv = db.load_investigation(self.conn, case_id)
        if inv:
            self.investigation = inv
        return inv

    def list_cases(self) -> list[dict]:
        return db.list_investigations(self.conn)

    # ── Module loading ───────────────────────────────────────────

    def _load_module(self, name: str):
        if name not in self._loaded_modules:
            try:
                mod = importlib.import_module(self.MODULES[name], package="ouo-forensics")
            except ImportError:
                # fallback: direct import
                mod = importlib.import_module(self.MODULES[name])
            self._loaded_modules[name] = mod
        return self._loaded_modules[name]

    def available_modules(self) -> list[str]:
        available = []
        for name, path in self.MODULES.items():
            try:
                self._load_module(name)
                available.append(name)
            except Exception:
                pass
        return available

    # ── Run a single module ──────────────────────────────────────

    async def run_module(self, module_name: str, input_value: str,
                         input_type: str = "auto",
                         evidence_list: list[Evidence] = None) -> list[Evidence]:
        # Dedup check: skip if this exact (module, input) already ran
        # (Post-processing modules are exempt — they always run on latest evidence)
        scan_key = (module_name, input_value.lower().strip())
        if module_name not in self.POST_MODULES:
            if scan_key in self._scanned:
                return []  # Already scanned, skip
            self._scanned.add(scan_key)

        mod = self._load_module(module_name)
        # Post-processing modules receive existing evidence
        if module_name in self.POST_MODULES and evidence_list is not None:
            results = await mod.run(input_value, input_type, evidence_list=evidence_list)
        else:
            results = await mod.run(input_value, input_type)

        if self.investigation:
            for ev in results:
                self.investigation.add(ev)
            db.save_all_evidence(self.conn, results)
        return results

    # ── Auto-detect input type ───────────────────────────────────

    @staticmethod
    def detect_input_type(value: str) -> str:
        import re
        value = value.strip()
        if re.match(r'^[\w.+-]+@[\w-]+\.[\w.]+$', value):
            return "email"
        if re.match(r'^\+?[0-9\s\-()]{7,20}$', value):
            return "phone"
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', value):
            return "ip"
        if re.match(r'^[a-zA-Z0-9._-]+$', value) and '.' not in value:
            return "username"
        return "name"

    # ── Full investigation pipeline ──────────────────────────────

    async def investigate(self, target: str, target_type: str = "auto",
                          modules: list[str] = None, callback=None) -> Investigation:
        if target_type == "auto":
            target_type = self.detect_input_type(target)

        inv = self.new_investigation(target, target_type)

        # For email input, pre-register the username extraction so
        # cross-reference doesn't re-scan it (accounts module handles it internally)
        if target_type == "email" and '@' in target:
            email_username = target.split('@')[0].strip().lower()
            self._scanned.add(("accounts", email_username))

        # Decide which modules to run based on input type
        if modules is None:
            modules = self._modules_for_type(target_type)

        # ═══════════════════════════════════════════════════════
        # PHASE 1: Initial scan
        # ═══════════════════════════════════════════════════════
        if callback:
            callback("phase", "Phase 1: Initial Scan")

        for mod_name in modules:
            if mod_name not in self.MODULES:
                continue
            try:
                if callback:
                    callback("module_start", mod_name)
                results = await self.run_module(mod_name, target, target_type)
                if callback:
                    callback("module_done", mod_name, len(results))
            except Exception as e:
                if callback:
                    callback("module_error", mod_name, str(e))

        # ═══════════════════════════════════════════════════════
        # PHASE 2: First cross-reference
        # Discovered usernames → account discovery
        # (dedup: won't re-scan already scanned usernames)
        # ═══════════════════════════════════════════════════════
        if callback:
            callback("phase", "Phase 2: Cross-Reference")

        await self._cross_reference(callback, target)

        # ═══════════════════════════════════════════════════════
        # PHASE 3: Deep scan
        # Go into each found account, extract profiles, photos,
        # linked accounts, emails, phones
        # ═══════════════════════════════════════════════════════
        if len(inv.evidence) > 0:
            if callback:
                callback("phase", "Phase 3: Deep Profile Extraction")
            try:
                if callback:
                    callback("module_start", "deep_scan")
                results = await self.run_module(
                    "deep_scan", target, target_type,
                    evidence_list=list(inv.evidence)
                )
                if callback:
                    callback("module_done", "deep_scan", len(results))
            except Exception as e:
                if callback:
                    callback("module_error", "deep_scan", str(e))

        # ═══════════════════════════════════════════════════════
        # PHASE 4: Second cross-reference
        # New emails/usernames from deep scan → more discovery
        # (dedup protects against re-scanning)
        # ═══════════════════════════════════════════════════════
        new_discoveries = self._count_new_discoveries(inv, target)
        if new_discoveries > 0:
            if callback:
                callback("phase", f"Phase 4: Second Pass ({new_discoveries} new leads)")

            # Run breaches on newly discovered emails
            new_emails = set()
            for ev in inv.evidence:
                if (ev.finding_type == EvidenceType.EMAIL and
                    ev.value.lower() != target.lower() and
                    "discovered" in ev.tags):
                    new_emails.add(ev.value)

            for email in list(new_emails)[:5]:
                if callback:
                    callback("crossref", f"breach check: {email}")
                try:
                    await self.run_module("breaches", email, "email")
                except Exception:
                    pass

            # Run accounts on newly discovered usernames
            new_usernames = set()
            for ev in inv.evidence:
                if (ev.finding_type == EvidenceType.USERNAME and
                    "discovered" in ev.tags):
                    new_usernames.add(ev.value)

            for username in list(new_usernames)[:5]:
                if callback:
                    callback("crossref", f"account scan: {username}")
                try:
                    await self.run_module("accounts", username, "username")
                except Exception:
                    pass

        # ═══════════════════════════════════════════════════════
        # PHASE 5: Post-processing — analysis and linking
        # ═══════════════════════════════════════════════════════
        if len(inv.evidence) > 0:
            if callback:
                callback("phase", "Phase 5: Analysis & Linking")

            for post_mod in ["social_graph", "timeline", "identity"]:
                try:
                    if callback:
                        callback("module_start", post_mod)
                    results = await self.run_module(
                        post_mod, target, target_type,
                        evidence_list=list(inv.evidence)
                    )
                    if callback:
                        callback("module_done", post_mod, len(results))
                except Exception as e:
                    if callback:
                        callback("module_error", post_mod, str(e))

        inv.status = "completed"
        db.save_investigation(self.conn, inv)
        return inv

    def _modules_for_type(self, input_type: str) -> list[str]:
        """Select modules based on what we're investigating."""
        base = {
            "email":    ["email_forensics", "accounts", "breaches", "dark_monitor"],
            "phone":    ["phone", "dark_monitor"],  # phone module handles its own breach/account checks
            "username": ["accounts", "breaches", "dark_monitor"],
            "ip":       ["network", "dns_history"],
            "name":     ["accounts"],
            "domain":   ["dns_history", "network"],
            "url":      ["tracker"],
            "image":    ["image"],
            "document": ["doc_forensics"],
        }
        return base.get(input_type, ["accounts"])

    def _count_new_discoveries(self, inv: Investigation, original_target: str) -> int:
        """Count newly discovered identities from deep scan."""
        count = 0
        for ev in inv.evidence:
            if "discovered" in ev.tags:
                count += 1
        return count

    async def _cross_reference(self, callback=None, original_target: str = ""):
        """Take discoveries and feed them back into relevant modules."""
        if not self.investigation:
            return

        # Collect new usernames found
        usernames_found = set()
        for ev in self.investigation.evidence:
            if ev.finding_type == EvidenceType.USERNAME:
                val = ev.value.strip()
                # Skip obviously bad usernames
                if len(val) < 3 or len(val) > 40:
                    continue
                if val.lower() == original_target.lower():
                    continue
                # Skip if it looks like a phone number
                if val.replace('+', '').replace('-', '').replace(' ', '').isdigit():
                    continue
                # Skip garbage from HTML scraping
                if ' ' in val and not re.match(r'^[A-Z][a-z]+ [A-Z][a-z]+$', val):
                    # Multi-word but not a proper name = likely garbage
                    continue
                # Skip common HTML artifacts
                garbage = {'share', 'group', 'click', 'button', 'search', 'login',
                           'sign', 'submit', 'menu', 'whatsapp', 'facebook', 'twitter',
                           'instagram', 'download', 'install', 'contact', 'about',
                           'home', 'profile', 'settings', 'help', 'privacy', 'terms'}
                words = set(val.lower().split())
                if words & garbage:
                    continue
                usernames_found.add(val)

        # Run account discovery on new usernames
        # (dedup in run_module will skip if already scanned)
        for username in list(usernames_found)[:5]:
            if callback:
                callback("crossref", f"username: {username}")
            try:
                results = await self.run_module("accounts", username, "username")
                if callback and results:
                    callback("module_done", f"accounts({username})", len(results))
                elif callback and not results:
                    callback("crossref", f"username: {username} (already scanned, skipping)")
            except Exception:
                pass

    # ── Save & export ────────────────────────────────────────────

    def save(self):
        if self.investigation:
            db.save_investigation(self.conn, self.investigation)
            db.save_all_evidence(self.conn, self.investigation.evidence)

    def export_json(self, path: str):
        if not self.investigation:
            return
        import json
        data = {
            "investigation": self.investigation.summary,
            "evidence": [e.to_dict() for e in self.investigation.evidence]
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
