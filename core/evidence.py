"""
OUO-Forensics — Evidence Model
Every finding from every module is stored as an Evidence object.
This is the single source of truth for the entire tool.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional
from enum import Enum
import uuid
import json


class Confidence(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class EvidenceType(Enum):
    ACCOUNT = "account"
    EMAIL = "email"
    PHONE = "phone"
    IP = "ip"
    USERNAME = "username"
    IMAGE = "image"
    BREACH = "breach"
    DOMAIN = "domain"
    LOCATION = "location"
    DOCUMENT = "document"
    NETWORK = "network"
    RELATIONSHIP = "relationship"
    METADATA = "metadata"


@dataclass
class Evidence:
    """Single finding — the atomic unit of the whole tool."""
    source: str                              # module that found it
    finding_type: EvidenceType               # what kind of finding
    value: str                               # the actual data
    description: str = ""                    # human-readable summary
    confidence: Confidence = Confidence.MEDIUM
    method: str = ""                         # how it was found
    raw_data: dict = field(default_factory=dict)  # raw API response etc.
    links_to: list[str] = field(default_factory=list)  # evidence IDs this connects to
    tags: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    case_id: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["finding_type"] = self.finding_type.value
        d["confidence"] = self.confidence.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    def __str__(self) -> str:
        return f"[{self.confidence.value.upper()}] {self.source}: {self.value}"


@dataclass
class Investigation:
    """A case — groups all evidence for one target."""
    case_id: str = field(default_factory=lambda: f"INV-{datetime.now().strftime('%Y-%m%d-%H%M%S')}")
    target_input: str = ""
    target_type: str = ""       # email, phone, username, name, ip, image
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "active"      # active, completed, archived
    evidence: list[Evidence] = field(default_factory=list)
    notes: str = ""

    def add(self, ev: Evidence) -> Evidence:
        ev.case_id = self.case_id
        self.evidence.append(ev)
        return ev

    def find_by_type(self, t: EvidenceType) -> list[Evidence]:
        return [e for e in self.evidence if e.finding_type == t]

    def find_by_source(self, source: str) -> list[Evidence]:
        return [e for e in self.evidence if e.source == source]

    @property
    def summary(self) -> dict:
        types = {}
        for e in self.evidence:
            types[e.finding_type.value] = types.get(e.finding_type.value, 0) + 1
        return {
            "case_id": self.case_id,
            "target": self.target_input,
            "total_findings": len(self.evidence),
            "by_type": types,
            "status": self.status,
        }
