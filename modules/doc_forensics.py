"""
OUO-Forensics — Document Forensics Module
Extracts metadata from documents (PDF, DOCX, XLSX, images).
"""

import os
import subprocess
import json
from core.evidence import Evidence, EvidenceType, Confidence


def _exiftool_extract(filepath: str) -> list[Evidence]:
    """Use exiftool for comprehensive metadata extraction."""
    results = []
    try:
        out = subprocess.run(
            ["exiftool", "-json", filepath],
            capture_output=True, text=True, timeout=15
        )
        if out.returncode == 0 and out.stdout.strip():
            data = json.loads(out.stdout)[0]

            # Author info
            author = data.get("Author") or data.get("Creator") or data.get("LastModifiedBy")
            if author:
                results.append(Evidence(
                    source="doc_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Author: {author}",
                    description=f"Document creator: {author}" +
                                (f" | Last modified by: {data.get('LastModifiedBy', '')}"
                                 if data.get('LastModifiedBy') else ""),
                    confidence=Confidence.HIGH,
                    method="Document metadata extraction",
                    tags=["document", "author"],
                ))

            # Software
            software = data.get("Producer") or data.get("Application") or data.get("Software")
            if software:
                results.append(Evidence(
                    source="doc_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Software: {software}",
                    description=f"Created with: {software}",
                    confidence=Confidence.CONFIRMED,
                    method="Document metadata extraction",
                    tags=["document", "software"],
                ))

            # Dates
            created = data.get("CreateDate") or data.get("CreationDate")
            modified = data.get("ModifyDate") or data.get("ModificationDate")
            if created or modified:
                results.append(Evidence(
                    source="doc_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Created: {created or 'N/A'} | Modified: {modified or 'N/A'}",
                    description="Document timestamps",
                    confidence=Confidence.HIGH,
                    method="Document metadata extraction",
                    tags=["document", "dates"],
                ))

            # Title / Subject
            title = data.get("Title") or data.get("Subject")
            if title:
                results.append(Evidence(
                    source="doc_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Title: {str(title)[:200]}",
                    description="Document title/subject",
                    confidence=Confidence.CONFIRMED,
                    method="Document metadata extraction",
                    tags=["document", "title"],
                ))

            # Full metadata dump
            results.append(Evidence(
                source="doc_forensics",
                finding_type=EvidenceType.METADATA,
                value=f"Metadata fields: {len(data)}",
                description=f"File: {data.get('FileName', '')} | "
                            f"Type: {data.get('FileType', '')} | "
                            f"Size: {data.get('FileSize', '')}",
                confidence=Confidence.CONFIRMED,
                method="Full exiftool extraction",
                raw_data={k: str(v)[:200] for k, v in list(data.items())[:30]},
                tags=["document", "metadata"],
            ))

    except FileNotFoundError:
        results.append(Evidence(
            source="doc_forensics",
            finding_type=EvidenceType.METADATA,
            value="exiftool not installed",
            description="Install exiftool for comprehensive document metadata extraction",
            confidence=Confidence.LOW,
            method="Dependency check",
            tags=["document", "error"],
        ))
    except Exception:
        pass

    return results


async def run(input_value: str, input_type: str = "document") -> list[Evidence]:
    """Main entry — called by Engine. input_value = file path."""
    filepath = input_value.strip()
    results = []

    if not os.path.isfile(filepath):
        results.append(Evidence(
            source="doc_forensics",
            finding_type=EvidenceType.METADATA,
            value=f"File not found: {filepath}",
            description="Cannot analyze — file does not exist",
            confidence=Confidence.CONFIRMED,
            method="File check",
            tags=["document", "error"],
        ))
        return results

    results.extend(_exiftool_extract(filepath))
    return results
