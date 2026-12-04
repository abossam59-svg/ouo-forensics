"""
OUO-Forensics — Image Forensics Module
Extracts EXIF metadata, reverse image search links, steganography hints.
"""

import os
import subprocess
import json
from core.evidence import Evidence, EvidenceType, Confidence


def _extract_exif(image_path: str) -> list[Evidence]:
    """Extract EXIF data using exiftool or Python fallback."""
    results = []

    # Try exiftool first (most comprehensive)
    try:
        out = subprocess.run(
            ["exiftool", "-json", "-GPS*", "-Make", "-Model", "-Software",
             "-DateTimeOriginal", "-CreateDate", "-ModifyDate",
             "-ImageWidth", "-ImageHeight", "-Author", "-Copyright",
             "-Comment", "-XPComment", "-UserComment", image_path],
            capture_output=True, text=True, timeout=10
        )
        if out.returncode == 0 and out.stdout.strip():
            data = json.loads(out.stdout)[0]

            # Camera info
            make = data.get("Make", "")
            model = data.get("Model", "")
            if make or model:
                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Camera: {make} {model}".strip(),
                    description=f"Device: {make} {model} | Software: {data.get('Software', 'N/A')}",
                    confidence=Confidence.CONFIRMED,
                    method="EXIF extraction (exiftool)",
                    raw_data=data,
                    tags=["image", "exif", "camera"],
                ))

            # Date info
            date = data.get("DateTimeOriginal") or data.get("CreateDate") or data.get("ModifyDate")
            if date:
                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Photo date: {date}",
                    description=f"Original: {data.get('DateTimeOriginal', 'N/A')} | "
                                f"Created: {data.get('CreateDate', 'N/A')} | "
                                f"Modified: {data.get('ModifyDate', 'N/A')}",
                    confidence=Confidence.HIGH,
                    method="EXIF date extraction",
                    tags=["image", "exif", "date"],
                ))

            # GPS
            lat = data.get("GPSLatitude")
            lon = data.get("GPSLongitude")
            if lat and lon:
                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.LOCATION,
                    value=f"GPS: {lat}, {lon}",
                    description=f"Photo taken at coordinates: {lat}, {lon}",
                    confidence=Confidence.CONFIRMED,
                    method="EXIF GPS extraction",
                    raw_data={"lat": lat, "lon": lon},
                    tags=["image", "exif", "gps", "location"],
                ))

            # Author / Copyright
            author = data.get("Author") or data.get("Copyright")
            if author:
                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Author: {author}",
                    description=f"Author/Copyright embedded in image",
                    confidence=Confidence.HIGH,
                    method="EXIF author extraction",
                    tags=["image", "exif", "author"],
                ))

            # Comments
            comment = data.get("Comment") or data.get("XPComment") or data.get("UserComment")
            if comment:
                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"Comment: {str(comment)[:200]}",
                    description="Embedded comment in image metadata",
                    confidence=Confidence.CONFIRMED,
                    method="EXIF comment extraction",
                    tags=["image", "exif", "comment"],
                ))

    except FileNotFoundError:
        # exiftool not installed — try Python PIL
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS

            img = Image.open(image_path)
            exif_data = img._getexif()
            if exif_data:
                readable = {}
                for tag_id, value in exif_data.items():
                    tag = TAGS.get(tag_id, tag_id)
                    readable[tag] = str(value)[:200]

                results.append(Evidence(
                    source="image_forensics",
                    finding_type=EvidenceType.METADATA,
                    value=f"EXIF data: {len(readable)} fields",
                    description=f"Fields: {', '.join(list(readable.keys())[:10])}",
                    confidence=Confidence.CONFIRMED,
                    method="PIL EXIF extraction",
                    raw_data=readable,
                    tags=["image", "exif"],
                ))
        except Exception:
            pass

    except Exception:
        pass

    return results


def _file_analysis(image_path: str) -> list[Evidence]:
    """Analyze the file itself — size, format, hidden data indicators."""
    results = []

    try:
        stat = os.stat(image_path)
        size_mb = stat.st_size / (1024 * 1024)

        # File type via magic bytes
        with open(image_path, 'rb') as f:
            header = f.read(16)

        file_type = "Unknown"
        if header[:3] == b'\xff\xd8\xff':
            file_type = "JPEG"
        elif header[:8] == b'\x89PNG\r\n\x1a\n':
            file_type = "PNG"
        elif header[:4] == b'GIF8':
            file_type = "GIF"
        elif header[:4] == b'RIFF' and header[8:12] == b'WEBP':
            file_type = "WebP"
        elif header[:2] == b'BM':
            file_type = "BMP"
        elif header[:4] in (b'II\x2a\x00', b'MM\x00\x2a'):
            file_type = "TIFF"

        results.append(Evidence(
            source="image_forensics",
            finding_type=EvidenceType.METADATA,
            value=f"File: {file_type} ({size_mb:.2f} MB)",
            description=f"Format: {file_type} | Size: {stat.st_size} bytes | "
                        f"Path: {os.path.basename(image_path)}",
            confidence=Confidence.CONFIRMED,
            method="File header analysis",
            tags=["image", "file"],
        ))

        # Check for appended data after image end (steganography indicator)
        if file_type == "JPEG":
            with open(image_path, 'rb') as f:
                content = f.read()
                # Find end of JPEG marker (FFD9)
                end_marker = content.rfind(b'\xff\xd9')
                if end_marker != -1 and end_marker + 2 < len(content):
                    extra_bytes = len(content) - end_marker - 2
                    if extra_bytes > 100:
                        results.append(Evidence(
                            source="image_forensics",
                            finding_type=EvidenceType.METADATA,
                            value=f"Suspicious: {extra_bytes} bytes after JPEG end marker",
                            description="Data found after JPEG end-of-image marker — "
                                        "possible steganography or appended archive",
                            confidence=Confidence.MEDIUM,
                            method="JPEG trailer analysis",
                            tags=["image", "steganography", "suspicious"],
                        ))

    except Exception:
        pass

    return results


async def run(input_value: str, input_type: str = "image") -> list[Evidence]:
    """Main entry — called by Engine. input_value = file path."""
    image_path = input_value.strip()
    results = []

    if not os.path.isfile(image_path):
        results.append(Evidence(
            source="image_forensics",
            finding_type=EvidenceType.METADATA,
            value=f"File not found: {image_path}",
            description="Cannot analyze — file does not exist",
            confidence=Confidence.CONFIRMED,
            method="File check",
            tags=["image", "error"],
        ))
        return results

    # 1. File analysis
    results.extend(_file_analysis(image_path))

    # 2. EXIF extraction
    results.extend(_extract_exif(image_path))

    return results
