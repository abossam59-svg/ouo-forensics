"""
OUO-Forensics — WiFi Probe Module
Captures WiFi probe requests to discover networks a device has connected to.
Requires: monitor-mode capable WiFi adapter + root privileges.
"""

import os
import subprocess
import re
import asyncio
from core.evidence import Evidence, EvidenceType, Confidence


def _check_requirements() -> tuple[bool, str]:
    """Check if WiFi probe capture is possible."""
    # Check root
    if os.geteuid() != 0:
        return False, "Root privileges required (run with sudo)"

    # Check for wireless tools
    tools = {
        "airmon-ng": "Part of aircrack-ng suite",
        "tshark": "Wireshark CLI (alternative capture)",
        "tcpdump": "Basic packet capture",
    }

    available = {}
    for tool, desc in tools.items():
        try:
            result = subprocess.run(["which", tool], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                available[tool] = result.stdout.strip()
        except Exception:
            pass

    if not available:
        return False, f"No capture tools found. Install: {', '.join(tools.keys())}"

    return True, f"Available tools: {', '.join(available.keys())}"


def _get_wireless_interfaces() -> list[dict]:
    """List available wireless interfaces."""
    interfaces = []

    try:
        # Method 1: /sys/class/net
        for iface in os.listdir("/sys/class/net"):
            wireless_dir = f"/sys/class/net/{iface}/wireless"
            if os.path.isdir(wireless_dir):
                interfaces.append({
                    "name": iface,
                    "type": "wireless",
                    "path": f"/sys/class/net/{iface}",
                })
    except Exception:
        pass

    if not interfaces:
        # Method 2: iwconfig
        try:
            out = subprocess.run(["iwconfig"], capture_output=True, text=True,
                                 timeout=5, stderr=subprocess.STDOUT)
            for line in out.stdout.split('\n'):
                if 'IEEE 802.11' in line or 'ESSID' in line:
                    iface = line.split()[0]
                    interfaces.append({
                        "name": iface,
                        "type": "wireless",
                    })
        except Exception:
            pass

    return interfaces


def _enable_monitor_mode(interface: str) -> tuple[bool, str]:
    """Enable monitor mode on interface."""
    try:
        # Try airmon-ng first
        result = subprocess.run(
            ["airmon-ng", "start", interface],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            # Find the monitor interface name
            mon_iface = f"{interface}mon"
            # Check if airmon-ng renamed it
            match = re.search(r'\(monitor mode.*enabled on (\w+)\)', result.stdout)
            if match:
                mon_iface = match.group(1)
            return True, mon_iface
    except FileNotFoundError:
        pass

    # Fallback: manual monitor mode
    try:
        subprocess.run(["ip", "link", "set", interface, "down"],
                       capture_output=True, timeout=5)
        subprocess.run(["iw", interface, "set", "monitor", "none"],
                       capture_output=True, timeout=5)
        subprocess.run(["ip", "link", "set", interface, "up"],
                       capture_output=True, timeout=5)
        return True, interface
    except Exception as e:
        return False, str(e)


def _capture_probes_tshark(interface: str, duration: int = 30) -> list[dict]:
    """Capture probe requests using tshark."""
    probes = []

    try:
        cmd = [
            "tshark", "-i", interface,
            "-a", f"duration:{duration}",
            "-Y", "wlan.fc.type_subtype == 0x04",  # Probe Request
            "-T", "fields",
            "-e", "wlan.sa",           # Source MAC
            "-e", "wlan_mgt.ssid",     # SSID
            "-e", "radiotap.dbm_antsignal",  # Signal strength
            "-E", "separator=|",
        ]

        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=duration + 10)

        for line in result.stdout.strip().split('\n'):
            if '|' in line:
                parts = line.split('|')
                if len(parts) >= 2:
                    mac = parts[0].strip()
                    ssid = parts[1].strip() if len(parts) > 1 else ""
                    signal = parts[2].strip() if len(parts) > 2 else ""

                    if mac:
                        probes.append({
                            "mac": mac,
                            "ssid": ssid if ssid else "(hidden)",
                            "signal": signal,
                        })
    except Exception:
        pass

    return probes


def _capture_probes_tcpdump(interface: str, duration: int = 30) -> list[dict]:
    """Fallback: capture probe requests using tcpdump."""
    probes = []

    try:
        cmd = [
            "tcpdump", "-i", interface,
            "-c", "500",  # Max packets
            "-e", "-s", "256",
            "type", "mgt", "subtype", "probe-req",
        ]

        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=duration + 10)

        for line in result.stdout.strip().split('\n'):
            # Parse tcpdump output for MACs and SSIDs
            mac_match = re.search(r'SA:([0-9a-f:]{17})', line, re.IGNORECASE)
            ssid_match = re.search(r'Probe Request \(([^)]*)\)', line)

            if mac_match:
                probes.append({
                    "mac": mac_match.group(1),
                    "ssid": ssid_match.group(1) if ssid_match else "(hidden)",
                    "signal": "",
                })
    except Exception:
        pass

    return probes


def _analyze_mac(mac: str) -> dict:
    """Analyze MAC address for vendor/OUI info."""
    info = {"mac": mac, "vendor": "Unknown"}

    # Common OUI prefixes
    oui_db = {
        "00:50:f2": "Microsoft",
        "3c:5a:b4": "Google",
        "f8:e0:79": "Motorola",
        "ac:bc:32": "Apple",
        "d0:03:df": "Samsung",
        "88:36:6c": "Apple",
        "7c:d1:c3": "Apple",
        "dc:a6:32": "Raspberry Pi",
        "b8:27:eb": "Raspberry Pi",
        "00:0c:29": "VMware",
        "08:00:27": "VirtualBox",
        "52:54:00": "QEMU",
        "00:1a:79": "Nokia",
        "e8:50:8b": "Samsung",
        "78:02:f8": "Xiaomi",
        "64:cc:2e": "Xiaomi",
        "50:c7:bf": "TP-Link",
    }

    prefix = mac[:8].lower()
    info["vendor"] = oui_db.get(prefix, "Unknown")

    # Check for randomized MAC (locally administered bit)
    first_byte = int(mac.split(':')[0], 16)
    if first_byte & 0x02:
        info["randomized"] = True
        info["vendor"] = "Randomized MAC"
    else:
        info["randomized"] = False

    return info


async def run(input_value: str, input_type: str = "wifi") -> list[Evidence]:
    """
    Main entry — called by Engine.
    input_value: interface name or 'auto' for auto-detection.
    """
    results = []

    # Check requirements
    can_run, msg = _check_requirements()
    if not can_run:
        results.append(Evidence(
            source="wifi_probe",
            finding_type=EvidenceType.METADATA,
            value=f"WiFi probe capture unavailable: {msg}",
            description="Requirements: root + wireless adapter in monitor mode + "
                        "aircrack-ng or tshark or tcpdump",
            confidence=Confidence.CONFIRMED,
            method="Requirement check",
            tags=["wifi", "error"],
        ))
        return results

    # Find wireless interface
    interface = input_value.strip()
    if interface == "auto" or not interface:
        ifaces = _get_wireless_interfaces()
        if not ifaces:
            results.append(Evidence(
                source="wifi_probe",
                finding_type=EvidenceType.METADATA,
                value="No wireless interfaces found",
                description="Plug in a monitor-mode capable WiFi adapter",
                confidence=Confidence.CONFIRMED,
                method="Interface detection",
                tags=["wifi", "error"],
            ))
            return results
        interface = ifaces[0]["name"]
        results.append(Evidence(
            source="wifi_probe",
            finding_type=EvidenceType.METADATA,
            value=f"Auto-selected interface: {interface}",
            description=f"Found {len(ifaces)} wireless interface(s)",
            confidence=Confidence.CONFIRMED,
            method="Interface auto-detection",
            tags=["wifi", "interface"],
        ))

    # Enable monitor mode
    success, mon_iface = _enable_monitor_mode(interface)
    if not success:
        results.append(Evidence(
            source="wifi_probe",
            finding_type=EvidenceType.METADATA,
            value=f"Failed to enable monitor mode: {mon_iface}",
            description="Try manually: airmon-ng start <interface>",
            confidence=Confidence.CONFIRMED,
            method="Monitor mode setup",
            tags=["wifi", "error"],
        ))
        return results

    # Capture probes (try tshark first, fallback to tcpdump)
    probes = _capture_probes_tshark(mon_iface, duration=30)
    if not probes:
        probes = _capture_probes_tcpdump(mon_iface, duration=30)

    if not probes:
        results.append(Evidence(
            source="wifi_probe",
            finding_type=EvidenceType.METADATA,
            value="No probe requests captured in 30 seconds",
            description="Try a longer capture or move closer to target devices",
            confidence=Confidence.CONFIRMED,
            method="Probe capture",
            tags=["wifi", "empty"],
        ))
        return results

    # Analyze captured probes
    # Group by MAC
    mac_probes = {}
    for probe in probes:
        mac = probe["mac"]
        if mac not in mac_probes:
            mac_probes[mac] = {"ssids": set(), "count": 0, "signals": []}
        mac_probes[mac]["ssids"].add(probe["ssid"])
        mac_probes[mac]["count"] += 1
        if probe.get("signal"):
            mac_probes[mac]["signals"].append(probe["signal"])

    # Create evidence for each device
    for mac, data in mac_probes.items():
        mac_info = _analyze_mac(mac)
        ssid_list = sorted(data["ssids"] - {"(hidden)"})

        results.append(Evidence(
            source="wifi_probe",
            finding_type=EvidenceType.NETWORK,
            value=f"Device {mac} ({mac_info['vendor']})",
            description=f"SSIDs probed: {', '.join(ssid_list) if ssid_list else 'hidden only'} | "
                        f"Probe count: {data['count']}" +
                        (f" | Randomized MAC" if mac_info.get('randomized') else ""),
            confidence=Confidence.CONFIRMED,
            method="WiFi probe request capture",
            raw_data={
                "mac": mac,
                "vendor": mac_info["vendor"],
                "ssids": list(data["ssids"]),
                "probe_count": data["count"],
                "randomized": mac_info.get("randomized", False),
            },
            tags=["wifi", "probe", "device"],
        ))

        # Each known SSID is evidence of a network the device connects to
        for ssid in ssid_list:
            results.append(Evidence(
                source="wifi_probe",
                finding_type=EvidenceType.NETWORK,
                value=f"Known network: {ssid}",
                description=f"Device {mac} has previously connected to '{ssid}'",
                confidence=Confidence.HIGH,
                method="WiFi probe SSID extraction",
                raw_data={"mac": mac, "ssid": ssid},
                tags=["wifi", "ssid", "network"],
            ))

    # Summary
    total_devices = len(mac_probes)
    all_ssids = set()
    for d in mac_probes.values():
        all_ssids.update(d["ssids"])
    all_ssids.discard("(hidden)")

    results.append(Evidence(
        source="wifi_probe",
        finding_type=EvidenceType.METADATA,
        value=f"WiFi scan: {total_devices} devices, {len(all_ssids)} unique SSIDs",
        description=f"Top SSIDs: {', '.join(list(all_ssids)[:10])}",
        confidence=Confidence.CONFIRMED,
        method="WiFi probe summary",
        raw_data={"device_count": total_devices, "ssid_count": len(all_ssids)},
        tags=["wifi", "summary"],
    ))

    return results
