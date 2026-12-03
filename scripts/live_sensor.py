"""Real-time Linux network sensor capturing live TCP/UDP connections and shipping to Spectra."""

from __future__ import annotations

import contextlib
import json
import os
import socket
import struct
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

API_URL = os.getenv("SPECTRA_INGEST_URL", "http://localhost:8000/api/v1/ingest/eve")
API_KEY = os.getenv("API_KEY", "test")
EVE_LOG = Path(os.getenv("SURICATA_EVE_PATH", "/var/log/suricata/eve.json"))
POLL_INTERVAL = float(os.getenv("SENSOR_POLL_SEC", "2.0"))

_SUSPICIOUS_PORTS: dict[int, tuple[str, int, str]] = {
    22: ("ET SCAN SSH Connection", 2, "T1110"),
    23: ("ET POLICY Telnet Traffic", 2, "T1021"),
    445: ("ET SCAN SMB Lateral Probe", 1, "T1021.002"),
    3389: ("ET SCAN RDP Access", 2, "T1021.001"),
    4444: ("ET MALWARE Suspicious Reverse Shell Port", 1, "T1059"),
}


def _decode_proc_ip(hex_ip: str) -> str:
    raw = bytes.fromhex(hex_ip)
    if len(raw) == 4:
        return socket.inet_ntoa(struct.pack("<I", int(hex_ip, 16)))
    return "::1"


def read_proc_flows(proto: str = "tcp") -> list[dict[str, Any]]:
    """Read live active sockets from /proc/net/{tcp,udp}."""
    proc_file = Path(f"/proc/net/{proto}")
    if not proc_file.exists():
        return []

    events: list[dict[str, Any]] = []
    now = datetime.now(UTC).isoformat()
    lines = proc_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
    for idx, line in enumerate(lines[:100]):
        parts = line.split()
        if len(parts) < 4:
            continue
        local_hex, rem_hex = parts[1], parts[2]
        src_ip_hex, src_port_hex = local_hex.split(":")
        dst_ip_hex, dst_port_hex = rem_hex.split(":")
        src_ip = _decode_proc_ip(src_ip_hex)
        dst_ip = _decode_proc_ip(dst_ip_hex)
        src_port = int(src_port_hex, 16)
        dst_port = int(dst_port_hex, 16)
        if dst_ip in {"0.0.0.0", "127.0.0.1"} or dst_port == 0:
            continue

        flow_id = int(time.time() * 1000) + idx
        events.append(
            {
                "timestamp": now,
                "event_type": "flow",
                "flow_id": flow_id,
                "src_ip": src_ip,
                "src_port": src_port,
                "dest_ip": dst_ip,
                "dest_port": dst_port,
                "proto": proto,
                "flow": {
                    "pkts_toserver": 4,
                    "pkts_toclient": 4,
                    "bytes_toserver": 512,
                    "bytes_toclient": 1024,
                },
            }
        )
        if dst_port in _SUSPICIOUS_PORTS:
            sig, sev, mitre = _SUSPICIOUS_PORTS[dst_port]
            events.append(
                {
                    "timestamp": now,
                    "event_type": "alert",
                    "flow_id": flow_id,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dst_ip,
                    "dest_port": dst_port,
                    "proto": proto,
                    "alert": {
                        "signature_id": 9000 + dst_port,
                        "signature": sig,
                        "category": "Live Network Sensor",
                        "severity": sev,
                        "metadata": {"mitre_technique_id": [mitre]},
                    },
                }
            )
    return events


def ship_events(events: list[dict[str, Any]]) -> None:
    if not events:
        return
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(events).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        _ = resp.read()


def main() -> None:
    seen_keys: set[tuple[str, int, str, int]] = set()
    eve_offset = EVE_LOG.stat().st_size if EVE_LOG.exists() else 0

    while True:
        batch: list[dict[str, Any]] = []
        if EVE_LOG.exists():
            with EVE_LOG.open("r", encoding="utf-8", errors="ignore") as f:
                f.seek(eve_offset)
                for line in f:
                    line = line.strip()
                    if line:
                        with contextlib.suppress(json.JSONDecodeError):
                            batch.append(json.loads(line))
                eve_offset = f.tell()

        for proto in ("tcp", "udp"):
            for evt in read_proc_flows(proto):
                key = (
                    str(evt["src_ip"]),
                    int(evt["src_port"]),
                    str(evt["dest_ip"]),
                    int(evt["dest_port"]),
                )
                if evt["event_type"] == "alert" or key not in seen_keys:
                    seen_keys.add(key)
                    batch.append(evt)
        if len(seen_keys) > 5000:
            seen_keys.clear()

        if batch:
            try:
                ship_events(batch)
            except Exception as exc:
                print(f"sensor ship error: {exc}")
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
