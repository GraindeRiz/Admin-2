#!/usr/bin/env python3
"""Analyse hors ligne de la capture d'entraînement TP7, sans émettre de trafic."""

import argparse
import collections
import csv
import hashlib
import io
import json
from pathlib import Path
import socket

import dpkt


EXPECTED_SHA256 = "3ef7a9011bcc2901080d3800d52fd5bb5cbcc1aeb8b5943bed3810868400aa58"


def analyse(capture, destination):
    payload = capture.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != EXPECTED_SHA256:
        raise ValueError("La capture ne correspond pas à l'empreinte du cours")
    rows = []
    for frame, (timestamp, buffer) in enumerate(dpkt.pcapng.Reader(io.BytesIO(payload)), 1):
        ethernet = dpkt.ethernet.Ethernet(buffer)
        ip = ethernet.data
        if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
            continue
        tcp = ip.data
        rows.append({
            "frame": frame, "timestamp": float(timestamp),
            "source": socket.inet_ntoa(ip.src), "destination": socket.inet_ntoa(ip.dst),
            "sport": tcp.sport, "dport": tcp.dport, "flags": tcp.flags,
            "payload_bytes": len(tcp.data),
        })
    probes = [r for r in rows if r["source"] == "172.16.0.8" and r["destination"] == "64.13.134.52" and r["flags"] == 2]
    replies = [r for r in rows if r["source"] == "64.13.134.52" and r["destination"] == "172.16.0.8"]
    counts = collections.Counter(r["dport"] for r in probes)
    opening = [r for r in replies if r["flags"] & 0x12 == 0x12]
    resets = [r for r in replies if r["flags"] & 0x04]
    summary = {
        "sha256": digest, "tcp_packets": len(rows), "syn_probes": len(probes),
        "reply_packets": len(replies), "distinct_ports": len(counts),
        "probe_duration_seconds": round(probes[-1]["timestamp"] - probes[0]["timestamp"], 6),
        "capture_duration_seconds": round(rows[-1]["timestamp"] - rows[0]["timestamp"], 6),
        "first_packet": rows[0], "last_probe_frame": probes[-1]["frame"],
        "syn_ack_packets": len(opening), "rst_packets": len(resets),
        "ports_with_syn_ack": sorted({r["sport"] for r in opening}),
        "ports_with_rst": sorted({r["sport"] for r in resets}),
        "ports_without_visible_reply": len(set(counts) - {r["sport"] for r in replies}),
        "probe_count_distribution": dict(sorted(collections.Counter(counts.values()).items())),
        "application_payload_bytes": sum(r["payload_bytes"] for r in rows),
        "responses": replies,
    }
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "synthese.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    with (destination / "paquets.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps(summary, ensure_ascii=False))
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--sortie", type=Path, default=Path("preuves/tp7"))
    arguments = parser.parse_args()
    analyse(arguments.capture, arguments.sortie)
