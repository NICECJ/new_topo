#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
node_reporter_p4_simple.py

每4秒读取一次 sX-commands.txt 并POST到controller
"""

import argparse
import re
import socket
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests


MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def is_mac(s: str) -> bool:
    return bool(MAC_RE.match(s.strip()))


def norm_mac(s: str) -> str:
    return s.strip().lower()


def strip_comment(line: str) -> str:
    if "#" in line:
        line = line.split("#", 1)[0]
    return line.strip()


def infer_device_id_from_filename(path: Path) -> str:
    m = re.match(r"([A-Za-z0-9_-]+)-commands\.txt$", path.name)
    if m:
        return m.group(1)
    return socket.gethostname()


def parse_table_add(line: str) -> Optional[Tuple[str, str, str, List[str]]]:

    line = strip_comment(line)
    if not line or not line.startswith("table_add "):
        return None
    if "=>" not in line:
        return None

    left, right = line.split("=>", 1)
    left = left.strip()
    right = right.strip()

    parts = left.split()
    if len(parts) < 3:
        return None

    table = parts[1]
    action = parts[2]
    match_str = " ".join(parts[3:]) if len(parts) > 3 else ""
    params = right.split() if right else []

    return table, action, match_str, params


def extract_payload(text: str, device_id: str) -> Dict:

    local_macs = set()
    fwd_entries = []

    stats = {
        "lines_total": 0,
        "table_add_parsed": 0,
        "fwd_entries": 0,
        "local_macs": 0,
        "ignored": 0,
    }

    for raw in text.splitlines():

        stats["lines_total"] += 1
        parsed = parse_table_add(raw)

        if not parsed:
            continue

        stats["table_add_parsed"] += 1

        table, action, match_str, params = parsed

        if table == "int_operation_table":

            key_tokens = match_str.split()

            if key_tokens and is_mac(key_tokens[0]):
                local_macs.add(norm_mac(key_tokens[0]))

            continue

        if params and params[0].isdigit():

            out_port = int(params[0])

            macs = [norm_mac(p) for p in params[1:] if is_mac(p)]

            next_hop_mac = macs[0] if len(macs) >= 1 else None
            src_mac = macs[1] if len(macs) >= 2 else None

            dst_field = match_str.split()[0] if match_str else ""

            if next_hop_mac:

                entry = {
                    "table": table,
                    "action": action,
                    "dst": dst_field,
                    "out_port": out_port,
                    "next_hop_mac": next_hop_mac,
                    "src_mac": src_mac or "",
                }

                fwd_entries.append(entry)

                stats["fwd_entries"] += 1

                if src_mac:
                    local_macs.add(src_mac)

            else:
                stats["ignored"] += 1

            continue

        stats["ignored"] += 1

    stats["local_macs"] = len(local_macs)

    snippet = "\n".join(text.splitlines()[:800])

    payload = {
        "device_id": device_id,
        "host": socket.gethostname(),
        "ts": int(time.time()),
        "parser": "p4_simple_v1",
        "stats": stats,
        "local_macs": sorted(local_macs),
        "fwd_entries": fwd_entries,
        "raw_snippet": snippet,
    }

    return payload


def main():

    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--device-id", default=None)
    ap.add_argument("--controller", default="http://192.168.1.1:5020")
    ap.add_argument("--timeout", type=int, default=6)
    ap.add_argument("--interval", type=int, default=4, help="post interval seconds")
    ap.add_argument("--dry-run", action="store_true")

    args = ap.parse_args()

    fpath = Path(args.file)

    if not fpath.exists():
        raise FileNotFoundError(f"commands file not found: {fpath}")

    device_id = args.device_id or infer_device_id_from_filename(fpath)

    url = args.controller.rstrip("/") + "/api/v1/topology/update"

    print(f"Start reporter for {device_id}")
    print(f"Controller: {url}")
    print(f"Interval: {args.interval}s")

    while True:

        try:

            text = fpath.read_text(encoding="utf-8", errors="ignore")

            payload = extract_payload(text, device_id=device_id)

            if args.dry_run:
                import json
                print(json.dumps(payload, indent=2))
            else:
                r = requests.post(url, json=payload, timeout=args.timeout)
                print("POST:", r.status_code)

        except Exception as e:

            print("POST ERROR:", e)

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
