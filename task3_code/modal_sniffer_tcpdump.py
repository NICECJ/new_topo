#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
modal_sniffer_post_py38.py (Python 3.8 compatible)

- Start tcpdump capture to pcap
- In parallel, run tcpdump in line-buffered text mode and classify modality by headers.
- POST modality summary to controller (default: http://10.130.131.239:5010/modality/summary)

Modalities:
  IPv4 / IPv6 / MPLS / GeoNetworking / SCION / Unknown
"""

from __future__ import print_function

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

try:
    import requests  # pip install requests
except Exception:
    requests = None  # allow running without requests (posting disabled)


# Known EtherTypes (Ethernet II)
ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_MPLS_UC = 0x8847
ETH_MPLS_MC = 0x8848
ETH_GEONET = 0x8947  # ETSI GeoNetworking commonly uses 0x8947

DEFAULT_SCION_UDP_PORTS = set([30041, 50000])  # optional heuristic


def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def iso_ts():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def hostname():
    try:
        return socket.gethostname()
    except Exception:
        return "unknown-host"


def run_cmd_capture_lines(cmd):
    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        bufsize=1,            # line-buffered
        preexec_fn=os.setsid  # own process group
    )


def run_cmd_no_output(cmd):
    return subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        preexec_fn=os.setsid
    )


def parse_hex_ethertype(line):
    m = re.search(r"\(0x([0-9a-fA-F]{4})\)", line)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except Exception:
        return None


def classify_line(line, scion_ethertypes, scion_udp_ports):
    et = parse_hex_ethertype(line)

    # 1) SCION by EtherType
    if et is not None and et in scion_ethertypes:
        return "SCION"

    # 2) Known EtherTypes
    if et == ETH_IPV4:
        return "IPv4"
    if et == ETH_IPV6:
        return "IPv6"
    if et in (ETH_MPLS_UC, ETH_MPLS_MC):
        return "MPLS"
    if et == ETH_GEONET:
        return "GeoNetworking"

    low = line.lower()

    # 3) Keyword fallback
    if "mpls" in low:
        return "MPLS"
    if "ethertype ipv6" in low or " ip6 " in low:
        return "IPv6"
    if "ethertype ipv4" in low or " ip " in low:
        return "IPv4"
    if "0x8947" in low:
        return "GeoNetworking"

    # 4) SCION heuristic by UDP port (best-effort)
    for p in scion_udp_ports:
        if re.search(r"[\.:]{0}\b".format(p), line):
            return "SCION"

    return "Unknown"


def terminate_proc_group(p, sig=signal.SIGINT):
    try:
        os.killpg(os.getpgid(p.pid), sig)
    except Exception:
        pass


def safe_post_json(url, payload, timeout_s):
    """
    POST JSON. Return (ok: bool, msg: str)
    """
    if not url:
        return (False, "controller-url not set")
    if requests is None:
        return (False, "python 'requests' not installed; install via: pip3 install requests")
    try:
        r = requests.post(url, json=payload, timeout=timeout_s)
        if 200 <= r.status_code < 300:
            return (True, "ok")
        return (False, "HTTP {0}: {1}".format(r.status_code, r.text[:200]))
    except Exception as e:
        return (False, str(e))


def build_summary_payload(args, stats, total, pcap_path):
    # Normalize ordering
    ordered_keys = ["IPv4", "IPv6", "MPLS", "GeoNetworking", "SCION", "Unknown"]
    modality_counts = {}
    for k in ordered_keys:
        modality_counts[k] = int(stats.get(k, 0))

    payload = {
        "timestamp_utc": iso_ts(),
        "source_host": hostname(),
        "iface": args.iface,
        "bpf": args.bpf,
        "pcap_path": str(pcap_path.resolve()) if pcap_path else None,
        "total_classified_packets": int(total),
        "modality_counts": modality_counts,
        "scion_ethertypes": [hex(x) for x in sorted(list(args._scion_ethertypes))],
        "scion_udp_ports": sorted(list(args._scion_udp_ports)),
    }
    return payload


def main():
    ap = argparse.ArgumentParser(
        description="tcpdump capture + modality classification + POST summary to controller [py3.8]"
    )
    ap.add_argument("-i", "--iface", default="any", help="Capture interface, e.g. any / s1-eth1")
    ap.add_argument("-o", "--out", default=None, help="Output pcap path (default: ./pcap/<iface>_<ts>.pcap)")
    ap.add_argument("--bpf", default=None, help="Optional tcpdump BPF filter string")
    ap.add_argument("--summary-every", type=int, default=50, help="Print summary every N classified packets")
    ap.add_argument("--count", type=int, default=0, help="Stop after N classified packets (0=until Ctrl+C)")
    ap.add_argument("--scion-ethertype", default="", help="Comma-separated SCION EtherType hex, e.g. '0x17c1'")
    ap.add_argument("--scion-udp-ports", default="30041,50000", help="Comma-separated UDP ports for SCION heuristic")
    ap.add_argument("--controller-url", default="http://192.168.1.1:5010/modality/summary",
                    help="Controller receive URL")
    ap.add_argument("--post-timeout", type=float, default=1.0, help="POST timeout seconds (default 1.0)")
    ap.add_argument("--post-every", type=int, default=0,
                    help="POST every N classified packets (0=only POST at exit)")
    args = ap.parse_args()

    # Parse SCION EtherTypes
    scion_ethertypes = set()
    s = args.scion_ethertype.strip()
    if s:
        for item in s.split(","):
            item = item.strip().lower()
            if not item:
                continue
            if item.startswith("0x"):
                scion_ethertypes.add(int(item, 16))
            else:
                scion_ethertypes.add(int(item, 16))

    # Parse SCION UDP ports
    scion_udp_ports = set()
    for item in args.scion_udp_ports.split(","):
        item = item.strip()
        if item:
            scion_udp_ports.add(int(item))
    if not scion_udp_ports:
        scion_udp_ports = DEFAULT_SCION_UDP_PORTS

    # stash into args for payload build
    args._scion_ethertypes = scion_ethertypes
    args._scion_udp_ports = scion_udp_ports

    # Output pcap path
    if args.out:
        pcap_path = Path(args.out)
    else:
        Path("./pcap").mkdir(parents=True, exist_ok=True)
        safe_iface = args.iface.replace("/", "_")
        pcap_path = Path("./pcap/{0}_{1}.pcap".format(safe_iface, int(time.time())))

    print("[{0}] iface={1}  pcap={2}".format(ts(), args.iface, str(pcap_path)))
    if args.bpf:
        print("[{0}] BPF: {1}".format(ts(), args.bpf))
    if scion_ethertypes:
        print("[{0}] SCION EtherTypes: {1}".format(ts(), [hex(x) for x in sorted(list(scion_ethertypes))]))
    print("[{0}] SCION UDP ports (fallback): {1}".format(ts(), sorted(list(scion_udp_ports))))
    print("[{0}] controller-url: {1}".format(ts(), args.controller_url))

    # 1) tcpdump binary capture (pcap)
    cap_cmd = ["tcpdump", "-i", args.iface, "-U", "-w", str(pcap_path)]
    if args.bpf:
        cap_cmd += [args.bpf]
    cap_p = run_cmd_no_output(cap_cmd)

    # 2) tcpdump text decode for classification
    dec_cmd = ["tcpdump", "-i", args.iface, "-l", "-n", "-e", "-vv"]
    if args.bpf:
        dec_cmd += [args.bpf]
    dec_p = run_cmd_capture_lines(dec_cmd)

    stats = Counter()
    total = 0
    last_post_total = 0

    def post_summary(reason):
        payload = build_summary_payload(args, stats, total, pcap_path)
        payload["reason"] = reason
        ok, msg = safe_post_json(args.controller_url, payload, args.post_timeout)
        if ok:
            print("[{0}] POST summary -> controller: OK ({1})".format(ts(), reason))
        else:
            print("[{0}] POST summary -> controller: FAIL ({1}) {2}".format(ts(), reason, msg))

    def shutdown(exit_code=0):
        print("\n[{0}] stopping...".format(ts()))
        terminate_proc_group(dec_p, signal.SIGINT)
        terminate_proc_group(cap_p, signal.SIGINT)

        for name, proc in [("tcpdump-decode", dec_p), ("tcpdump-capture", cap_p)]:
            try:
                _, err = proc.communicate(timeout=1.0)
                if err:
                    tail = "\n".join(err.strip().splitlines()[-3:])
                    if tail:
                        print("[{0} stderr]\n{1}".format(name, tail))
            except Exception:
                pass

        print("\n=== Modality Summary ===")
        for k in ["IPv4", "IPv6", "MPLS", "GeoNetworking", "SCION", "Unknown"]:
            if k in stats:
                print("{0:14s}: {1}".format(k, stats[k]))
        print("\nPCAP saved to: {0}".format(str(pcap_path.resolve())))

        # Always POST final summary
        post_summary("final")

        sys.exit(exit_code)

    try:
        if dec_p.stdout is None:
            print("Failed to start tcpdump decode process (no stdout).")
            shutdown(1)

        while True:
            line = dec_p.stdout.readline()
            if not line:
                if dec_p.poll() is not None:
                    break
                time.sleep(0.05)
                continue

            low = line.lower()
            if ("ethertype" not in low) and (" ip " not in low) and (" ip6 " not in low) and ("mpls" not in low):
                continue

            total += 1
            m = classify_line(line, scion_ethertypes, scion_udp_ports)
            stats[m] += 1
            print("[{0}] #{1:06d}  {2:13s}  {3}".format(ts(), total, m, line.strip()))

            if args.summary_every > 0 and (total % args.summary_every == 0):
                print("---- summary @ {0} ---- {1}".format(total, dict(stats)))

            # periodic POST
            if args.post_every and (total - last_post_total) >= args.post_every:
                last_post_total = total
                post_summary("periodic")

            if args.count > 0 and total >= args.count:
                shutdown(0)

    except KeyboardInterrupt:
        shutdown(0)
    except Exception as e:
        print("[{0}] fatal: {1}".format(ts(), e))
        shutdown(1)

    shutdown(0)


if __name__ == "__main__":
    main()