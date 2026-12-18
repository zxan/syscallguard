#!/usr/bin/env python3
"""learn_allowlist.py: turn an audit-mode session into a proposed allowlist.

Run the agent under the guard in AUDIT mode for a normal working session, then:

    python3 scripts/learn_allowlist.py /tmp/syscallguard/events.jsonl

It reads the guard's JSON events (demo/up.sh tees them to events.jsonl), collects
every destination a tagged process would have been blocked from, and prints a
proposed `allow = [...]` with what tried to reach it and how often. A human reviews
it: anything that looks like a paste site, a raw IP or a code host you didn't expect
is exactly what the guard exists to stop. Nothing is written or applied.
"""
import argparse
import collections
import ipaddress
import json
import socket
import sys


def rdns(ip, timeout=1.0):
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None
    finally:
        socket.setdefaulttimeout(old)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("events", nargs="?", default="-", help="guard JSONL file (default: stdin)")
    ap.add_argument("--no-dns", action="store_true", help="skip reverse DNS")
    args = ap.parse_args(argv)

    f = sys.stdin if args.events == "-" else open(args.events, encoding="utf-8")
    hits = collections.defaultdict(lambda: {"n": 0, "comms": collections.Counter(), "ports": set()})
    for line in f:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") not in ("WOULD_BLOCK", "BLOCK") or not ev.get("daddr"):
            continue
        h = hits[ev["daddr"]]
        h["n"] += 1
        h["comms"][ev.get("comm") or "?"] += 1
        if ev.get("dport"):
            h["ports"].add(ev["dport"])

    if not hits:
        print("# no WOULD_BLOCK/BLOCK events: nothing to propose")
        return 0
    print("# Proposed additions. Review every line before copying it into policy.toml.")
    print("allow_add = [")
    for ip, h in sorted(hits.items(), key=lambda kv: -kv[1]["n"]):
        net = ipaddress.ip_network(ip)
        name = None if args.no_dns else rdns(ip)
        who = ", ".join(f"{c}×{n}" for c, n in h["comms"].most_common(3))
        ports = ",".join(str(p) for p in sorted(h["ports"]))
        print(f'  "{net}",   # {name or "no reverse DNS"} · ports {ports} · {who}')
    print("]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
