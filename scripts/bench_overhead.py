#!/usr/bin/env python3
"""Cost of the hooks to UNTAGGED processes: loopback sendto() latency and iperf3 throughput.

Run it once with the guard stopped and once with it running, then compare. No root needed here.
Use a shell that has never opened a protected file, or you measure the tagged path instead.

    python3 scripts/bench_overhead.py run -o off.json
    python3 scripts/bench_overhead.py run -o on.json
    python3 scripts/bench_overhead.py compare off.json on.json
"""
import argparse
import datetime
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import time


def guard_state():
    """(running, mode) for a live guard.py. The mode is read off its command line,
    so it is None when the guard took the mode from the policy file instead."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                argv = f.read().split(b"\0")
        except OSError:
            continue
        if b"python" in os.path.basename(argv[0]) and any(a.endswith(b"guard.py") for a in argv[1:]):
            args = [a.decode("utf-8", "replace") for a in argv if a]
            mode = None
            if "--mode" in args:
                i = args.index("--mode")
                if i + 1 < len(args):
                    mode = args[i + 1]
            return True, mode
    return False, None


def commit():
    """The checkout this ran against, with -dirty when the tree is modified."""
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        rev = subprocess.run(["git", "-C", repo, "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", repo, "status", "--porcelain"],
                               capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    return rev + ("-dirty" if dirty else "")


def sendto_ns(sends, rounds):
    """Per-call nanoseconds for each round, sending 64 bytes to a loopback UDP sink."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
        sink.bind(("127.0.0.1", 0))   # never read: the kernel drops once full, same in both runs
        addr, payload, sendto = sink.getsockname(), b"x" * 64, tx.sendto
        results = []
        for i in range(rounds + 1):
            print(f"sendto round {i}/{rounds}" if i else "sendto warm-up", file=sys.stderr, flush=True)
            start = time.perf_counter_ns()
            for _ in range(sends):
                sendto(payload, addr)
            results.append((time.perf_counter_ns() - start) / sends)
    return results[1:]   # first round is warm-up


def iperf3_gbps(seconds, rounds):
    if not shutil.which("iperf3"):
        print("iperf3 not installed, skipping throughput (sudo dnf install iperf3)", file=sys.stderr)
        return []
    results = []
    for i in range(rounds):
        print(f"iperf3 round {i + 1}/{rounds} ({seconds}s)", file=sys.stderr, flush=True)
        server = subprocess.Popen(["iperf3", "-s", "-1", "-B", "127.0.0.1", "-p", "5299"],
                                  stdout=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            out = subprocess.run(["iperf3", "-c", "127.0.0.1", "-p", "5299", "-t", str(seconds), "-J"],
                                 capture_output=True, text=True, check=True, timeout=seconds + 30).stdout
            results.append(json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e9)
            server.wait(timeout=10)
        finally:
            server.kill()
    return results


def run(args):
    cpu = min(os.sched_getaffinity(0))
    guard, mode = guard_state()
    print(f"guard {'RUNNING' if guard else 'not running'}"
          f"{' mode=' + mode if mode else ''}; {args.rounds} rounds of {args.sends} sends",
          file=sys.stderr)
    os.sched_setaffinity(0, {cpu})
    ns = sendto_ns(args.sends, args.rounds)
    os.sched_setaffinity(0, range(os.cpu_count()))
    gbps = iperf3_gbps(args.seconds, args.rounds)
    if guard_state()[0] != guard:
        sys.exit("guard started or stopped during the run: discard and repeat")
    result = {"guard": guard, "mode": mode, "commit": commit(),
              "when": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
              "kernel": os.uname().release, "sends": args.sends,
              "sendto_ns": ns, "iperf3_gbps": gbps}
    with open(args.output, "w") as f:
        json.dump(result, f, indent=1)
    report(result)


def report(r):
    print(f"guard={r['guard']} mode={r.get('mode')} commit={r.get('commit')} "
          f"when={r.get('when')}")
    for key in ("sendto_ns", "iperf3_gbps"):
        v = r[key]
        if v:
            print(f"{key:12} median {statistics.median(v):9.2f}  min {min(v):9.2f}  max {max(v):9.2f}")


def compare(args):
    with open(args.off) as a, open(args.on) as b:
        off, on = json.load(a), json.load(b)
    if off["guard"] or not on["guard"]:
        sys.exit("need a guard-off file then a guard-on file")
    if (off["kernel"], off["sends"]) != (on["kernel"], on["sends"]):
        sys.exit("kernel or --sends differ between the two runs")
    if off.get("commit") != on.get("commit"):
        print(f"warning: different checkouts ({off.get('commit')} vs {on.get('commit')}): "
              "the difference may not be the guard", file=sys.stderr)
    print(f"guard-on mode={on.get('mode')}; off {off.get('when')}, on {on.get('when')}")
    for key in ("sendto_ns", "iperf3_gbps"):
        if off[key] and on[key]:
            a_, b_ = statistics.median(off[key]), statistics.median(on[key])
            noise = (max(off[key]) - min(off[key])) / a_ * 100
            print(f"{key:12} off {a_:9.2f}  on {b_:9.2f}  delta {b_ - a_:+8.2f} ({(b_ - a_) / a_ * 100:+.1f}%)"
                  f"  guard-off spread {noise:.1f}%")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(required=True)
    r = sub.add_parser("run")
    r.add_argument("-o", "--output", required=True)
    r.add_argument("--sends", type=int, default=1_000_000)
    r.add_argument("--rounds", type=int, default=7)
    r.add_argument("--seconds", type=int, default=10, help="length of each iperf3 round")
    r.set_defaults(func=run)
    c = sub.add_parser("compare")
    c.add_argument("off")
    c.add_argument("on")
    c.set_defaults(func=compare)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
