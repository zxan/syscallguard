#!/usr/bin/env python3
# guard.py: SyscallGuard loader and main loop. Runs as root, inside the VM only.
# Contracts: ARCHITECTURE.md Contract 1 (maps), Contract 2 (policy), Contract 3 (CLI + JSON schema).
#
#   sudo python3 guard/guard.py -p POLICY [--mode audit|enforce] [--agent-cgroup DIR]
#                               [--watch-interval SECS] [--scope-state FILE] [--debug]
#
# stdout: one JSON object per line, flushed. Every log line goes to stderr.
# Exit codes: 0 clean shutdown on SIGINT/SIGTERM, 2 bad policy, 3 BPF load failure.
import argparse
import ctypes
import json
import logging
import os
import signal
import sys
import time

import events
import policy
import watch

BPF_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bpf")
SG_MODE = {"audit": 1, "enforce": 2}   # SG_MODE_AUDIT / SG_MODE_ENFORCE in sg_common.h
# Probes defined in syscallguard.bpf.c. bcc attaches every lsm__/raw_tracepoint__/tracepoint__
# function itself when it loads the program; we only check they landed, as (bcc table, key).
# Add the new probe here when a hook is added.
REQUIRED_PROBES = (
    ("lsm_fds", b"lsm__file_open"),                      # hook A
    ("lsm_fds", b"lsm__socket_connect"),                 # hook B
    ("lsm_fds", b"lsm__socket_sendmsg"),                 # hook C
    ("raw_tracepoint_fds", b"sched_process_fork"),       # hook D
    ("tracepoint_fds", b"sched:sched_process_exit"),     # hook E
)

log = logging.getLogger("guard")
stdout_open = True


def emit(obj):
    """One JSON object per line on stdout, flushed: the bridge reads it as a stream.

    If the bridge is gone, stop emitting but keep running so the hooks stay attached.
    BrokenPipeError must be caught here: bcc's ring-buffer wrapper calls exit() on any
    EPIPE that escapes the callback, which would detach every hook.
    """
    global stdout_open
    if not stdout_open:
        return
    try:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        stdout_open = False
        # Point fd 1 at /dev/null so the exit-time flush of the unsent buffer can't raise.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
        log.error("stdout closed (bridge gone?): hooks stay attached, no longer emitting events")


def guard_event(type_, mode, **extra):
    """READY/ERROR come from the guard, not the kernel. They carry all 12 Contract 3 fields:
    the dashboard rejects a partial event, and one in the bridge's `recent` breaks SNAPSHOT."""
    return {"v": 1, "ts": time.time(), "type": type_, "hook": None, "tgid": None,
            "parent_tgid": None, "comm": None, "file": None, "family": None,
            "daddr": None, "dport": None, "mode": mode, **extra}


def load_bpf(pol, agent_cgroup=None):
    """Compile and load the kernel program (hooks auto-attach), then fill its maps."""
    from bcc import BPF   # here, so a missing bcc is a load failure like any other: ERROR + exit 3
    b = BPF(src_file=os.path.join(BPF_DIR, "syscallguard.bpf.c"),
            cflags=["-I" + BPF_DIR, "-fms-extensions"])   # 7.x headers need it: ARCHITECTURE.md implementation notes
    # Fail closed: a hook that silently did not attach would leave enforce mode enforcing nothing.
    for table, key in REQUIRED_PROBES:
        if key not in getattr(b, table):
            raise RuntimeError(f"probe {key.decode()} did not attach")
    log.debug("attached: %s", ", ".join(k.decode() for _, k in REQUIRED_PROBES))

    # Hard order: the kernel treats an unset config (mode 0) as enforce, so the allowlist and
    # the mode must be in place before anything can be tagged. protected_inodes goes last.
    for name, nets in (("allow_v4", pol.allow_v4), ("allow_v6", pol.allow_v6)):
        t = b[name]
        for net in nets:
            k = t.Key()
            k.prefixlen = net.prefixlen
            k.addr = type(k.addr)(*net.network_address.packed)   # network byte order
            t[k] = t.Leaf(1)
    if agent_cgroup:
        # bcc opens the path and stores the fd. Must be in place before `scoped` is set,
        # or an open in the window would take the error path and tag anyway.
        b["agent_cg"][0] = agent_cgroup
    cfg = b["config"]
    cfg[cfg.Key(0)] = cfg.Leaf(SG_MODE[pol.mode], 1 if agent_cgroup else 0)
    prot = b["protected_inodes"]
    for i, ino in enumerate(pol.inodes):   # value = index into pol.protect
        prot[prot.Key(ino)] = prot.Leaf(i)
    log.debug("maps filled: %d allow_v4, %d allow_v6, mode=%s, %d protected, scoped=%s",
              len(pol.allow_v4), len(pol.allow_v6), pol.mode, len(pol.inodes), bool(agent_cgroup))
    return b


def main():
    ap = argparse.ArgumentParser(description="SyscallGuard: load the kernel hooks, print JSON events.")
    ap.add_argument("-p", "--policy", required=True, help="policy TOML file")
    ap.add_argument("--mode", choices=policy.MODES, help="override the policy's mode")
    ap.add_argument("--agent-cgroup", metavar="DIR",
                    help="restrict tagging to processes in this cgroup v2 directory "
                         "(e.g. the cgroup of a systemd-run --user --scope agent). "
                         "Without it, every process that reads a protected file is tagged.")
    ap.add_argument("--watch-interval", type=float, default=2.0, metavar="SECS",
                    help="how often to re-stat the protected paths and the agent cgroup, "
                         "so a renamed file or a recreated cgroup is picked up (0 disables)")
    ap.add_argument("--scope-state", metavar="FILE",
                    help="publish the agent cgroup the guard currently holds to this JSON "
                         "file, on every capture and re-capture, so `up.sh status` can "
                         "compare against the live reference instead of parsing a log line")
    ap.add_argument("--debug", action="store_true", help="verbose logging on stderr")
    args = ap.parse_args()
    logging.basicConfig(stream=sys.stderr, level=logging.DEBUG if args.debug else logging.INFO,
                        format="guard: %(levelname)s %(message)s")

    try:
        pol = policy.load_policy(args.policy, mode_override=args.mode)
    except policy.PolicyError as e:
        log.error("bad policy: %s", e)
        return 2
    for ino, path in pol.inode_paths.items():
        log.info("protecting ino=%d %s", ino, path)
    agent_cgroup = agent_ino = None
    if args.agent_cgroup:
        # Fail before loading: a missing cgroup must not leave the guard tagging nothing.
        agent_cgroup = os.path.realpath(args.agent_cgroup)
        if not os.path.isdir(agent_cgroup):
            log.error("--agent-cgroup is not a directory: %s", args.agent_cgroup)
            return 2
        # The map will hold a reference to this cgroup, not to its path. If the agent's scope
        # is torn down and recreated, the path comes back pointing at a different cgroup and
        # nothing in it is ever tagged. Stat once: the log line, the published state and the
        # watcher's baseline must all name the same capture.
        agent_ino = os.stat(agent_cgroup).st_ino
        log.info("scoped: cgroup=%s ino=%d", agent_cgroup, agent_ino)
        if args.watch_interval <= 0:
            log.info("scoped: watcher off, so restart the guard if the agent's scope restarts")
    else:
        log.info("unscoped: any process that reads a protected file is tagged")

    # Before the (slow) BPF compile, so Ctrl-C during load still shuts down cleanly.
    stop = []
    signal.signal(signal.SIGINT, lambda signum, _frame: stop.append(signum))
    signal.signal(signal.SIGTERM, lambda signum, _frame: stop.append(signum))

    if os.geteuid() != 0:
        log.warning("not root: loading BPF will fail")
    try:
        b = load_bpf(pol, agent_cgroup)
    except Exception as e:
        emit(guard_event("ERROR", pol.mode, message=f"BPF load failed: {e}"))
        log.error("BPF load failed: %s", e)
        return 3

    if args.scope_state:
        if agent_cgroup:
            watch.write_scope_state(args.scope_state, agent_cgroup, agent_ino, args.watch_interval)
        else:
            # An unscoped guard must not leave an earlier run's scope file for status to read.
            try:
                os.unlink(args.scope_state)
            except FileNotFoundError:
                pass

    # bpf_ktime_get_ns() is CLOCK_MONOTONIC, so the offset pairs wall time with that clock.
    ctx = events.EventContext(inode_paths=pol.inode_paths,
                              boot_time_epoch=time.time() - time.clock_gettime(time.CLOCK_MONOTONIC),
                              mode=pol.mode)

    watcher = None
    if args.watch_interval > 0:
        # .env's inode and the agent cgroup are both captured once above. A
        # rename over the file or a recreated cgroup leaves the maps pointing at
        # something that no longer exists, with nothing to report it, so re-stat
        # both and rewrite the maps in place. There is still a window between the
        # rename and the write in which the new file is unprotected.
        prot = b["protected_inodes"]
        index = {path: i for i, path in enumerate(pol.protect)}

        def recapture_file(path, old_ino, new_ino):
            prot[prot.Key(new_ino)] = prot.Leaf(index[path])   # add first: never neither
            try:
                del prot[prot.Key(old_ino)]
            except KeyError:
                pass
            ctx.inode_paths[new_ino] = path                    # so events still resolve `file`
            ctx.inode_paths.pop(old_ino, None)

        def recapture_cgroup(path, _old_ino, new_ino):
            b["agent_cg"][0] = path
            if args.scope_state:
                watch.write_scope_state(args.scope_state, path, new_ino, args.watch_interval)

        watcher = watch.Watcher(
            protected=dict(zip(pol.protect, pol.inodes)),
            cgroup=(agent_cgroup, agent_ino) if agent_cgroup else None,
            on_file=recapture_file, on_cgroup=recapture_cgroup,
            log=lambda m: log.warning("%s", m), interval=args.watch_interval)
        log.info("watching for inode changes every %ss%s", args.watch_interval,
                 " (inotify active)" if watcher.inotify else " (polling only)")

    def on_event(_cb_ctx, data, size):
        ev = events.decode_event(ctypes.string_at(data, size), ctx)
        if ev is None:
            log.warning("dropped malformed event (%d bytes)", size)
            return
        log.debug("%s tgid=%s comm=%s", ev["type"], ev["tgid"], ev["comm"])
        emit(ev)

    b["events"].open_ring_buffer(on_event)
    emit(guard_event("READY", pol.mode, protect=pol.protect, allow=pol.allow))
    log.info("ready: mode=%s; Ctrl-C to stop", pol.mode)
    try:
        while not stop:
            b.ring_buffer_poll(timeout=100)   # wakes every 100 ms to notice a signal
            if watcher:
                watcher.tick()
    finally:
        if watcher:
            watcher.close()
        # finally, not after the loop: an exception here must not leave a file claiming
        # the guard still holds a cgroup. The hooks detach when the process exits, so the
        # published state has to stop existing at the same moment.
        if args.scope_state:
            watch.clear_scope_state(args.scope_state)
    log.info("signal %d: shutting down, hooks detach on exit", stop[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
