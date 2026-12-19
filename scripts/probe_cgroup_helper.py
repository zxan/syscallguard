#!/usr/bin/env python3
"""probe_cgroup_helper.py: does bpf_current_task_under_cgroup load in a BPF LSM program?

Run as root inside the VM:  sudo python3 scripts/probe_cgroup_helper.py

Scoped mode (guard.py --agent-cgroup) calls the helper from hook A. bcc rewrites
it and clang compiles it, but only a privileged load proves the verifier allows
it for BPF_PROG_TYPE_LSM. This answers that and nothing else: it loads two tiny
programs of its own, touches no map the guard uses, and never loads the guard.

A control program with the same cgroup array but no helper call is loaded first.
If the control fails the environment is at fault, not the helper, and the answer
is "unknown" rather than "no".

Exit 0 if the helper is accepted, 1 if it is rejected or the probe could not run.
Both programs detach when this process exits.
"""
import os
import sys
import tempfile

HINT = "hint: check lsm list contains bpf; check kernel-devel matches uname -r"

# Same shape in both, so the only difference is the helper call itself.
CONTROL = r"""
BPF_CGROUP_ARRAY(probe_cg, 1);

LSM_PROBE(file_open, struct file *file)
{
    return 0;
}
"""

PROBE = r"""
BPF_CGROUP_ARRAY(probe_cg, 1);

LSM_PROBE(file_open, struct file *file)
{
    if (probe_cg.check_current_task(0) == 0)
        return 0;
    return 0;
}
"""


def load(source):
    """Load `source`, returning (bpf_or_None, combined stderr).

    bcc's compiler and the kernel's verifier both write to fd 2 directly, so the
    log is captured at the file-descriptor level rather than through sys.stderr.
    """
    from bcc import BPF

    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as cap:
        saved = os.dup(2)
        sys.stderr.flush()
        os.dup2(cap.fileno(), 2)
        try:
            bpf = BPF(text=source)
        except Exception as exc:                      # noqa: BLE001 - reported, not handled
            bpf = None
            failure = str(exc)
        else:
            failure = None
        finally:
            sys.stderr.flush()
            os.dup2(saved, 2)
            os.close(saved)
            cap.seek(0)
            log = cap.read()

    if failure:
        log = f"{log}\n{failure}".strip()
    return bpf, log


def current_cgroup():
    """The cgroup v2 directory of this process, or None."""
    try:
        with open("/proc/self/cgroup", encoding="utf-8") as fh:
            for line in fh:
                parts = line.strip().split(":", 2)
                if len(parts) == 3 and parts[0] == "0":
                    path = "/sys/fs/cgroup" + parts[2]
                    return path if os.path.isdir(path) else None
    except OSError:
        return None
    return None


def main():
    if os.geteuid() != 0:
        print("must run as root: sudo python3 scripts/probe_cgroup_helper.py", file=sys.stderr)
        return 1

    print(f"kernel: {os.uname().release}")

    control, log = load(CONTROL)
    if control is None:
        print("\nUNKNOWN: the control program did not load, so this says nothing about "
              "the helper.\nThe cgroup array and the LSM hook alone were enough to fail.")
        print(HINT, file=sys.stderr)
        print("\n--- control load output ---", file=sys.stderr)
        print(log, file=sys.stderr)
        return 1
    print("control (cgroup array + LSM hook, no helper call): loaded")
    del control

    probe, log = load(PROBE)
    if probe is None:
        print("\nNO: bpf_current_task_under_cgroup is REJECTED in a BPF LSM program on "
              f"{os.uname().release}.")
        print("Scoped mode cannot work as written. The fallback is "
              "bpf_get_current_cgroup_id()\ncompared against a value in config: one exact "
              "cgroup instead of a subtree.")
        print("\n--- verifier / load log ---", file=sys.stderr)
        print(log or "(no output captured)", file=sys.stderr)
        return 1

    print("probe   (same, plus check_current_task(0)):        loaded")

    # Secondary, non-fatal: guard.py also needs bcc to accept a cgroup path for
    # slot 0. A verdict above does not depend on this.
    cgroup = current_cgroup()
    if cgroup is None:
        print("note: could not find this process's cgroup v2 directory; "
              "slot 0 not exercised")
    else:
        try:
            probe["probe_cg"][0] = cgroup
        except Exception as exc:                      # noqa: BLE001 - reported, not handled
            print(f"note: filling slot 0 from a path FAILED: {exc}")
            print(f"      guard.py fills the map the same way, so check this: {cgroup}")
        else:
            print(f"slot 0 accepted a cgroup path: {cgroup}")

    print(f"\nYES: bpf_current_task_under_cgroup is accepted in a BPF LSM program on "
          f"{os.uname().release}.")
    print("Scoped mode's hook A gate can load. Whether it tags the right processes is a "
          "separate\nquestion: run the checks in docs/ROADMAP_10X.md section 2.2.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
