# CONTEXT.md: project history, current state, roadmap

Hand this file (plus `AGENTS.md` and `ARCHITECTURE.md`) to any agent or developer who is new to the project. It is the one place that says where things stand. Keep it current: update it in the same commit as the change that makes it wrong.

Last reviewed: 2026-12-06 (repo cleanup). Facts below come from the repo, its git history and the original design docs (now only in git history, see section 2). Anything not recorded there is marked **unrecorded**; do not assume it.

## 1. What this is

SyscallGuard is a Linux kernel-level data-exfiltration guard. eBPF LSM hooks tag any process that opens a protected file (e.g. `.env`). A tagged process, and every child it forks, may only connect or send to allowlisted CIDRs; anything else is refused with `EPERM` inside the kernel. A live Electron dashboard shows tags, allows and blocks.

It was built for INNOTECH26 (KIET tech fest), Category 08: CyberShield, by a five-person team. The motivating threat is prompt injection: a poisoned README makes an AI coding agent read `.env` and POST it to an attacker.

Rule: *a process that read a protected file may only connect to destinations on the allowlist; everything else is blocked in the kernel.* Deliberately not "no network at all".

Full rules, commands and known gaps: [AGENTS.md](AGENTS.md). Interfaces and design decisions: [ARCHITECTURE.md](ARCHITECTURE.md).

## 2. History

| Date (2026) | What happened |
|---|---|
| 18 Oct | Repo bootstrapped from the design brief; four contracts written; work split into tracks K (kernel), G (guard runtime and bridge), D (demo), U (dashboard), P (presentation). |
| 18 Oct | Contract clarifications: `TAG_INHERIT` does not assert a process name (hook D runs at fork, before `exec`); hook C never emits `ALLOW`; native IPv6 dropped from the demo; exit codes 0/2/3; `GUARD_STATE` bridge message added (no reconnect case). |
| 19 Oct | M0 passed in the VM (Fedora, kernel 7.2.10-200.fc44). Hook A (file_open tagging) and all six maps written; M1 passed. Hooks D, E (fork inherit, exit cleanup) written. |
| 19-20 Oct | Hook B (`socket_connect` + `check_dest`) written. Policy loader and validation, event decoder, bridge, `guard.py` implemented on `main` and, separately, on the `solo` branch (see section 4). |
| 20 Oct | Dashboard rebuilt as React 18 + Vite + TypeScript + Tailwind inside Electron (originally planned as plain HTML/JS). Mock bridge, mock rehearsal video, branding and Linux packaging added. Full stage run passed in the real topology on `solo`: internal-API POST allowed, direct and curl exfil blocked, attacker silent. |
| 21 Oct | M7 freeze on `solo`: three consecutive cold runs passed, VM snapshot `m7-freeze` taken and restore verified, backup video recorded. |
| 22 Oct | `fix/demo-ready` merged into `main`: `guard.py` loader, demo kit fixes, `-fms-extensions` contract change, demo runbook. `attack_matrix.py` gained `--target` and an untagged control. |
| 23 Oct | Demo-day runsheet written. Last commit before this cleanup. |
| 22-24 Oct | Department round. **Outcome unrecorded in the repo.** |
| 6 Dec | Repo cleanup: per-person docs, the PRD, the design brief and the shared change log removed (recoverable from git); stale merged branches deleted; this file written. No code behaviour changed. |

The original per-person files (milestones, work logs, prompts), `docs/PRD.md`, `docs/PROJECT_BRIEF.md` (the full original design brief) and `docs/shared.md` (the cross-track change log) are recoverable from git: `git show b57f8bc:<path>`, for example `git show b57f8bc:guard/docs/azaan.md`.

## 3. Current state

Verified 7 Dec: `python3 -m unittest tests/test_policy.py tests/test_events.py tests/test_bridge.py` runs 48 tests, all pass. Nothing privileged was run in this cleanup; VM-side status below is from the recorded work logs.

| Component | Path | State |
|---|---|---|
| Kernel hooks | `guard/bpf/` | Hooks **A** (file_open tag), **B** (socket_connect + `check_dest`), **D** (fork inherit), **E** (exit untag) implemented and VM-verified. **Hook C (`socket_sendmsg`) does not exist.** `main` and `solo` have identical BPF code. |
| Guard loader | `guard/guard.py`, `policy.py`, `events.py` | Implemented per Contracts 2-3. The `solo` copy was verified in the VM (READY, TAG, UNTAG, exit codes 0/2, hooks detach on exit). The `main` copy was reported as run end-to-end in the VM on 22 Oct, without a detailed record. Two independent implementations exist. |
| Bridge | `bridge/bridge.py` | Implemented per Contract 4 (SNAPSHOT, GUARD_STATE, `--fake`). Verified against the real guard in the VM on `solo`. `tests/test_bridge.py` (ported from `solo`, 9 tests) covers `main`'s bridge state, snapshot, `GUARD_STATE` and `--fake` story. |
| Dashboard | `dashboard/` | Full Electron + React app. Verified against the mock bridge and the embedded demo feed (browser and desktop checks, recorded evidence in `dashboard/artifacts/`). Verification against the **real** bridge on `main` is unrecorded. |
| Demo kit | `demo/` | `agent.py` (modes direct, curl, udp, b64, preconnect, ipv6), `internal_api.py`, `attacker.py`, `reset.sh`, fake `.env`. Baseline (no guard: everything succeeds) and guarded runs verified on `solo`. |
| Attack matrix | `tests/attack_matrix.py` | Written, supports `--target`, untagged control, XFAIL for udp/preconnect. A passing run is **unrecorded**. |
| Presentation | `docs/presentation/` | Runbook, demo-day runsheet, judge Q&A. Talk track was never written (empty stub removed). |

### Milestones

| ID | Done when | Status |
|---|---|---|
| M0 Env | `scripts/check_env.sh` all PASS; `lsm_smoke_test.py` exits 0 | **Passed** 19 Oct |
| M1 Tagging | Guard prints `READY`; `cat .env` gives `TAG`; map shows the entry | **Passed** 19 Oct |
| M2 Inheritance and cleanup | Child of a tagged process gets `TAG_INHERIT` (parent_tgid set); both `UNTAG` on exit | **Observed** in the curl run (`TAG_INHERIT` then `BLOCK`, then `UNTAG`); the exact acceptance one-liner is unrecorded |
| M3 Connect enforcement | Enforce: tagged direct exfil gets `EPERM` + `BLOCK`, API POST `ALLOW`ed, untagged connect succeeds; audit gives `WOULD_BLOCK` | **Passed** 20 Oct (VM, real topology) |
| M4 Sendmsg | `udp` and `preconnect` blocked with `BLOCK hook=sendmsg` | **Not done**: hook C missing |
| M5 Live dashboard | `SNAPSHOT` on connect; `BLOCK` turns banner red within 1 s; restart recovers state | **Passed** on `solo`'s static dashboard (21 Oct); Electron + real bridge on `main` unrecorded |
| M6 Attack matrix | `sudo python3 tests/attack_matrix.py --target 192.168.122.1:9999` passes all Blocked rows and controls | **Unrecorded** |
| M7 Freeze | Snapshot, backup video, runbook, 3 cold runs | **Done** 21 Oct on `solo` |
| S1 Stretch | `socket_create` denies `AF_PACKET`/`SOCK_RAW` for tagged processes | Not started (dashboard has mock-only payloads) |
| S2 Stretch | `file_permission` hook: pipe/file taint propagation, so `cat .env \| curl ...` is blocked | Not started (dashboard has mock-only payloads) |

## 4. Two lines of implementation: `main` and `solo`

This is the most important thing to understand before merging or branching.

- **`main`** is the integrated "team build": kernel + `guard.py`/`policy.py`/`events.py`/`bridge.py` written per person, the Electron dashboard, demo kit, runbook.
- **`solo`** (22 commits not on `main`, 32 behind) is a fallback build made on 19-21 Oct, checked out as a git worktree at `~/projects/syscallguard-solo`. It carries its own versions of `guard.py`, `policy.py`, `events.py`, `bridge.py`, a plain static Vite dashboard (no Electron), policy test fixtures, a run sheet and notes. **The M7 freeze (snapshot, cold runs, backup video) was done on `solo`.**
- `guard/bpf/` is byte-identical on both. The Python files differ substantially: same contracts, different code.
- The merged branches `fix/demo-ready`, `track/guard` and `track/kernel` were deleted locally and on `origin` on 6 Dec; `main` and `solo` are the only branches.

**Brought over to `main` on 7 Dec (`main`'s own files left as they were):** `tests/test_bridge.py` (rewritten against `main`'s `Bridge` class), `docs/solo-notes.md`, `docs/presentation/solo-runsheet.md`, `demo/solo-policy.toml`. **Not brought over:** `solo`'s `guard.py`/`policy.py`/`events.py`/`bridge.py` and their tests (`tests/test_events.py`, `tests/test_policy.py`, `tests/fixtures/policy/`), which target the other implementation; and its static dashboard sources (`dashboard/src/banner.ts`, `banner.test.ts`, `env.d.ts`, `style.css`), which belong to a different build and would clash with `main`'s dashboard.

Decision still open (section 7): which Python implementation is canonical. `main` is the original and stays the reference. Do not merge `solo` wholesale: the files conflict.

## 5. Environment

- Host: Fedora laptop, repo at `~/projects/syscallguard`. Runs the dashboard and `demo/attacker.py` (port 9999). Attacker must be on the host: loopback is allowlisted, so an attacker on localhost is never blocked.
- VM: libvirt domain `fed`, Fedora, kernel 7.2.10-200.fc44 (the recorded runs were done on this kernel; updating it is untested), BPF LSM active, user `inno`. Reachable from the host at the address in `hostname -I` (recorded as `192.168.122.174`). From the VM the host is `192.168.122.1`.
- VM repo locations: `~/syscallguard` (clone of this repo, used for `main`), `~/syscallguard-solo` (virtiofs mount of the host `solo` worktree; edits happen on the host).
- Snapshot `m7-freeze` (libvirt) is the known-good state: `virsh -c qemu:///system snapshot-revert fed m7-freeze`.
- Policy: copy `policy/policy.example.toml` to `policy/policy.toml` (gitignored) and point `protect` at the VM's real `demo/project/.env`. Tests that run the guard must run from the checkout whose `.env` inode is protected, or nothing gets tagged.
- Firewall: host `sudo firewall-cmd --zone=libvirt --add-port=9999/tcp --add-port=9999/udp`; VM `sudo firewall-cmd --add-port=8765/tcp`.

Step-by-step demo procedures: [docs/presentation/demo-runbook.md](docs/presentation/demo-runbook.md) and [docs/presentation/demo-day.md](docs/presentation/demo-day.md). Failures: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## 6. Contract history and decisions

Condensed from the original change log (`git show b57f8bc:docs/shared.md`). Append new entries here, newest last.

- 18 Oct: Contracts 1-4 fixed. `TAG_INHERIT` name not asserted. Hook C never emits `ALLOW` (only hook B does). Missing `mode` means `audit`; `protect` must be non-empty; `allow` may be empty; unknown policy keys rejected. `comm` is `null` on `READY`/`ERROR`. Guard exit codes: 0 clean, 2 bad policy, 3 BPF load failure (an `ERROR` event goes to stdout first). Bridge `--host` defaults to `127.0.0.1`; a malformed stdin line is skipped; a repeat `TAG` keeps the original `since`; `SNAPSHOT.mode` is `null` before `READY`.
- 18 Oct: `GUARD_STATE` bridge message. The bridge sends `connected:false` on stdin EOF and stays there; there is no reconnect, so restarting the guard means restarting the whole pipeline. `SNAPSHOT` carries `guard_connected`. The dashboard shows two indicators: bridge reachable, guard feeding.
- 18 Oct: Native IPv6 dropped from the demo (no v6 route on the VM). IPv4-mapped IPv6 stays and is tested. Curl exfil detects failure by exit code 7, which also means "refused", so the guard's `BLOCK` event is the real proof.
- 18 Oct: Editor/inode gap documented as a known gap (guard reads the protected inode once).
- 20 Oct: Contract 2 edge cases: missing `allow` is empty; missing `protect` rejected; non-string `allow` entries rejected (an int `5` would otherwise become `0.0.0.5/32`).
- 20 Oct: Dashboard design change: Electron + React/Vite/TypeScript with a build step; built bundle is committed in `dashboard/renderer/` and also opens in a plain browser with `?bridge=ws://<vm-ip>:8765` (stage fallback).
- 20-22 Oct: BPF load needs `-fms-extensions` in bcc cflags on kernel 7.x headers (anonymous tagged structs in `linux/fs.h`). Now in ARCHITECTURE.md.
- 22 Oct: Hook B emits the `ALLOW` on connect, so M3 never needed hook C. `udp` and `preconnect` are not blocked until hook C and are off the judge list.
- The mock-only S1/S2 payloads in the dashboard and `dashboard/mock_bridge.py` (`raw socket`, `TAINT`, `lineage`) are proposals, not contracts. Their original documents were never committed.

## 7. Roadmap and open questions

Planned, in a sensible order. Nothing here is started; priorities are the owner's to change.

1. **Hook C (`socket_sendmsg`), milestone M4.** Spec is the hook table in ARCHITECTURE.md. `bcc` auto-attaches it on load, but add its probe to `REQUIRED_PROBES` in `guard.py` (the fail-closed check ported from `solo` on 7 Dec; without the entry a missing hook C would not be noticed). Then remove the "NOT BLOCKED" caveats (README, AGENTS.md, runbook, judge list) and the XFAIL handling in `attack_matrix.py`.
2. **Reconcile `main` and `solo`.** `main` stays the reference line. Optionally review `solo`'s `guard.py`/`policy.py`/`events.py` and its extra tests (e.g. `tests/fixtures/policy/`) for fixes worth porting, then retire `solo`.
3. **Close the verification gaps:** run `tests/attack_matrix.py` in the VM and record the result; run the Electron dashboard against the real bridge on `main`; run `dashboard` `npm test` (not run in this cleanup).
4. **Fix the inode-lapse gap:** protection silently ends if `.env` is replaced by rename. Re-resolve protected paths or watch for replacement.
5. **S1:** `socket_create` denies `AF_PACKET`/`SOCK_RAW` for tagged processes.
6. **S2:** `file_permission` hook that taints pipes/files written by tagged processes and tags their readers, closing the sibling-pipeline gap.
7. **Housekeeping:** `dashboard/artifacts/` (6 MB of recorded screenshots, MP4 and JSON evidence) and the committed `dashboard/renderer/` build output are tracked on purpose today; decide whether to keep them. Write the talk track if the project is presented again.

Open questions:

- Which implementation is canonical, `main` or `solo`? (section 4)
- Should a valid CLI `--mode` override accept a policy file whose own `mode` value is invalid? Current behaviour: the file is validated first, so it is rejected. Changing it needs a `contract:` commit.
- Is the VM's static IP really fixed? `solo-notes` say it was set static; `demo-day.md` says to check every boot.
- Outcome of the department round, and whether the project continues beyond it: unrecorded.

## 8. How this documentation is organised

| File | Purpose | Changes |
|---|---|---|
| `README.md` | What it is, quick start | rarely |
| `AGENTS.md` | Rules, commands, safety, scope | rarely |
| `ARCHITECTURE.md` | Contracts, hooks, design decisions | only via `contract:` commits |
| `CONTEXT.md` | History, state, roadmap (this file) | every milestone or decision |
| `docs/TROUBLESHOOTING.md` | Failure symptoms and fixes | when you learn a new one |
| `docs/solo-notes.md`, `docs/presentation/solo-runsheet.md` | Log and run sheet from the `solo` build (VM lessons, M7 record) | frozen |
| `docs/presentation/` | Demo runbook, runsheet, judge Q&A | when the demo changes |
| `dashboard/README.md`, `dashboard/docs/` | Dashboard run, connect, design rules | with the dashboard |

The per-person ownership model (tracks, person files, shared log) from the hackathon was removed. There is no `CLAUDE.md`; `AGENTS.md` is the single agent entry point.
