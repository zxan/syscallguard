# SyscallGuard: from fest demo to a real tool

Written 18 Dec 2026. Branch `feat/hook-c-and-10x`. Nothing here is verified in the VM yet: section 1 says how.

## 0. What this branch adds

| Change | Why it matters |
|---|---|
| **Hook C** (`socket_sendmsg`) | Closes the two honest gaps you had to keep off the judge list: UDP `sendto` and "connect first, read `.env` later". Also catches **TCP Fast Open**, whose implicit connect never reaches hook B |
| **sendto lie** handled in hook C (new `--mode sendtolie`) | A naive hook C trusts `msg_name`. But an *established* TCP socket ignores the address in `sendto`, so `sendto(fd, secret, 127.0.0.1)` on a socket preconnected to the attacker would pass as "to loopback" and leak. Hook C judges stream sockets by their real peer |
| `attack_matrix.py` | udp/preconnect now **must** be blocked via `sendmsg`; no more XFAIL. The matrix is hook C's acceptance test |
| `demo/up.sh` | One command: policy, API, guard \| bridge, wait for READY, stage commands. `--allow-host` resolves names into the allowlist so a real agent keeps its model API |
| Supply-chain scenario (`demo/project/Makefile`, `tools/preflight.py`) | The s1ngularity shape: a poisoned build step steals `.env` when the agent runs `make test`. Verified to leak with no guard (the attacker got 191 bytes while `make` printed "3 passed") |
| `demo/REAL_AGENT.md` | Claude Code (or any CLI agent) running the poisoned repo, audit vs enforce, recordable |
| `scripts/learn_allowlist.py` + events log | Learning mode: audit a session, get a proposed allowlist to review |

## 1. Verify in the VM (do this before anything else)

```bash
cd ~/syscallguard && git fetch origin && git checkout feat/hook-c-and-10x   # after you push it
bash demo/up.sh start --attacker <ATTACKER_IP> --mode audit
bash demo/up.sh status                    # expect 3 LSM programs (file_open, socket_connect, socket_sendmsg)
source /tmp/syscallguard/aliases.sh
udp; preconnect                           # audit: both go through, WOULD_BLOCK hook=sendmsg
bash demo/up.sh start --attacker <ATTACKER_IP>
udp; preconnect; sendtolie; direct; supply   # enforce: all EPERM / "Operation not permitted", attacker silent
clean                                     # untagged control still delivered
# check: ssh and the dashboard stay alive (hook C fires on every send; the fast path must hold)
bash demo/up.sh stop
sudo python3 tests/attack_matrix.py --target <ATTACKER_IP>:9999   # expect all PASS, zero XFAIL
```

If the verifier rejects hook C, paste the **last 20 lines** of `/tmp/syscallguard/guard.err`. Likely suspects, in order: `<net/sock.h>` include clashing with bcc's headers; `skc_v6_daddr` missing (`CONFIG_IPV6`); the `short` read of `sock->type`. Don't stack other changes on top until this is green.

Then flip the pitch: UDP and preconnect go back on the judge list, and the "what we block" table gains TCP Fast Open.

## 2. The 10x leaps, ranked by impact ÷ effort

### 2.1 Lead with s1ngularity (impact: huge · effort: one slide)
The problem slide currently argues from IBM averages. Replace the argument with the real incident: in Aug 2025 the Nx build system (~4M weekly downloads) shipped a postinstall `telemetry.js` that drove Claude Code, Gemini CLI and Amazon q to hunt for secrets and leaked thousands of credentials (Snyk, JFrog, SecurityWeek). Your supply-chain demo is the same shape. Judges stop asking "is this real?".

**Honest caveat it surfaces:** s1ngularity exfiltrated *to GitHub*, a destination a coding agent legitimately needs. Process tagging stops it only if GitHub is **not** on the allowlist for tagged processes. Rule of thumb to state: allowlist the agent's *model API* and internal services; never the general-purpose code hosts.

### 2.2 Agent-scoped mode: `up.sh` → `syscallguard run -- claude` (impact: huge · effort: ~1 day)
Today **every** process that reads `.env` is restricted, including the developer's own `npm run dev`. That's the adoption killer. Scope enforcement to the agent's process tree via a cgroup:

```c
BPF_CGROUP_ARRAY(agent_cg, 1);            /* guard.py puts the agent's cgroup fd at 0 */
/* in hook A, before tagging: */
if (cfg->scoped && bpf_current_task_under_cgroup(&agent_cg, 0) != 1)
    return 0;                             /* not the agent: never tagged, never restricted */
```
Launcher: `systemd-run --user --scope --unit=sg-agent -- claude`, then pass `/sys/fs/cgroup/.../sg-agent.scope` to the guard. Fork inheritance already covers its children. Verify that the helper is allowed in BPF LSM programs on 7.2 first (it is for tracing programs).

### 2.3 Single static binary with libbpf CO-RE (impact: big · effort: 2–3 days)
bcc compiles C at every start and needs `kernel-devel` to match `uname -r`. That was your #1 operational pain (the 7.x `-fms-extensions` saga). With CO-RE you compile once, ship one binary, and need **no headers on the target**. This is the difference between "runs on our VM" and "anyone can `curl | install`". Keep the four contracts; only the loader changes.

### 2.4 Learning mode: auto-generate the allowlist (impact: big · started on this branch)
Done in userspace: `up.sh` now tees every event to `/tmp/syscallguard/events.jsonl`, and `python3 scripts/learn_allowlist.py /tmp/syscallguard/events.jsonl` prints a proposed `allow` list with reverse DNS, ports and which program tried. It **proposes, never applies**: an audit session that includes an attack would "learn" the attacker too. Next: a `--merge` that diffs against `policy.toml`, and grouping IPs into the provider ranges they belong to.

### 2.5 Hostname allowlist that stays fresh (impact: medium · effort: 1 day)
`up.sh --allow-host` resolves once. CDNs rotate IPs. Next step: re-resolve on a timer and update the LPM maps live (map writes need no reload). Later: learn IPs from DNS answers the agent receives (snoop UDP 53 responses in a socket filter) so the allowlist follows what the agent actually resolves.

### 2.6 Tell the agent *why* it was blocked (impact: medium · novel · effort: 1 day)
Today a blocked agent sees `EPERM` and may retry or "work around" it. Claude Code supports hooks that run after a tool call: a tiny hook that reads the bridge's last `BLOCK` for that process tree and returns "blocked by SyscallGuard policy: exfiltration of .env to X; do not retry". The agent then explains the block to the user instead of fighting it. Nobody else in the BPF LSM space does agent-aware feedback: it's a genuine novelty point.

### 2.7 Measure the overhead (impact: medium · effort: 2 hours)
Hook C fires on **every** send on the box, so "one hash lookup" now needs a number. Benchmark: 1M `sendto()` on loopback, untagged, guard off vs on; plus `iperf3` throughput. Put the result on the feasibility slide.

### 2.8 Taint through pipes and temp files (S2)
You parked this, correctly, for judges. It's still the biggest *technical* gap (`cat .env | curl`, and s1ngularity's `/tmp/inventory.txt` staging). Do it only after 2.2–2.4; it touches the hottest paths (`file_permission`).

### 2.9 A short paper
"Kernel-enforced read-to-send policy for LLM coding agents." Evaluation: N attack scenarios (scripted modes + supply-chain + README injection) × 3 agents × {no guard, audit, enforce}, plus overhead. You already have most of the harness (`attack_matrix.py`). A workshop paper is realistic by the end of next semester and fits your research-group track.

## 3. New honest gaps (say them before a judge finds them)

- **`AF_UNIX` and fd passing:** a tagged process can hand a connected socket to an untagged one over a Unix socket (`SCM_RIGHTS`); the untagged process sends freely.
- **io_uring sends:** expected to hit `security_socket_sendmsg` via `sock_sendmsg`; *verify* with a test before claiming it.
- **Allowlisted destinations** (GitHub, package registries): tagging can't tell a legit push from exfiltration to the same host. 2.1's rule of thumb is the mitigation.
- **Hook C and DNS:** a tagged process resolving through anything other than the `127.0.0.53` stub will have its DNS blocked. Fedora uses the stub; say so in the README.

## 4. Four-week plan

| Week | Do | Done when |
|---|---|---|
| 1 | Verify hook C (section 1); benchmark (2.7); s1ngularity slide (2.1); record the real-agent video (`demo/REAL_AGENT.md`) | attack matrix all PASS; overhead number on the slide; video saved |
| 2 | Agent-scoped mode (2.2); learning mode (2.4) | `npm run dev` by the developer is untouched while the agent is restricted |
| 3 | Agent-aware denials (2.6); hostname refresh (2.5) | Claude Code explains a block instead of retrying |
| 4 | CO-RE binary (2.3) | runs on a fresh Fedora/Ubuntu VM with no `kernel-devel` |

Paper (2.9) runs in the background from week 2, using the matrix results.
