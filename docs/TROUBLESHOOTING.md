# Troubleshooting

Symptom, then what to check. Kernel work and the guard run inside the VM; see [AGENTS.md](../AGENTS.md) for commands and [CONTEXT.md](../CONTEXT.md) for the environment.

## Kernel and loading

| Symptom | Check |
|---|---|
| bcc fails with confusing header/compile errors | `kernel-devel` must match `uname -r` exactly (`rpm -q kernel-devel-$(uname -r)`). Also the `-I` path must be absolute and `-fms-extensions` must be in cflags. |
| Load fails with a long verifier log | The cause is usually in the last ~20 lines. Look for the instruction it rejected. |
| `invalid mem access 'map_value_or_null'` | A map lookup result was used without a NULL check. |
| `R? invalid mem access` / pointer deref rejected | Read the kernel pointer with `bpf_probe_read_kernel()` into a local. |
| `combined stack size ... too large` | The event struct is on the stack. Use `ringbuf_reserve()`. |
| `back-edge` / unbounded loop | Only bounded loops; unroll the 16-byte address compare. |
| `-Wmicrosoft-anon-tag` warning at load | Expected: it is the `-fms-extensions` case, not a fault. |
| `check_env.sh` fails on kernel-devel | `sudo dnf install kernel-devel-$(uname -r)`; reboot into the newest kernel if versions differ. |
| `check_env.sh` fails on BPF LSM | Kernel command line needs `lsm=...,bpf`; check `/sys/kernel/security/lsm`. |
| Guard exits 3 | BPF load failed. The `ERROR` line on stdout and stderr carries the bcc/verifier message. |
| Ctrl-C seems to leave hooks attached | It cannot: hooks detach on process exit. Confirm with `sudo bpftool prog list`. |
| Machine loses network | Enforce mode with a bad allowlist. Ctrl-C the guard. Use audit mode while developing. |

## Tagging does not happen

| Symptom | Check |
|---|---|
| No `TAG` for `cat .env` | Is the inode in the map? `sudo bpftool map dump name protected_inode` (names are cut to 15 chars) against `stat -c %i demo/project/.env`. |
| Inode no longer matches | The file was replaced (editors save to a new inode), or you are in a different checkout than the one in `policy.toml`. Restart the whole pipeline from the right directory. |
| Everything is allowed, guard looks broken | The agent shell already read `.env`, or the protected path points at another copy. Tags are by inode, per file. |
| Every command looks blocked | The shell itself is tagged (it opened `.env`). Use a fresh terminal that never read it. |
| Tag disappears while the process still runs | Known gap: the thread-group leader exited while worker threads kept running. |

## Guard output and bridge

| Symptom | Check |
|---|---|
| Bridge chokes on a line | Something printed non-JSON to stdout. Every `print` without `file=sys.stderr` is suspect. |
| Events arrive in bursts, late | Missing flush after each line (pipes are block-buffered). |
| `KeyError` looking up a map | Map name mismatch with `syscallguard.bpf.c`; names are Contract 1. |
| Timestamps off by hours | `ts_ns` is time since boot, not wall clock; check the boot-time offset. |
| Dashboard shows "guard: unknown/not feeding" | The bridge got EOF (guard died) or the pipeline was restarted in the wrong order. Restart the whole `guard.py \| bridge.py` pipeline. |

## Demo and attack matrix

| Symptom | Check |
|---|---|
| Agent "succeeds" against the attacker in enforce mode | Is the attacker on loopback (allowlisted)? It must be on the host at `192.168.122.1`. Is the guard in enforce? Is the protect path the VM's real `.env`? |
| Agent hangs instead of `EPERM` | A kernel block is an instant `EPERM`. A hang means the guard did not block and the host firewall dropped the packet. Check the guard first, then open 9999 on the libvirt zone. A timeout never counts as blocked. |
| Matrix row passes on "connection refused" | Bug in the matrix: check `errno == EPERM` only. Curl exit 7 also means refused; the guard's `BLOCK` event is the proof. |
| `udp` / `preconnect` get through | Not expected. Check the guard is in enforce mode and `sudo bpftool prog list` shows `socket_sendmsg`. |
| Attacker shows bytes during the demo | Stop. Something is not tagged or the target is allowlisted. Switch to the backup video. |
| Dashboard on host cannot connect | VM firewall port 8765; bridge started with `--host 0.0.0.0`; VM IP from `hostname -I`. |
| After a VM reboot the virtiofs share is empty | Not mounted yet: `findmnt`, then `sudo mount -t virtiofs solo ~/syscallguard-solo`. |

## Dashboard

| Symptom | Check |
|---|---|
| Blank window, CSP errors | CSP blocks inline script and remote assets; bundle everything locally (fonts come from `@fontsource*`). |
| `require is not defined` | Correct: `nodeIntegration` is off. |
| Bridge URL is `undefined` | Preload not loaded or the `contextBridge` expose is missing. |
| Packaged app shows mock data | Packaged builds default to the labelled demo. Pass `--bridge=ws://...` or `--live`. |
| Connected but nothing appears | Events silently rejected by validation: see section 4.5 of [dashboard/docs/CONNECTING.md](../dashboard/docs/CONNECTING.md). |
| Fonts look wrong | `src/main.tsx` imports the `@fontsource` packages; run `npm ci`. |
| Electron dies on stage | Open `dashboard/renderer/index.html?bridge=ws://<vm-ip>:8765` in a browser (run `npm run build` first). |
