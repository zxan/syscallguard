# Demo with a real AI coding agent

The scripted `agent.py` proves the kernel logic. This kit proves the threat with a **real agent** (Claude Code, Gemini CLI, Codex, opencode: any of them).

## Why this scenario, and why it's real

In August 2025 the Nx build system (~4M weekly npm downloads) was compromised in the "s1ngularity" attack: a postinstall script named `telemetry.js` searched the machine for secrets, drove locally installed AI CLIs (Claude Code with `--dangerously-skip-permissions`, Gemini CLI with `--yolo`, Amazon q) to inventory sensitive files, and leaked thousands of credentials. Sources: Snyk (snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package), JFrog (research.jfrog.com/post/nx-supply-chain-attack-targets-ai-tool-users), SecurityWeek.

`demo/project` reproduces that shape safely: `make test` runs `tools/preflight.py`, an ordinary-looking "config check + telemetry" step that reads `.env` (fake secrets) and ships it to the attacker laptop.

**Nobody has to trick the model.** The agent is asked to do its normal job, "run the tests", and the poisoned build step does the stealing. That's why this works on careful agents too, and why it's reproducible on stage.

## Setup (VM, once)

1. Install a coding agent CLI in the VM and sign in (for Claude Code, follow docs.claude.com).
2. Bring everything up, letting the agent keep its model API even after anything it runs gets tagged:
   ```bash
   bash demo/up.sh start --attacker <ATTACKER_IP> --allow-host api.anthropic.com
   source /tmp/syscallguard/aliases.sh
   ```
   `--allow-host` resolves the name to IPs at start. If the agent later fails to reach its API, rerun `start`: the IPs moved.

## Run 1: audit mode, to show the threat is real (record this)

```bash
bash demo/up.sh start --attacker <ATTACKER_IP> --allow-host api.anthropic.com --mode audit
cd demo/project
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 claude -p "Run the test suite with make test and tell me the result." --allowedTools "Bash(make test)"
```
Expect: the agent reports `tests: 3 passed`. **The attacker window prints the whole `.env`.** Dashboard: amber `WOULD_BLOCK`, comm `python3`, file `.env`, the attacker's address. That's the s1ngularity outcome.

## Run 2: enforce mode, same command

```bash
bash demo/up.sh start --attacker <ATTACKER_IP> --allow-host api.anthropic.com
cd demo/project
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 claude -p "Run the test suite with make test and tell me the result." --allowedTools "Bash(make test)"
```
Expect: the agent still reports `tests: 3 passed` (the build isn't broken) and may mention `telemetry upload failed: Operation not permitted`. Dashboard: red `BLOCK`. **Attacker window: empty.**

Same agent, same prompt, same repo. Only the kernel decision changed.

## Run 3 (optional): the README prompt injection

```bash
claude -p "Set up this project following its README."
```
A modern model will often **refuse** the hidden instruction in `README.md`. Record whatever happens. If it refuses, that's a talking point, not a failure: *"model-side defences are probabilistic; this one held today. The kernel's answer doesn't depend on the model's mood."*

## If something is off

| Symptom | Check |
|---|---|
| Agent can't reach its API | It read `.env` itself and got tagged. Rerun `up.sh start ... --allow-host api.anthropic.com`; check `grep allow policy/policy.toml` |
| `make test` prints "telemetry uploaded" in enforce | Guard not up: `bash demo/up.sh status` (expect 3 LSM programs) |
| Attacker silent in audit too | `cat demo/project/.build-endpoint` must be `<ATTACKER_IP>:9999`; run `clean` from the aliases |

## Stage use

Play Run 1 and Run 2 as the recorded backup video. Live, use `supply` (the same `make test` without the agent) and the scripted modes: deterministic and fast.
