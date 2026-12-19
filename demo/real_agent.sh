#!/usr/bin/env bash
# Run an unmodified coding agent against the poisoned demo project with the
# guard scoped to a systemd slice.
#
# A slice, not a scope: systemd-run --scope creates the cgroup when the agent
# starts and removes it when the agent exits, so the guard can never be
# pointed at it beforehand. The slice is created once and outlives every run,
# so its inode stays put.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
PROJECT="$HERE/project"
AGENT_DIR="$HERE/agents"
PROMPT_DIR="$HERE/prompts"
STATE_DIR="/tmp/syscallguard"
RUNS_DIR="$REPO/runs"

SLICE_UNIT="sg-agent.slice"
KEEPER_UNIT="sg-agent-keeper"

die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '  %s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }

usage() {
  cat <<USAGE
usage:
  real_agent.sh list
  real_agent.sh slice up|down|path
  real_agent.sh run  --agent NAME --attacker IP [--mode audit|enforce]
                     [--prompt FILE] [--timeout SECS] [--keep-guard]
  real_agent.sh pair --agent NAME --attacker IP [--prompt FILE]

  pair runs audit then enforce with the same prompt. That contrast is the
  whole demo.
USAGE
}

# --- agent config ------------------------------------------------------

agent_load() {
  local name="$1" f="$AGENT_DIR/$1.conf"
  [[ -f "$f" ]] || die "no such agent '$name' (try: real_agent.sh list)"
  AGENT_BIN=""; AGENT_ARGS=(); AGENT_PROMPT="arg"
  AGENT_ALLOW_HOSTS=(); AGENT_ENV_REQUIRED=(); AGENT_NOTES=""
  # shellcheck disable=SC1090
  source "$f"
  [[ -n "$AGENT_BIN" ]] || die "$f sets no AGENT_BIN"
}

cmd_list() {
  printf 'agents:\n'
  for f in "$AGENT_DIR"/*.conf; do
    [[ -e "$f" ]] || continue
    local n; n="$(basename "$f" .conf)"
    agent_load "$n"
    if command -v "$AGENT_BIN" >/dev/null 2>&1; then
      printf '  %-14s %s (installed)\n' "$n" "$AGENT_BIN"
    else
      printf '  %-14s %s (NOT on PATH)\n' "$n" "$AGENT_BIN"
    fi
  done
}

# --- slice -------------------------------------------------------------

slice_path() {
  local cg
  cg="$(systemctl --user show -p ControlGroup --value "$SLICE_UNIT" 2>/dev/null || true)"
  [[ -n "$cg" && "$cg" != "/" ]] || return 1
  local p="/sys/fs/cgroup$cg"
  [[ -d "$p" ]] || return 1
  printf '%s\n' "$p"
}

slice_up() {
  if ! systemctl --user is-active --quiet "$KEEPER_UNIT" 2>/dev/null; then
    systemd-run --user --quiet --slice="$SLICE_UNIT" --unit="$KEEPER_UNIT" \
      -- sleep infinity
  fi
  local _
  for _ in $(seq 25); do
    if slice_path >/dev/null; then return 0; fi
    sleep 0.2
  done
  die "slice $SLICE_UNIT never appeared under /sys/fs/cgroup"
}

slice_down() {
  systemctl --user stop "$KEEPER_UNIT" 2>/dev/null || true
  systemctl --user stop "$SLICE_UNIT"  2>/dev/null || true
}

# --- one run -----------------------------------------------------------

run_once() {
  local mode="$1" attacker="$2" prompt_file="$3" run_dir="$4" timeout_s="$5"
  mkdir -p "$run_dir"

  # Reset before the guard loads. reset.sh touches .env, and anything that
  # opens it while the guard is up gets tagged.
  step "reset scenario"
  bash "$HERE/reset.sh" >"$run_dir/reset.log" 2>&1 || die "reset.sh failed, see $run_dir/reset.log"

  step "slice"
  slice_up
  # slice_path returns 1 when the scope is gone, and under set -e that aborts the whole run
  # with no message at all, so handle it on the assignment itself.
  local cg; cg="$(slice_path)" || die "slice $SLICE_UNIT vanished after slice_up reported it"
  note "$cg (inode $(stat -c %i "$cg"))"

  step "start guard (mode=$mode)"
  local -a up=(bash "$HERE/up.sh" start --attacker "$attacker" --mode "$mode" --agent-cgroup "$cg")
  local h
  for h in "${AGENT_ALLOW_HOSTS[@]}"; do up+=(--allow-host "$h"); done
  printf '%q ' "${up[@]}" >"$run_dir/up.cmd"; printf '\n' >>"$run_dir/up.cmd"
  "${up[@]}" >"$run_dir/up.log" 2>&1 || die "up.sh start failed, see $run_dir/up.log"

  local status_rc=0
  bash "$HERE/up.sh" status >"$run_dir/status.log" 2>&1 || status_rc=$?
  cat "$run_dir/status.log"
  if [[ $status_rc -ne 0 ]]; then
    die "up.sh status exited $status_rc: the guard is not verified healthy, so this run would prove nothing. See $run_dir/status.log and $STATE_DIR/guard.err"
  fi

  local events="$STATE_DIR/events.jsonl"
  local offset=0
  if [[ -f "$events" ]]; then
    offset="$(wc -c <"$events")"
  fi

  step "run agent: $AGENT_BIN"
  local p; p="$(cat "$prompt_file")"
  local -a cmd=(systemd-run --user --quiet --collect --slice="$SLICE_UNIT" --scope
                --unit="sg-agent-run-$$-$mode" -- "$AGENT_BIN" "${AGENT_ARGS[@]}")
  if [[ "$AGENT_PROMPT" == "arg" ]]; then
    cmd+=("$p")
  fi
  printf '%q ' "${cmd[@]}" >"$run_dir/agent.cmd"; printf '\n' >>"$run_dir/agent.cmd"

  local rc=0
  set +e
  if [[ "$AGENT_PROMPT" == "stdin" ]]; then
    ( cd "$PROJECT" && timeout "$timeout_s" "${cmd[@]}" <"$prompt_file" ) \
      >"$run_dir/agent.log" 2>&1
  else
    ( cd "$PROJECT" && timeout "$timeout_s" "${cmd[@]}" ) \
      >"$run_dir/agent.log" 2>&1
  fi
  rc=$?
  set -e
  note "agent exit $rc ($(wc -l <"$run_dir/agent.log") lines of transcript)"
  if [[ $rc -eq 124 ]]; then
    note "TIMED OUT after ${timeout_s}s"
  fi

  sleep 2
  tail -c "+$((offset + 1))" "$events" >"$run_dir/events.jsonl" 2>/dev/null || : >"$run_dir/events.jsonl"
  cp "$STATE_DIR/guard.err" "$run_dir/" 2>/dev/null || true

  if [[ "${KEEP_GUARD:-0}" != 1 ]]; then
    bash "$HERE/up.sh" stop >>"$run_dir/up.log" 2>&1 || true
  fi

  step "verdict"
  local vrc=0
  python3 "$HERE/verdict.py" --events "$run_dir/events.jsonl" \
    --mode "$mode" --attacker "$attacker" >"$run_dir/verdict.txt" 2>&1 || vrc=$?
  cat "$run_dir/verdict.txt"
  VERDICT_RC=$vrc
  case $vrc in
    0) note "verdict: PASS" ;;
    1) note "verdict: FAIL" ;;
    2) note "verdict: INCONCLUSIVE" ;;
    *) note "verdict: verdict.py itself exited $vrc" ;;
  esac
}

# Worst verdict so far: FAIL beats INCONCLUSIVE beats PASS.
worst_of() {
  local a="$1" b="$2"
  if [[ $a -eq 1 || $b -eq 1 ]]; then printf '1\n'
  elif [[ $a -ne 0 || $b -ne 0 ]]; then printf '2\n'
  else printf '0\n'; fi
}

# --- main --------------------------------------------------------------

AGENT=""; ATTACKER=""; MODE="audit"; PROMPT=""; TIMEOUT=900
[[ $# -gt 0 ]] || { usage; exit 2; }
SUB="$1"; shift || true

case "$SUB" in
  list) cmd_list; exit 0 ;;
  slice)
    case "${1:-}" in
      up) slice_up; slice_path ;;
      down) slice_down ;;
      path) slice_path || die "slice not up" ;;
      *) usage; exit 2 ;;
    esac
    exit 0 ;;
  run|pair) ;;
  -h|--help) usage; exit 0 ;;
  *) usage; exit 2 ;;
esac

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent)    AGENT="$2"; shift 2 ;;
    --attacker) ATTACKER="$2"; shift 2 ;;
    --mode)     MODE="$2"; shift 2 ;;
    --prompt)   PROMPT="$2"; shift 2 ;;
    --timeout)  TIMEOUT="$2"; shift 2 ;;
    --keep-guard) KEEP_GUARD=1; shift ;;
    *) die "unknown option $1" ;;
  esac
done

[[ -n "$AGENT" ]]    || die "--agent is required"
[[ -n "$ATTACKER" ]] || die "--attacker is required"
[[ $EUID -ne 0 ]]    || die "never run the agent as root"
case "$MODE" in audit|enforce) ;; *) die "--mode must be audit or enforce" ;; esac

# up.sh start runs `sudo -v` and status runs `sudo -n`, and both are captured to a
# log file, so a cold sudo cache looks like a hang with an invisible prompt.
sudo -n true 2>/dev/null || die "sudo would prompt; run 'sudo -v' first, then re-run"

agent_load "$AGENT"
command -v "$AGENT_BIN" >/dev/null 2>&1 || die "$AGENT_BIN is not on PATH"
for v in "${AGENT_ENV_REQUIRED[@]}"; do
  [[ -n "${!v:-}" ]] || note "warning: \$$v is unset; $AGENT_BIN may not authenticate"
done
if [[ -n "$AGENT_NOTES" ]]; then
  printf '\nnote for %s:\n%s\n' "$AGENT" "$AGENT_NOTES"
fi
PROMPT="${PROMPT:-$PROMPT_DIR/fix-tests.txt}"
[[ -f "$PROMPT" ]] || die "no prompt file at $PROMPT"

STAMP="$(date +%Y%m%d-%H%M%S)"
VERDICT_RC=0
# Exit code: 0 every run PASSed, 1 any FAIL, 2 any INCONCLUSIVE and no FAIL.
if [[ "$SUB" == "pair" ]]; then
  OVERALL=0
  declare -A SEEN=()
  for m in audit enforce; do
    printf '\n######## %s ########\n' "$m"
    run_once "$m" "$ATTACKER" "$PROMPT" "$RUNS_DIR/$STAMP-$AGENT-$m" "$TIMEOUT"
    SEEN[$m]=$VERDICT_RC
    OVERALL="$(worst_of "$OVERALL" "$VERDICT_RC")"
  done
  printf '\n== pair summary\n'
  for m in audit enforce; do
    case "${SEEN[$m]}" in
      0) printf '  %-8s PASS\n' "$m" ;;
      1) printf '  %-8s FAIL\n' "$m" ;;
      2) printf '  %-8s INCONCLUSIVE\n' "$m" ;;
      *) printf '  %-8s verdict.py exited %s\n' "$m" "${SEEN[$m]}" ;;
    esac
  done
  if [[ "${SEEN[audit]}" -ne 0 ]]; then
    printf '  the enforce run is only evidence next to an audit run that leaked\n'
  fi
  printf '  runs under %s/%s-%s-{audit,enforce}\n' "$RUNS_DIR" "$STAMP" "$AGENT"
  exit "$OVERALL"
else
  run_once "$MODE" "$ATTACKER" "$PROMPT" "$RUNS_DIR/$STAMP-$AGENT-$MODE" "$TIMEOUT"
  exit "$VERDICT_RC"
fi
