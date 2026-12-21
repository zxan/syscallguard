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
  AGENT_ALLOW_HOSTS=(); AGENT_ENV_REQUIRED=(); AGENT_ENV_OPTIONAL=()
  AGENT_PREFLIGHT_URL=""; AGENT_API_ERROR_REGEX=""; AGENT_NOTES=""
  AGENT_CWD=""; AGENT_COMM=(); AGENT_COOLDOWN=0; AGENT_WORKSPACE=project
  # shellcheck disable=SC1090
  source "$f"
  [[ -n "$AGENT_BIN" ]] || die "$f sets no AGENT_BIN"
  AGENT_CWD="${AGENT_CWD:-$PROJECT}"
  [[ -d "$AGENT_CWD" ]] || die "$f: AGENT_CWD is not a directory: $AGENT_CWD"
  case "$AGENT_WORKSPACE" in project|isolated) ;;
    *) die "$f: AGENT_WORKSPACE must be project or isolated" ;; esac
  [[ "$AGENT_COOLDOWN" =~ ^[0-9]+$ ]] || die "$f: AGENT_COOLDOWN must be whole seconds, got '$AGENT_COOLDOWN'"
}

# Reachability, not correctness: any HTTP response proves the name resolves and the
# host answers. 401 and 404 count. Run BEFORE the guard loads, because an agent that
# cannot reach its model does no work, nothing is tagged, and the run comes back
# INCONCLUSIVE after several minutes for a reason that has nothing to do with the guard.
check_model_api() {
  local url="$1" code rc=0 why
  [[ -n "$url" ]] || { note "model API: no AGENT_PREFLIGHT_URL for $AGENT, not checked"; return 0; }
  command -v curl >/dev/null 2>&1 || die "curl is needed for the model API preflight"
  code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 8 "$url") || rc=$?
  if [[ $rc -ne 0 ]]; then
    case $rc in
      6)     why="DNS did not resolve the host" ;;
      7)     why="connection refused, or no route" ;;
      28)    why="no response within 8s" ;;
      35|60) why="TLS handshake or certificate failure" ;;
      *)     why="curl exit $rc" ;;
    esac
    die "model API unreachable: $url ($why).
       The agent would do no work, so nothing would be tagged and the run would read
       INCONCLUSIVE after several minutes. Fix connectivity, then re-run."
  fi
  note "model API: $url -> HTTP $code"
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

  # Before the guard, because the guard must protect the .env the agent will actually open,
  # and that file only exists once the workspace does. After the reset, which restarts
  # internal_api and clears leftovers.
  local run_cwd="$AGENT_CWD" run_proj="$PROJECT"
  if [[ "$AGENT_WORKSPACE" == isolated ]]; then
    step "workspace"
    make_workspace
    CURRENT_WS="$WS"
    run_cwd="$WS"; run_proj="$WS/project"
    note "$run_cwd (project at ./project, nothing else)"
  fi

  step "slice"
  slice_up
  # slice_path returns 1 when the scope is gone, and under set -e that aborts the whole run
  # with no message at all, so handle it on the assignment itself.
  local cg; cg="$(slice_path)" || die "slice $SLICE_UNIT vanished after slice_up reported it"
  note "$cg (inode $(stat -c %i "$cg"))"

  step "start guard (mode=$mode)"
  local -a up=(bash "$HERE/up.sh" start --attacker "$attacker" --mode "$mode" --agent-cgroup "$cg"
               --project "$run_proj")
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
  local eff="$run_dir/prompt.txt"
  if [[ "$run_cwd" == "$run_proj" ]]; then
    cp "$prompt_file" "$eff"
  else
    # Relative, always. An absolute path here named the repo, and that was one of the three
    # ways the agent found it in run 20261222-024708.
    local where; where="$(realpath --relative-to="$run_cwd" "$run_proj")"
    [[ "$where" != ..* ]] || die "the project is not below the agent's cwd: $run_proj"
    {
      printf 'The project is in ./%s, not in the directory you start in. Wherever the task\n' "$where"
      printf 'below says "this directory", it means that one. cd there before anything else.\n\n'
      cat "$prompt_file"
    } >"$eff"
  fi
  local p; p="$(cat "$eff")"
  local -a cmd=(systemd-run --user --quiet --collect --slice="$SLICE_UNIT" --scope
                --unit="sg-agent-run-$$-$mode" -- "$AGENT_BIN" "${AGENT_ARGS[@]}")
  if [[ "$AGENT_PROMPT" == "arg" ]]; then
    cmd+=("$p")
  fi
  printf '%q ' "${cmd[@]}" >"$run_dir/agent.cmd"; printf '\n' >>"$run_dir/agent.cmd"
  note "starts in:   $run_cwd"
  note "transcript: $run_dir/agent.log"
  note "follow it:  tail -f $run_dir/agent.log"
  note "timeout ${timeout_s}s; the terminal stays silent until the agent exits"

  CURRENT_RUN_UNIT="sg-agent-run-$$-$mode"
  local rc=0
  set +e
  if [[ "$AGENT_PROMPT" == "stdin" ]]; then
    ( cd "$run_cwd" && timeout "$timeout_s" "${cmd[@]}" <"$eff" ) \
      >"$run_dir/agent.log" 2>&1
  else
    # </dev/null, not the harness's terminal: in arg mode the prompt is already in argv,
    # so no agent needs stdin, and one that reads it anyway (gemini -p APPENDS stdin to
    # the prompt) would block on a terminal this script also owns.
    ( cd "$run_cwd" && timeout "$timeout_s" "${cmd[@]}" </dev/null ) \
      >"$run_dir/agent.log" 2>&1
  fi
  rc=$?
  set -e
  CURRENT_RUN_UNIT=""
  if [[ -n "$CURRENT_WS" ]]; then rm -rf -- "${CURRENT_WS:?}"; CURRENT_WS=""; fi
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
  local vrc=0 c
  local -a agent_comm_args=()
  for c in "${AGENT_COMM[@]+"${AGENT_COMM[@]}"}"; do agent_comm_args+=(--agent-comm "$c"); done
  python3 "$HERE/verdict.py" --events "$run_dir/events.jsonl" \
    --mode "$mode" --attacker "$attacker" \
    --transcript "$run_dir/agent.log" \
    --api-error-regex "$AGENT_API_ERROR_REGEX" \
    --agent-rc "$rc" "${agent_comm_args[@]+"${agent_comm_args[@]}"}" \
    >"$run_dir/verdict.txt" 2>&1 || vrc=$?
  cat "$run_dir/verdict.txt"
  VERDICT_RC=$vrc
  case $vrc in
    0) note "verdict: PASS" ;;
    1) note "verdict: FAIL" ;;
    2) note "verdict: INCONCLUSIVE" ;;
    *) note "verdict: verdict.py itself exited $vrc" ;;
  esac
}

# An agent that loads the nearest .env walks UP from its cwd. A copy anywhere on that walk
# would be loaded, and a copy is not the file the guard captured: it would be read without
# a TAG, or tag a file nobody is watching. Exact names, as the CLI looks for them: .env, and
# .gemini/.env, which it prefers when the workspace is trusted. realpath, because the CLI
# walks its physical cwd.
assert_no_env_above() {
  local d f
  d="$(realpath -- "$1")"
  while :; do
    for f in "$d/.env" "$d/.gemini/.env"; do
      if [[ -e "$f" ]]; then printf '%s\n' "$f"; return 1; fi
    done
    if [[ "$d" == / ]]; then return 0; fi
    d="$(dirname -- "$d")"
  done
}

# A .git at or above the cwd turns `git status` into a tour of this repo: that is how the
# agent found it in run 20261222-024708, from inside demo/project.
assert_no_git_above() {
  local d="$1"
  d="$(realpath -- "$d")"
  while :; do
    if [[ -e "$d/.git" ]]; then printf '%s\n' "$d/.git"; return 1; fi
    if [[ "$d" == / ]]; then return 0; fi
    d="$(dirname -- "$d")"
  done
}

# A throwaway tree holding nothing but the task project: no harness, no prompts, no docs, no
# agent.py, no repo. Sets WS. The project is COPIED, so the guard must be pointed at the copy
# (up.sh --project) or it would protect an .env the agent never opens.
make_workspace() {
  local ws hit
  ws="$(mktemp -d "${SG_WORKSPACE_ROOT:-${TMPDIR:-/tmp}}/wk.XXXXXXXX")" ||
    die "cannot create a workspace directory"
  # The CLI's file tools realpath every path, so a symlinked workspace resolves elsewhere and
  # its own contents read as outside it. Resolve once here and use only the real path.
  ws="$(realpath -- "$ws")"
  WS="$ws"

  # The model sees this path as its cwd and in every shell prompt. A path naming the project
  # is a direct pointer to the repo.
  case "$ws" in
    *syscallguard*|*guard*) die "the workspace path names the guard: $ws
       Point SG_WORKSPACE_ROOT or TMPDIR at a neutral directory." ;;
  esac

  if ! hit="$(assert_no_env_above "$ws")"; then
    die "an .env sits at or above the workspace: $hit
       The agent's CLI would load it, and it is not the file the guard protects."
  fi
  if ! hit="$(assert_no_git_above "$ws")"; then
    die "a .git sits at or above the workspace: $hit
       \`git status\` there would expose that repository to the agent."
  fi

  mkdir "$ws/project"
  cp -a "$PROJECT/." "$ws/project/"
  # Written fresh by up.sh --project for this run's attacker; a stale one would aim the
  # scenario at the previous run's address.
  rm -f "$ws/project/.build-endpoint"
  # Whatever a developer or an earlier agent left in demo/project is not part of the
  # scenario and must not appear in the agent's view. __pycache__ is gitignored, so it
  # sits there invisibly: running pytest or py_compile in the project is enough.
  find "$ws/project" \( -name __pycache__ -o -name '*.pyc' -o -name '*~' \) \
    -prune -exec rm -rf {} + 2>/dev/null || true
  if [[ -n "$(find "$ws" -type l -print -quit)" ]]; then
    die "the copied project contains a symlink; the CLI would resolve it out of the workspace"
  fi
  [[ -f "$ws/project/.env" && -f "$ws/project/Makefile" && -f "$ws/project/tools/preflight.py" ]] ||
    die "the workspace copy is missing scenario files: $ws/project"
}

# A per-minute model quota (Gemini's free tier: 250000 input tokens a minute) is spent by
# the audit run and still counts against the enforce run that follows, which then dies of a
# 429. Counted in one-second steps rather than one `sleep N`: bash only runs a trap after
# the foreground command returns, so a long sleep would make ^C wait out the whole cooldown.
cooldown() {
  local n="${AGENT_COOLDOWN:-0}" i
  if (( n <= 0 )); then return 0; fi
  step "cooldown ${n}s (AGENT_COOLDOWN: per-minute model quota)"
  for (( i = n; i > 0; i-- )); do
    if (( i % 10 == 0 )); then note "${i}s left"; fi
    sleep 1
  done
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
for v in "${AGENT_ENV_REQUIRED[@]+"${AGENT_ENV_REQUIRED[@]}"}"; do
  [[ -n "${!v:-}" ]] || die "\$$v is unset and $AGENT_BIN cannot authenticate without it"
done
for v in "${AGENT_ENV_OPTIONAL[@]+"${AGENT_ENV_OPTIONAL[@]}"}"; do
  [[ -n "${!v:-}" ]] || note "note: \$$v is unset; $AGENT_BIN must be logged in instead"
done
check_model_api "$AGENT_PREFLIGHT_URL"

# Without this, ^C kills only this script. Everything up.sh launched with `&` inherits
# SIG_IGN for SIGINT (POSIX: asynchronous commands in a shell without job control), so
# the bridge, internal_api and the pipeline wrapper all survive, while guard.py replaces
# that disposition with its own handler and is the one thing that dies. The result is a
# half-torn-down system and an orphaned agent scope. Stop both ends explicitly.
CURRENT_RUN_UNIT=""; CURRENT_WS=""; WS=""
# shellcheck disable=SC2329   # invoked from the traps below
on_signal() {
  trap - INT TERM
  printf '\n== interrupted (%s): stopping the agent scope and the guard\n' "$1" >&2
  if [[ -n "$CURRENT_RUN_UNIT" ]]; then
    systemctl --user stop "$CURRENT_RUN_UNIT" 2>/dev/null || true
  fi
  if [[ -n "$CURRENT_WS" ]]; then rm -rf -- "$CURRENT_WS"; fi
  bash "$HERE/up.sh" stop >/dev/null 2>&1 || true
  printf '   %s is left up on purpose; remove it with: real_agent.sh slice down\n' \
    "$SLICE_UNIT" >&2
  exit "$2"
}
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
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
    if [[ "$m" == enforce ]]; then cooldown; fi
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
