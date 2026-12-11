#!/bin/bash
# Redeploy Spot64Bot on its host, then verify what is running.
#
#   sudo bash bot/redeploy.sh           deploy the current spot64-chess/.github main
#   sudo bash bot/redeploy.sh <sha>     deploy a full commit SHA that is already on main
#   sudo bash bot/redeploy.sh --force   restart even when that commit is already deployed
#   bash bot/redeploy.sh --check        report deployed vs main and service health; change nothing
#
# Paths and service labels follow the go-live layout in bot/README.md. Running reviews
# are put back in the queue when serve restarts, so a redeploy does not lose them.
# The whole script runs from main() at the end: bash reads it completely first, so the
# checkout below can replace this file while it runs.
set -euo pipefail

ROOT=/opt/spot64bot
CHECKOUT=$ROOT/checkout
PY=$ROOT/runtime/bin/python
SERVICES=(proxy serve)
PORTS=(8766 8765)

say() { printf '%s\n' "$*"; }
die() {
  printf 'redeploy: %s\n' "$*" >&2
  exit 1
}

git_ro() { git -c safe.directory="$CHECKOUT" -C "$CHECKOUT" "$@"; }

# The PID launchd runs for a service; empty when it is not running.
service_pid() {
  launchctl print "system/org.spot64.bot.$1" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'
}

# Seconds the service's launchd process has been running; empty when it is not running.
running_seconds() {
  local pid
  pid=$(service_pid "$1")
  [[ -n $pid ]] || return 0
  # etime is [[dd-]hh:]mm:ss.
  ps -o etime= -p "$pid" | awk '
    { n = split($1, part, /[-:]/); s = part[n] + 60 * part[n - 1]
      if (n >= 3) s += 3600 * part[n - 2]
      if (n == 4) s += 86400 * part[1]
      print s }'
}

webhook_status() {
  curl -sS -o /dev/null -w '%{http_code}' --max-time 5 -X POST \
    -H 'Content-Type: application/json' --data '{}' http://127.0.0.1:8765/webhook/github || true
}

health() {
  local ok=0 index seconds code
  for index in "${!SERVICES[@]}"; do
    seconds=$(running_seconds "${SERVICES[index]}")
    if [[ -z $seconds ]]; then
      say "  ${SERVICES[index]}: not running"
      ok=1
    elif ! nc -z 127.0.0.1 "${PORTS[index]}" 2>/dev/null; then
      say "  ${SERVICES[index]}: running ${seconds}s, port ${PORTS[index]} closed"
      ok=1
    else
      say "  ${SERVICES[index]}: running ${seconds}s, port ${PORTS[index]} open"
    fi
  done
  code=$(webhook_status)
  # An unsigned delivery must be refused: 401 means serve answers and checks signatures.
  if [[ $code == 401 ]]; then say "  webhook: 401 for an unsigned delivery (expected)"; else
    say "  webhook: $code for an unsigned delivery (expected 401)"
    ok=1
  fi
  return "$ok"
}

check() {
  local deployed latest
  deployed=$(git_ro rev-parse HEAD)
  # The same remote the deploy fetches from, so both modes agree about main.
  latest=$(git_ro ls-remote origin refs/heads/main | cut -f1)
  [[ -n $latest ]] || die "could not read main from the checkout's origin"
  say "deployed: $deployed"
  say "main:     $latest"
  if [[ $deployed == "$latest" ]]; then say "The deployed commit is main."; else
    say "The deployed commit is not main; run: sudo bash bot/redeploy.sh"
  fi
  health || die "a service check failed"
}

sync_runtime() {
  # sudo's PATH usually lacks Homebrew; UV=/path/to/uv overrides the lookup.
  local uv=${UV:-$(command -v uv || echo /opt/homebrew/bin/uv)}
  [[ -x $uv ]] || die "uv not found at $uv; pass UV=/path/to/uv"
  UV_PROJECT_ENVIRONMENT=$ROOT/runtime UV_PYTHON_INSTALL_DIR=$ROOT/python \
    UV_CACHE_DIR=$ROOT/uv-cache "$uv" sync --project "$CHECKOUT" \
    --frozen --no-dev --managed-python --python 3.12
}

protect() {
  chown -R root:wheel "$CHECKOUT" "$ROOT/runtime"
  chmod -R go-w "$CHECKOUT" "$ROOT/runtime"
}

# Import what launchd runs (`python -m bot`): its entry point loads the service,
# proxy, queue, review and config modules, so a broken one fails here.
imports_ok() {
  local service
  for service in "${SERVICES[@]}"; do
    (cd "$CHECKOUT" && sudo -H -u "_spot64$service" "$PY" -c 'import bot.__main__') || return 1
  done
}

# Each step is checked explicitly: callers test the result, which turns off set -e here.
switch_to() {
  git -C "$CHECKOUT" checkout --quiet --detach "$1" || return 1
  if [[ $2 == yes ]]; then sync_runtime || return 1; fi
  protect
}

restore() {
  say "Restoring $1."
  switch_to "$1" "$2" || die "could not restore $1; fix $CHECKOUT before the services restart"
}

deploy() {
  local target=$1 force=$2 current main deps restarted service waited index pid seconds
  local -a before=()

  [[ $EUID -eq 0 ]] || die "run with sudo, or use --check"
  [[ -z $(git -C "$CHECKOUT" status --porcelain) ]] || die "$CHECKOUT has local changes"
  git -C "$CHECKOUT" fetch --quiet origin main
  main=$(git -C "$CHECKOUT" rev-parse FETCH_HEAD)
  if [[ -z $target ]]; then
    target=$main
  else
    [[ $target =~ ^[0-9a-f]{40}$ ]] || die "give a full 40-character commit SHA"
    git -C "$CHECKOUT" merge-base --is-ancestor "$target" "$main" \
      || die "$target is not on spot64-chess/.github main"
  fi
  current=$(git -C "$CHECKOUT" rev-parse HEAD)

  if [[ $current == "$target" && $force != yes ]]; then
    say "$target is already deployed. Restart anyway with --force."
    health || die "a service check failed"
    return 0
  fi
  if [[ $current != "$target" ]]; then
    say "Deploying $current -> $target:"
    if git -C "$CHECKOUT" merge-base --is-ancestor "$current" "$target"; then
      git --no-pager -C "$CHECKOUT" log --oneline "$current..$target"
    else
      say "  (not a fast-forward of the deployed commit)"
    fi
  fi
  # --force also resyncs the runtime, which repairs a runtime left behind by a failed sync.
  deps=$force
  git -C "$CHECKOUT" diff --quiet "$current" "$target" -- pyproject.toml uv.lock || deps=yes

  if ! switch_to "$target" "$deps"; then
    restore "$current" "$deps"
    die "deploy of $target failed; $current is checked out and the services were not restarted"
  fi
  if ! imports_ok; then
    say "The new code does not import for a service account."
    restore "$current" "$deps"
    die "deploy of $target failed; $current is checked out and the services were not restarted"
  fi

  for service in "${SERVICES[@]}"; do
    before+=("$(service_pid "$service")")
  done
  restarted=$(date +%s)
  for service in "${SERVICES[@]}"; do
    launchctl kickstart -k "system/org.spot64.bot.$service"
  done
  for waited in $(seq 1 30); do
    nc -z 127.0.0.1 "${PORTS[0]}" 2>/dev/null && nc -z 127.0.0.1 "${PORTS[1]}" 2>/dev/null && break
    sleep 1
  done

  [[ $(git -C "$CHECKOUT" rev-parse HEAD) == "$target" ]] || die "checkout is not at $target"
  for index in "${!SERVICES[@]}"; do
    service=${SERVICES[index]}
    pid=$(service_pid "$service")
    seconds=$(running_seconds "$service")
    if [[ -z $pid || $pid == "${before[index]}" || -z $seconds ]] \
      || ((seconds > $(date +%s) - restarted + 2)); then
      die "$service did not restart (pid ${pid:-none}, before ${before[index]:-none}, waited ${waited}s)"
    fi
  done
  say "Deployed $target; proxy and serve restarted."
  health || die "a service check failed after the restart"
  say "Update DEPLOY_SHA in spot64bot-golive/golive.env if you keep that record."
}

main() {
  local target="" force=no
  while (($#)); do
    case $1 in
      --check) check; return ;;
      --force) force=yes ;;
      -h | --help) sed -n '2,12p' "$0"; return ;;
      -*) die "unknown option $1" ;;
      *) [[ -z $target ]] || die "give at most one commit"; target=$1 ;;
    esac
    shift
  done
  [[ -d $CHECKOUT/.git ]] || die "no deployed checkout at $CHECKOUT"
  deploy "$target" "$force"
}

main "$@"
exit
