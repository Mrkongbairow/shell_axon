#!/usr/bin/env bash
#
# Automated Docker SSH/SFTP end-to-end run for Shellaxon.
#
# Orchestrates the disposable fixture (tests/e2e/sshd/docker-compose.yml), runs
# the real-transport integration suite (src-tauri/tests/e2e_docker.rs), stops the
# container, and writes a timestamped report to tests/e2e/reports/.
#
# The host-key-change scenario is a three-phase dance, because a *changed* host
# key only exists after the volumes are wiped:
#
#   A. full suite against a live target (the phase-gated tests skip here),
#   B. pin phase      -> capture the trusted fingerprint,
#   C. down -v && up  -> regenerate keys,
#   D. changed phase  -> the pinned fingerprint must be refused.
#
# Usage:
#   tests/e2e/run.sh
#
# Environment overrides: SHELLAXON_E2E_HOST / _PORT / _USER / _PASSWORD.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# A *relative* path is used for the compose file: it is handed to the native
# docker-compose binary, which would otherwise mis-resolve an MSYS path such as
# /d/repo/... against the current drive. Run from the repository root.
COMPOSE_FILE="tests/e2e/sshd/docker-compose.yml"
REPORTS_DIR="$SCRIPT_DIR/reports"
CRATE_DIR="$REPO_ROOT/src-tauri"

cd "$REPO_ROOT" || exit 2

E2E_HOST="${SHELLAXON_E2E_HOST:-127.0.0.1}"
E2E_PORT="${SHELLAXON_E2E_PORT:-2222}"
if [[ "$E2E_HOST" != 127.0.0.1 || ! "$E2E_PORT" =~ ^[1-9][0-9]{3,4}$ ]] ||
    (( E2E_PORT <= 1024 || E2E_PORT > 65535 )); then
    echo "Expected a loopback fixture on an unprivileged port." >&2
    exit 2
fi

TS="$(date +%Y-%m-%d-%H%M)"
REPORT="$REPORTS_DIR/$TS.md"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$REPORTS_DIR"

# Windows dev shells need the cargo environment sourced explicitly.
if [ -f "$REPO_ROOT/.workbuddy-ai/cargo-env.sh" ]; then
    # shellcheck disable=SC1091
    . "$REPO_ROOT/.workbuddy-ai/cargo-env.sh"
fi

log() { printf '%s\n' "$*" >&2; }

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------

if ! docker version >/dev/null 2>&1; then
    log "ERROR: the Docker daemon is not reachable; the E2E suite requires it."
    log "       Start Docker Desktop and retry."
    exit 2
fi

# Prefer the Compose v2 plugin, fall back to the standalone v1 binary.
if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    log "ERROR: neither 'docker compose' nor 'docker-compose' is available."
    exit 2
fi

compose() { "${COMPOSE[@]}" -f "$COMPOSE_FILE" "$@"; }

# ---------------------------------------------------------------------------
# Fixture lifecycle
# ---------------------------------------------------------------------------

start_fixture() {
    log "[e2e] building and starting the fixture..."
    compose up -d --build
}

stop_fixture() {
    log "[e2e] stopping the fixture (volumes kept)..."
    compose down
}

reset_fixture() {
    log "[e2e] resetting the fixture (wiping volumes -> new host keys)..."
    compose down -v
    compose up -d --build
}

wait_for_sshd() {
    log "[e2e] waiting for sshd on ${E2E_HOST}:${E2E_PORT}..."
    local i
    for i in $(seq 1 90); do
        # Probe inside a subshell: an `exec ... 2>/dev/null` in the current shell
        # would permanently redirect the whole script's stderr to /dev/null.
        if (exec 3<>"/dev/tcp/${E2E_HOST}/${E2E_PORT}") 2>/dev/null; then
            sleep 1
            log "[e2e] sshd is accepting connections."
            return 0
        fi
        sleep 1
    done
    log "ERROR: sshd did not become reachable within 90s."
    return 1
}

# ---------------------------------------------------------------------------
# Test invocations
# ---------------------------------------------------------------------------

# run_suite <label> <outfile> <test-filter-or-empty> [env-assignment...]
#
# `env` is required to inject extra environment: a bare `VAR=value` word that
# arrives via "$@" is *not* treated as an assignment by the shell.
run_suite() {
    local label="$1"; shift
    local outfile="$1"; shift
    local filter="$1"; shift
    log "[e2e] running: $label"
    (
        cd "$CRATE_DIR" || exit 3
        if [ -n "$filter" ]; then
            SHELLAXON_E2E=1 env "$@" \
                cargo test --locked --test e2e_docker "$filter" -- --ignored --exact --nocapture --test-threads=1
        else
            SHELLAXON_E2E=1 env "$@" \
                cargo test --locked --test e2e_docker -- --ignored --nocapture --test-threads=1 \
                    --skip host_key_pin_phase_records_fingerprint \
                    --skip host_key_change_after_container_reset_is_refused
        fi
    ) >"$outfile" 2>&1
    local rc=$?
    if (( rc == 0 )) && ! grep -Eq 'test result: ok\. [1-9][0-9]* passed;' "$outfile"; then
        log "ERROR: no passing tests recorded for $label."
        return 1
    fi
    return "$rc"
}

# Emits the "test <name> ... <status>" lines of a run as a markdown table body.
#
# A test may print its own output (e.g. a `SHELLAXON_E2E_PF_BANNER=...` evidence
# line) between the harness's `test <name> ... ` prefix and the final status, so
# the status is not always on the same line as the name. This parser carries the
# pending test name forward until it sees the status token, so such tests are
# still listed with their real result instead of a blank cell.
parse_results() {
    local file="$1"
    tr -d '\r' <"$file" | awk '
        function emit(name, status) { printf "| `%s` | %s |\n", name, status }
        /^test [^ ]+ \.\.\. / {
            name = $2
            status = $0
            sub(/^test [^ ]+ \.\.\. /, "", status)
            if (status != "") { emit(name, status); pending = 0 }
            else { pending = 1 }
            next
        }
        pending {
            # The test printed its own output; the status arrives on a later line.
            if ($0 == "ok" || $0 == "FAILED" || $0 == "ignored") { emit(name, $0); pending = 0 }
            else if ($0 ~ /^SHELLAXON_E2E_/ || $0 == "") { }
            else { emit(name, $0); pending = 0 }
        }
    '
}

# Counts rows of a given status from the parsed table, so a test that printed its
# own output is counted too (a naive `grep "^test ... ok$"` would miss it).
count_status() {
    local file="$1" status="$2" n
    n="$(parse_results "$file" | grep -cE "\\| ${status} \\|$")" || n=0
    printf '%s' "${n:-0}"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

COMMIT_HASH="$(cd "$REPO_ROOT" && git rev-parse HEAD 2>/dev/null || echo unknown)"
COMMIT_SUBJECT="$(cd "$REPO_ROOT" && git log -1 --format=%s 2>/dev/null || echo unknown)"
GIT_STATUS="$(cd "$REPO_ROOT" && git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

if ! start_fixture; then
    log "ERROR: failed to start the fixture."
    exit 2
fi
if ! wait_for_sshd; then
    stop_fixture || true
    exit 1
fi

IMAGE_INFO="$(compose images 2>/dev/null | sed -n '2,$p' | head -n 1)"
[ -z "$IMAGE_INFO" ] && IMAGE_INFO="$(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep shellaxon-e2e-sshd | head -n 1)"
IMAGE_INFO="${IMAGE_INFO:-unknown}"

PHASE_A="$WORK/phase-a.txt"
PHASE_B="$WORK/phase-b.txt"
PHASE_C="$WORK/phase-c.txt"

run_suite "phase A: full suite" "$PHASE_A" ""
A_RC=$?

# Phase B: pin the current host key (only the pin test needs to run).
run_suite "phase B: host-key pin" "$PHASE_B" \
    host_key_pin_phase_records_fingerprint \
    SHELLAXON_E2E_PHASE=pin
B_RC=$?
# The marker may be printed mid-line by the test harness, so it is not anchored.
OLD_FINGERPRINT="$(tr -d '\r' <"$PHASE_B" \
    | grep -E 'SHELLAXON_E2E_FINGERPRINT=' \
    | tail -n 1 \
    | sed -E 's/.*SHELLAXON_E2E_FINGERPRINT=//' || true)"

# Phase C: regenerate host keys, then require the pinned fingerprint to be refused.
if [ -n "$OLD_FINGERPRINT" ]; then
    reset_fixture
    wait_for_sshd || true
    run_suite "phase C: changed host key" "$PHASE_C" \
        host_key_change_after_container_reset_is_refused \
        SHELLAXON_E2E_PHASE=changed SHELLAXON_E2E_OLD_FINGERPRINT="$OLD_FINGERPRINT"
    C_RC=$?
else
    C_RC=99
    printf 'phase C skipped: no fingerprint captured in phase B\n' >"$PHASE_C"
fi

stop_fixture

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

overall="PASS"
[ "$A_RC" -ne 0 ] && overall="FAIL"
[ "$B_RC" -ne 0 ] && overall="FAIL"
[ "$C_RC" -ne 0 ] && overall="FAIL"

{
    echo "# Shellaxon E2E run — $TS"
    echo
    echo "- **Date/time (local):** $(date '+%Y-%m-%d %H:%M:%S %z')"
    echo "- **Commit:** \`$COMMIT_HASH\` — $COMMIT_SUBJECT"
    echo "- **Working tree:** $GIT_STATUS uncommitted path(s)"
    echo "- **Container image:** \`$IMAGE_INFO\`"
    echo "- **Target:** \`$E2E_HOST:$E2E_PORT\` (loopback only)"
    echo "- **Overall:** **$overall**"
    echo
    echo "## How to reproduce"
    echo
    echo '```'
    echo "tests/e2e/run.sh"
    echo '```'
    echo
    echo "## Results"
    echo
    echo "### Phase A — full suite (live target)"
    echo
    echo "| Test | Result |"
    echo "| --- | --- |"
    parse_results "$PHASE_A"
    echo
    echo "Summary: $(count_status "$PHASE_A" ok) ok, $(count_status "$PHASE_A" FAILED) failed. Host key rotation runs separately in phases B and C."
    echo
    echo "### Phase B — host-key pin (fingerprint capture)"
    echo
    echo "| Test | Result |"
    echo "| --- | --- |"
    parse_results "$PHASE_B"
    echo
    echo "Pinned fingerprint: \`${OLD_FINGERPRINT:-<none captured>}\`"
    echo
    echo "### Phase C — host-key change after \`down -v\` (must be refused)"
    echo
    echo "| Test | Result |"
    echo "| --- | --- |"
    parse_results "$PHASE_C"
    echo
    echo "## Raw output (on failure)"
    echo
    for pair in "A:$PHASE_A:$A_RC" "B:$PHASE_B:$B_RC" "C:$PHASE_C:$C_RC"; do
        label="${pair%%:*}"; rest="${pair#*:}"; file="${rest%%:*}"; rc="${rest##*:}"
        if [ "$rc" -ne 0 ]; then
            echo "### Phase $label (exit $rc)"
            echo
            echo '```'
            cat "$file"
            echo '```'
            echo
        fi
    done
    echo "## Not automated (by design)"
    echo
    echo "These manual-checklist items depend on a real desktop/webview and are"
    echo "covered by the real Tauri window verification, not by this suite:"
    echo
    echo "- \"no blank screen\", \"UI stays responsive\" — renderer behaviour."
    echo "- Escape-sequence / OSC local side effects (\`printf '\\033]0;x\\007'\`) —"
    echo "  the bytes are streamed and asserted here; the absence of *local* UI"
    echo "  side effects is a webview concern."
    echo "- Binary-file preview refusal shown in the UI — the guard lives in the"
    echo "  frontend; the backend preview cap is unit-tested."
    echo "- Kill-the-container-mid-session disconnect — needs out-of-band container"
    echo "  control that would invalidate the rest of the run; the client-disconnect"
    echo "  path is asserted instead (\`pty_client_disconnect_is_reported\`)."
    echo "- Native confirmation dialogs, keyring, installer/uninstaller — Windows"
    echo "  surfaces, out of scope for a container."
    echo "- AI provider traffic — needs a local deterministic HTTP mock."
    echo
    echo "## Notes"
    echo
    echo "- This run explicitly enables Docker tests. An unreachable fixture fails the run."
    echo "- The fixture binds to \`127.0.0.1\` only; it is never reachable from the"
    echo "  network."
} >"$REPORT"

log "[e2e] report written to $REPORT"
log "[e2e] overall: $overall"

[ "$overall" = "PASS" ] || exit 1
