#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  ept_opt_smoke.sh <fifo_path|domain_uuid> [top_n] [--exercise]

Examples:
  ept_opt_smoke.sh /tmp/11111111-2222-3333-4444-555555555555.fifo.in
  ept_opt_smoke.sh 11111111-2222-3333-4444-555555555555 10 --exercise

Notes:
  - The daemon debug pipe must already exist.
  - top_n controls how many drift families are printed by ept_opt_validate_compact.
  - --exercise performs a temporary family-mode flip sequence.
EOF
}

if [[ $# -lt 1 ]]; then
    usage
    exit 1
fi

target="$1"
top_n="${2:-10}"
exercise="${3:-}"

if [[ "$target" == */* ]]; then
    fifo_path="$target"
else
    fifo_path="/tmp/${target}.fifo.in"
fi

if [[ ! "$top_n" =~ ^[0-9]+$ ]] || [[ "$top_n" -eq 0 ]]; then
    echo "[ept-opt-smoke] invalid top_n: $top_n" >&2
    exit 1
fi

if [[ ! -p "$fifo_path" ]]; then
    echo "[ept-opt-smoke] debug fifo not found: $fifo_path" >&2
    exit 1
fi

pause_sec="${EPT_OPT_SMOKE_PAUSE_SEC:-0.1}"

send_cmd() {
    local cmd="$1"
    printf '%s\n' "$cmd" >"$fifo_path"
    echo ">> $cmd"
    sleep "$pause_sec"
}

echo "[ept-opt-smoke] using fifo: $fifo_path"
send_cmd "ept_opt_help"
send_cmd "ept_opt_status"
send_cmd "ept_opt_family_list"
send_cmd "ept_opt_validate"
send_cmd "ept_opt_validate_compact $top_n"

if [[ "$exercise" == "--exercise" ]]; then
    echo "[ept-opt-smoke] exercising family mode transitions on family=1 (inline_exec)"
    send_cmd "ept_opt_family_set_mode 1 strict"
    send_cmd "ept_opt_validate_compact $top_n"
    send_cmd "ept_opt_family_set_mode 1 deferred_verify"
    send_cmd "ept_opt_validate_compact $top_n"
    send_cmd "ept_opt_family_set_mode 1 periodic_only"
    send_cmd "ept_opt_validate_compact $top_n"
    send_cmd "ept_opt_family_set_mode 1 deferred_verify"
    send_cmd "ept_opt_validate_compact $top_n"
fi

echo "[ept-opt-smoke] done"
