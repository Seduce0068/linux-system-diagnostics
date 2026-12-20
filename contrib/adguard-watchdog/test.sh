#!/bin/bash
# Unit tests for adguard-watchdog.sh. Run without root.

set -euo pipefail

src_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR
# shellcheck source=adguard-watchdog.sh
# shellcheck disable=SC1091
source "$src_dir/adguard-watchdog.sh"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

pass() {
    printf 'ok: %s\n' "$*"
}

# shellcheck disable=SC2034
ALLOW_NONROOT=1
# shellcheck disable=SC2034
VERBOSE=0
# shellcheck disable=SC2034
DRY_RUN=0
# shellcheck disable=SC2034
SERVICE=adguard-cli
# shellcheck disable=SC2034
CHAIN=AGCLI
QUEUE_THRESHOLD_PCT=75
CLOSE_WAIT_THRESHOLD=100

# shellcheck disable=SC2329
iptables() {
    printf '%s\n' \
        '-A AGCLI -p tcp -m multiport --dports 80:5221 -j REDIRECT --to-ports 34349' \
        '-A AGCLI -p tcp -m multiport --dports 5300:49151 -j REDIRECT --to-ports 34349' \
        '-A AGCLI -p tcp -m multiport --dports 9999 -j REDIRECT --to-ports 11111'
}

[[ $(detect_ports | tr '\n' ' ') == "11111 34349 " ]] \
    || fail "detect_ports"
pass "detect_ports"

violates 96 128 0 || fail "recv 96/128 should violate"
if violates 95 128 0; then
    fail "recv 95/128 should not violate"
fi
violates 0 128 100 || fail "close-wait 100 should violate"
if violates 0 128 99; then
    fail "close-wait 99 should not violate"
fi
pass "violates"

# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*)
            printf '%s\n' \
                'CLOSE-WAIT 0 0 127.0.0.1:34349 127.0.0.1:50000'
            ;;
        *)
            printf '%s\n' \
                'LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*'
            ;;
    esac
}
[[ $(queue_sample 34349) == "129 128 1" ]] || fail "queue_sample"
pass "queue_sample"

# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*) return 0 ;;
    esac
    printf '%s\n' \
        'LISTEN 0 128 [::1]:34349 [::]:*' \
        'LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*'
}
[[ $(queue_sample 34349) == "129 128 0" ]] \
    || fail "queue_sample should prefer IPv4"
pass "queue_sample IPv4 preference"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
restarts="$tmp/restarts"

# shellcheck disable=SC2034
STATE_DIR=$tmp
CONFIRM_DELAY=0
POST_RESTART_DELAY=0
COOLDOWN_SECONDS=600

systemctl() {
    case "$*" in
        "is-active --quiet adguard-cli") return 0 ;;
        "restart adguard-cli")
            printf 'restart\n' >>"$restarts"
            return 0
            ;;
        *) return 0 ;;
    esac
}

# shellcheck disable=SC2329
iptables() {
    printf '%s\n' \
        '-A AGCLI -p tcp -m multiport --dports 80:5221 -j REDIRECT --to-ports 34349'
}

date() {
    if [[ ${1:-} == "+%s" ]]; then
        printf '1000\n'
    else
        printf '2026-10-21T00:00:00+09:00\n'
    fi
}

# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*)
            printf '%s\n' \
                'CLOSE-WAIT 0 0 127.0.0.1:34349 127.0.0.1:50000'
            ;;
        *)
            printf '%s\n' \
                'LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*'
            ;;
    esac
}

rm -f "$restarts"
( main ) >/dev/null 2>&1 || fail "main should succeed"
[[ -s $restarts ]] || fail "main should restart"
pass "main restart"

rm -f "$restarts"
# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*) return 0 ;;
    esac
    printf '%s\n' 'LISTEN 0 128 127.0.0.1:34349 0.0.0.0:*'
}
( main ) >/dev/null 2>&1 || fail "main healthy should succeed"
[[ ! -e $restarts ]] || fail "main healthy should not restart"
pass "main healthy"

rm -f "$restarts"
printf '1000\n' >"$tmp/adguard-watchdog.last-restart"
# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*)
            printf '%s\n' \
                'CLOSE-WAIT 0 0 127.0.0.1:34349 127.0.0.1:50000'
            ;;
        *)
            printf '%s\n' \
                'LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*'
            ;;
    esac
}
( main ) >/dev/null 2>&1 || fail "main cooldown should succeed"
[[ ! -e $restarts ]] || fail "main cooldown should not restart"
pass "main cooldown"

rm -f "$restarts"
printf '0\n' >"$tmp/sample_count"
# shellcheck disable=SC2329
ss() {
    case "$*" in
        *"state close-wait"*) return 0 ;;
    esac
    count=$(<"$tmp/sample_count")
    if (( count == 0 )); then
        printf '%s\n' 'LISTEN 129 128 127.0.0.1:34349 0.0.0.0:*'
    else
        printf '%s\n' 'LISTEN 0 128 127.0.0.1:34349 0.0.0.0:*'
    fi
    printf '%s\n' "$((count + 1))" >"$tmp/sample_count"
}
( main ) >/dev/null 2>&1 || fail "main transient should succeed"
[[ ! -e $restarts ]] || fail "main transient should not restart"
pass "main transient"

# Invalid boolean config values must fail closed (exit 2), not coerce to 0:
# DRY_RUN=yes silently becoming 0 would enable a real restart.
for spec in "DRY_RUN=yes" "VERBOSE=maybe" "ALLOW_NONROOT=2"; do
    set +e
    ( eval "$spec"; validate_config ) 2>/dev/null
    code=$?
    set -e
    [[ $code -eq 2 ]] || fail "validate_config accepted $spec (exit $code)"
done
pass "validate_config rejects invalid boolean values"

# Leading-zero numeric values (e.g. 08, 09) must be parsed as base-10, not octal.
(
    QUEUE_THRESHOLD_PCT=08
    CLOSE_WAIT_THRESHOLD=09
    COOLDOWN_SECONDS=08
    # shellcheck disable=SC2034
    CONFIRM_DELAY=08
    # shellcheck disable=SC2034
    POST_RESTART_DELAY=09
    validate_config
    [[ $QUEUE_THRESHOLD_PCT == 8 && $CLOSE_WAIT_THRESHOLD == 9 && $COOLDOWN_SECONDS == 8 ]]
) || fail "validate_config failed on leading-zero base-10 values"
pass "validate_config handles leading-zero numeric values"


# Leading dash in SERVICE or CHAIN must fail closed (exit 2) to prevent option injection.
for spec in "SERVICE=-bad" "CHAIN=-bad"; do
    set +e
    ( eval "$spec"; validate_config ) 2>/dev/null
    code=$?
    set -e
    [[ $code -eq 2 ]] || fail "validate_config accepted $spec (exit $code)"
done
pass "validate_config rejects leading-dash SERVICE/CHAIN"

# Symlink STAMP_FILE must be refused before writing.
rm -f "$tmp/stamp-link" "$tmp/target"
ln -s "$tmp/target" "$tmp/stamp-link"
set +e
# shellcheck disable=SC2034
out=$( ( STAMP_FILE="$tmp/stamp-link"; restart_service ) 2>&1 )
code=$?
set -e
[[ $code -eq 1 && $out == *"refusing to write stamp through symlink"* ]]     || fail "restart_service should refuse symlink STAMP_FILE (exit $code, out: $out)"
rm -f "$tmp/stamp-link"
pass "restart_service refuses symlink STAMP_FILE"

# Symlink LOCK_FILE must be refused before opening.
rm -f "$tmp/adguard-watchdog.lock" "$tmp/lock-target"
ln -s "$tmp/lock-target" "$tmp/adguard-watchdog.lock"
set +e
out=$( ( main ) 2>&1 )
code=$?
set -e
[[ $code -eq 1 && $out == *"refusing to open lock symlink"* ]]     || fail "main should refuse symlink LOCK_FILE (exit $code, out: $out)"
rm -f "$tmp/adguard-watchdog.lock"
pass "main refuses symlink LOCK_FILE"

printf 'all watchdog tests passed\n'
