#!/usr/bin/env bash
# Usage: ArmFirewallBatchTest <dir>; bash backend_lab/arm_firewall_batch_test.sh <dir>
# Executes generated stages with fake firewall, policy, routing and readback. No root/device.
set -eu
export LC_ALL=C
fixture=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

die() { printf 'VPTFAIL %s\n' "$1"; exit 91; }
phase() { test -n "$1"; }
ifindex() { printf '15\n'; }
dumpsys() { [ "$*" = connectivity ] && printf 'Active default network: 104\n'; }
verify_armed() { printf 'verified\n' >> "$events"; [ "$fail" != verify ]; }
verify_open() { printf 'checked-open\n' >> "$events"; }
ip() {
    case "$*" in
        '-o link show dev wlan0'|'-4 route show table 18399') return 0 ;;
        '-4 rule add '*|'-4 route add '*) printf 'ip %s\n' "$*" >> "$events" ;;
        *) printf 'unexpected ip arguments: %s\n' "$*" >&2; return 97 ;;
    esac
}
command() {
    # Never accidentally pick up a real restore tool from this host.
    case "$*" in
        '-v iptables-restore'|'-v ip6tables-restore') [ "$mode" = batch ] ;;
        *) builtin command "$@" ;;
    esac
}
write_rule() {
    local family=$1 table=$2
    shift 2
    printf '%s %s %s\n' "$family" "$table" "$*" >> "$events"
}
single() {
    local family=$1 table=filter
    shift
    [ "$1 $2" = '-w 2' ] || return 97
    shift 2
    if [ "$1" = -t ]; then table=$2; shift 2; fi
    case "$1" in
        -N|-I|-A|-R) write_rule "$family" "$table" "$@" ;;
        -S) printf '%s\n' '-A PXT4_A4 -m comment --comment pxt4:abcdefabcdef -j DROP' ;;
        *) return 97 ;;
    esac
}
iptables() { single iptables "$@"; }
ip6tables() { single ip6tables "$@"; }
restore() {
    local family=$1 table line payload=() header=0 commit=0
    shift
    [ "$*" = '--noflush -w 2' ] || return 97
    IFS= read -r table || return 97
    case "$table" in '*filter') table=filter ;; '*nat') table=nat ;; *) return 97 ;; esac
    printf '%s %s\n' "$family" "$table" >> "$batches"
    while IFS= read -r line; do
        [ "$commit" = 0 ] || return 97
        case "$line" in
            '-N '*|'-I '*|'-A '*) payload+=("$line") ;;
            COMMIT) commit=1 ;;
            *) return 97 ;;  # Reject chains declared with ':', opens via -R and all destructive commands.
        esac
    done
    [ "$commit" = 1 ] || return 97
    if [ "$fail" = "$(wc -l < "$batches" | tr -d ' ')" ]; then return 79; fi
    for line in "${payload[@]}"; do write_rule "$family" "$table" "$line"; done
}
iptables-restore() { restore iptables "$@"; }
ip6tables-restore() { restore ip6tables "$@"; }

exec_fixture() {
    local which=$1 mode=$2 fail=$3 suffix=$4
    local events=$work/$suffix.events batches=$work/$suffix.batches rc=0
    : > "$events"; : > "$batches"
    ( . "$fixture/$which.sh" ) > "$work/$suffix.out" 2>&1 || rc=$?
    if [ "$fail" = none ]; then
        if [ "$rc" != 0 ]; then sed -n '1,60p' "$work/$suffix.out" >&2; return 1; fi
        grep -Fxq VPTOK "$work/$suffix.out"
    else
        [ "$rc" = 91 ]
        grep -q '^VPTFAIL ' "$work/$suffix.out"
        if grep -Eq '^VPTOK$|(^iptables filter -R )|^checked-open$' "$events" "$work/$suffix.out"; then return 1; fi
    fi
}

for variant in legacy full split; do
    exec_fixture "$variant" batch none "$variant-batch"
    exec_fixture "$variant" fallback none "$variant-fallback"
    diff -u "$variant-batch.events" "$variant-fallback.events"
    printf '%s\n' 'iptables filter' 'ip6tables filter' 'iptables filter' 'iptables nat' > expected.batches
    diff -u expected.batches "$variant-batch.batches"
    [ ! -s "$variant-fallback.batches" ]
    grep -Fxq 'iptables filter -A PXT4_G4 -m comment --comment pxt4:abcdefabcdef -j DROP' "$variant-batch.events"
    grep -Fxq 'iptables filter -A PXT4_A4 -m comment --comment pxt4:abcdefabcdef -j DROP' "$variant-batch.events"
    grep -Fxq 'iptables filter -I FORWARD 1 -i wlan2 -m comment --comment pxt4:abcdefabcdef -j PXT4_G4' "$variant-batch.events"
    grep -Fxq 'iptables filter -I FORWARD 1 -o wlan2 -m comment --comment pxt4:abcdefabcdef -j PXT4_G4' "$variant-batch.events"
    [ "$(grep -c '^ip6tables filter ' "$variant-batch.events")" = 4 ]
    for proto in udp tcp; do
        grep -Fxq "iptables nat -A PREROUTING -s 192.168.55.0/24 -d 192.168.55.1 -i wlan2 -p $proto -m $proto --dport 53 -m comment --comment pxt4:abcdefabcdef -j DNAT --to-destination 172.19.0.2" "$variant-batch.events"
    done
    grep -Fxq 'ip -4 rule add priority 17691 iif wlan2 unreachable' "$variant-batch.events"
    printf '%s\n' verified 'iptables filter -R PXT4_G4 1 -m comment --comment pxt4:abcdefabcdef -j PXT4_A4' checked-open > expected.open
    tail -n 3 "$variant-batch.events" | diff -u expected.open -
done

grep -Fxq 'iptables nat -I POSTROUTING 1 -s 192.168.55.0/24 -o wlan0 -m comment --comment pxt4:abcdefabcdef -j MASQUERADE' split-batch.events
for variant in legacy full; do
    if grep -Eq 'wlan0|192\.0\.0\.0/2' "$variant-batch.events"; then exit 1; fi
done
if grep -Fq '192.0.0.0/2' split-batch.events; then exit 1; fi

for step in 1 2 3 4 verify; do
    exec_fixture split batch "$step" "fail-$step"
    if [ "$step" != verify ]; then
        [ "$(wc -l < "fail-$step.batches" | tr -d ' ')" = "$step" ]
        if grep -Fxq verified "fail-$step.events"; then exit 1; fi
    fi
    # A replay would create rules not present in the verified success-path prefix.
    case "$step" in
        1) [ ! -s fail-1.events ] ;;
        2) if grep -Eq '^ip6tables|^ip -4' fail-2.events; then exit 1; fi ;;
        3) if grep -E '^iptables.*PXT4_A4' fail-3.events; then exit 1; fi ;;
        4) if grep -Eq '^iptables nat' fail-4.events; then exit 1; fi ;;
    esac
done
printf 'PASS firewall batch/fallback equivalence (3 variants) and fail-closed (5 failures)\n'
