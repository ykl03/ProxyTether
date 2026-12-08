#!/usr/bin/env bash
# Run against the LOCAL fixture emitted by StaleSessionCleanupTest <retire> <arm>.
set -eu
script=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
grep -Fxq 'J=state/session.env' "$script" || { echo 'expected local test script'; exit 1; }
root=$(mktemp -d); trap 'rm -rf "$root"' EXIT
cd "$root"
id() { echo 0; }
stat() { case "$*" in *oplock*|*session.env*|*arm.out*) echo 0:600;; *) echo 0:755;; esac; }
flock() { :; }
ip() {
  case "$*" in '-4 rule show') cat policy;; '-4 route show table all') cat fib;;
    '-4 route del '*) echo "$*" >> deletes; : >fib;; *) return 1;; esac
}
ip6tables() { case "$*" in '-w 2 -S') :;; *) return 1;; esac; }
iptables() {
  case "$*" in '-w 2 -S') cat rules;; '-w 2 -t nat -S') :;;
    '-w 2 -t filter -D FORWARD -i wlan2 -m comment --comment pxt4:abcdef123456 -j DROP')
      echo delete >>deletes; if [ -e fail_once ]; then rm fail_once; return 1; fi; : >rules;; *) return 1;; esac
}
iptables-restore() {
  input=$(cat)
  [ "$*" = '--noflush -w 2' ] || return 1
  [ "$input" = '*filter
-D FORWARD -i wlan2 -m comment --comment pxt4:abcdef123456 -j DROP
COMMIT' ] || return 1
  echo batch >> deletes
  if [ -e fail_once ]; then rm fail_once; return 1; fi
  : >rules
}
dumpsys() { cat tether; }
cmd() { echo "$*" >>cmds; [ "$*" = 'wifi stop-lohs' ] || return 1; sed -i '/LocalHotspotState/d' tether; }
sleep() { :; }
for scenario in absent ordinary retry orphan wrong-token wrong-policy unknown replaced local split wrong-route; do
  mkdir -p "$scenario/state" "$scenario/sys/wlan2"; cd "$scenario"
  J=state/session.env; printf '%s
' TAG=pxt4:abcdef123456 AP=wlan2 VPN=tun0 TBL=18399 PRIO=17690 TERM=17691 APIDX=7 >"$J"
  echo 7 >sys/wlan2/ifindex; : >cmds; : >deletes; : >policy; : >fib
  echo '-A FORWARD -i wlan2 -m comment --comment "pxt4:abcdef123456" -j DROP' >rules
  row='    wlan2 - TetheredState - lastError = 0'; good=0
  case "$scenario" in
    absent) rm "$J"; : >rules; good=1;; ordinary) good=1;; retry) touch fail_once; good=1;; orphan) rm "$J";;
    wrong-token) sed -i 's/abcdef123456/abcdef123450/' "$J";; wrong-policy) echo '17690: from all lookup main' >policy;;
    unknown) row='    wlan2 - UnrecognizedState - lastError = 0';;
    local|replaced) row='    wlan2 - LocalHotspotState - lastError = 0'; if [ "$scenario" = replaced ]; then echo 8 >sys/wlan2/ifindex; else good=1; fi;;
    split|wrong-route) printf '%s
' SPLIT=1 VPN_PREFIXES=0.0.0.0/0 >>"$J"; dev=tun0; if [ "$scenario" = split ]; then good=1; else dev=tun1; fi; echo "default dev $dev table 18399 proto 99 scope link" >fib;;
  esac
  printf '%s
' '  Tether state:' "$row" '    Current upstream interface(s): null' '  Hardware offload:' >tether
  if ( . "$script" ) >out 2>&1; then result=1; else result=0; fi
  if [ "$result" != "$good" ]; then cat out; echo "unexpected outcome: $scenario"; exit 1; fi
  if [ "$good" = 1 ]; then grep -Fxq VPTOK out && [ ! -e "$J" ] && [ ! -s rules ] && [ ! -s fib ] || exit 1;
  else grep -q VPTFAIL out && [ ! -s cmds ] && [ ! -s deletes ] || exit 1; fi
  if [ "$scenario" = local ]; then grep -Fxq 'wifi stop-lohs' cmds || exit 1; else [ ! -s cmds ] || exit 1; fi
  if [ "$scenario" = ordinary ]; then grep -Fxq batch deletes || exit 1; fi
  if [ "$scenario" = retry ]; then [ "$(wc -l <deletes)" -eq 2 ] && grep -q cleanup-owner-residue out || exit 1; fi
  cd ..
done
echo 'PASS 11 verified shutdown scenarios'
