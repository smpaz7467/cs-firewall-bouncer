#!/bin/bash
# Regression test for the server-ops fork against a mock LAPI decision stream.
# Runs the real bouncer binary in a throwaway network namespace and checks the kernel sets:
#
#   sudo unshare -n test/serverops/stream_e2e.sh ./crowdsec-firewall-bouncer
#
# Expected with the fork: a list refresh extends the 9 s elements to 24 h, so all 10 list IPs are
# still banned after the old timeouts pass (upstream v0.0.38 keeps 5: #243/#509); the /24 range is
# skipped, not cut to 10.3.0.0 (#396/#412); the /32 is banned as a single address.
set -u
BIN=$(readlink -f "$1"); HERE=$(dirname "$(readlink -f "$0")"); D=$(mktemp -d); fail=0
ip link set lo up
python3 "$HERE/mock_lapi.py" > "$D/mock.log" 2>&1 & M=$!
trap 'kill $M 2>/dev/null; rm -rf "$D"' EXIT
sleep 1
timeout 20 "$BIN" -c "$HERE/bouncer.yaml" > "$D/bouncer.log" 2>&1 &
elems() { # elems SET -> "ip timeout" lines
  nft -j list set ip crowdsec "$1" 2>/dev/null | python3 -c '
import sys, json
try: j = json.load(sys.stdin)
except Exception: sys.exit(0)
for o in j["nftables"]:
    for e in o.get("set", {}).get("elem", []):
        e = e["elem"] if isinstance(e, dict) else {"val": e, "timeout": 0}
        print(e["val"], e.get("timeout", 0))'; }
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
V=crowdsec-blacklists-lists-firehol_voipbl; I=crowdsec-blacklists-cscli-import
sleep 18
check "all 10 list IPs still banned after the old 9 s timeouts" '[ "$(elems $V | wc -l)" -eq 10 ]'
check "refreshed list IPs carry a 24 h timeout" '[ "$(elems $V | awk "\$2==86400" | wc -l)" -eq 10 ]'
check "range 10.3.0.0/24 not cut down to its network address" '! elems $I | grep -q "^10.3.0.0 "'
check "10.3.1.5/32 banned as a single address" 'elems $I | grep -q "^10.3.1.5 "'
check "skipped range logged" 'grep -q "1 range decisions skipped" "$D/bouncer.log"'
check "timeout refresh logged" 'grep -q "banned IPs re-added with a longer timeout" "$D/bouncer.log"'
[ $fail -eq 0 ] || { echo "--- bouncer log"; cut -c1-160 "$D/bouncer.log"; echo "--- mock"; cat "$D/mock.log"; }
exit $fail
