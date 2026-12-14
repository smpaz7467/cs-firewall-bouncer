#!/bin/bash
# Compressed replay of the gb140 daily list-pull pattern (see replay_lapi.py) against a real
# bouncer binary, in a throwaway network namespace:
#
#   sudo unshare -n test/serverops/replay.sh ./crowdsec-firewall-bouncer [DAY GAP DAYS]
#
# Exit 0: every live decision stayed in a set. Exit 1: some live decision dropped out of every set.
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$(ip -o link | wc -l)" = 1 ] && [ -z "$(nft list tables)" ] || { echo "not a clean netns: run under unshare -n"; exit 2; }
BIN=$(readlink -f "$1"); HERE=$(dirname "$(readlink -f "$0")"); DAY=${2:-30}; GAP=${3:-6}; DAYS=${4:-6}
D=$(mktemp -d); ip link set lo up
python3 "$HERE/replay_lapi.py" "$DAY" "$GAP" "$DAYS" & M=$!
trap 'kill $B $M 2>/dev/null; rm -rf "$D"' EXIT
sleep 1
"$BIN" -c "$HERE/bouncer.yaml" > "$D/bouncer.log" 2>&1 & B=$!
wait $M; rc=$?
echo "--- bouncer log (adds/deletes/refreshes)"; grep -E "added|deleted|re-added|error" "$D/bouncer.log" | sed -E 's/^time="[^"]*" //' | uniq -c | tail -25
exit $rc
