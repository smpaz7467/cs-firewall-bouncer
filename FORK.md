# smpaz7467/cs-firewall-bouncer: server-ops fork

This fork exists only to carry five nftables fixes that upstream has not shipped yet. It is
built and deployed by the server-ops repo (`web/crowdsec/bouncer-patch/build.sh`), which pins an
exact commit of the `serverops/<upstream tag>` branch and checks the binary's sha256.

`main` mirrors upstream and is not used. The working branch is **`serverops/v0.0.38-same-timeout-refresh`**:
upstream tag v0.0.38 plus the commits below, one fix per commit.

## What we change, and why

| Commit | Problem | Upstream |
|---|---|---|
| nftables: delete each element only from the set(s) holding it | Each delete batch tried to delete every IP from every origin set. Almost every netlink transaction then failed with ENOENT and was retried in smaller chunks, so a large expiry batch stalled the bouncer for 11-12 minutes, with no new bans applied meanwhile. | [#520](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/520) (open, no maintainer reply) |
| nftables: extend an element's timeout when a longer decision arrives | Any IP already in a set was skipped, so a list refresh never extended the kernel timeout. The element expired while LAPI still held a live 24 h decision. On 2026-12-05 our hosts held about half of each list. | [#243](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/243), [#509](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/509); approach from PR [#521](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/521) (open) |
| nftables: skip range decisions instead of banning only the network address | The sets hold single addresses, and a CIDR decision was cut to its network address, so a /16 blocked one address. Ranges are now skipped, logged, and counted in `fw_bouncer_serverops_skipped_range_decisions_total`, so nothing looks blocked when it is not. | [#396](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/396), [#412](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/412); a full fix needs interval sets, as in PR [#523](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/523) |
| nftables: re-arm an element even when the refresh carries its configured timeout | Linux re-arms an existing element only when the written timeout differs from the configured one (`nft_add_set_elem()`, 6.12). LAPI rounds durations to whole seconds and list rows end 24h after a whole-second timestamp, so a later pull often streams the exact value the element was written with: the "re-add" was a silent no-op and the element expired on its old schedule while LAPI held the decision (gb140, 2026-12-14: web's cruzit set at 0 of 13,157; hub's greensnow missing 578; hub's voipbl due to expire 2 h early). The refresh now writes 1 s more than the configured timeout when the two would be equal. | none (the timeout-refresh approach is ours, after PR [#521](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/521)) |
| nftables: skip expired durations, clamp oversized timeouts, and retry a failed add flush | After a reboot on 2027-01-01 the startup stream delivered about 90k decisions. The nftables backend logged one error, `unable to commit add decisions failed to flush ipv4 conn: conn.Receive: netlink receive: numerical result out of range`, and continued. Sets are written in chunks of 200 and the add path aborted at the first failed flush, so `lists:firehol_cruzit_web_attacks` (13,082 IPs) ended with 0 elements and was never retried: after startup the bouncer only receives deltas. The suspected trigger is a decision whose remaining duration is <= 0 (LAPI computes remaining duration at send time, so one that expires during the ~2 s startup pull arrives already expired). google/nftables casts that timeout to a huge unsigned value and the kernel rejects it with ERANGE. Decisions with duration <= 0 are now skipped, timeouts the kernel cannot accept are clamped, and a failed add chunk is retried once and then bisected so one bad element cannot drop the rest of the set. | none (startup add abort after ERANGE) |
| test: mock-stream regression harness | `test/serverops/stream_e2e.sh`, which runs the binary end to end against a mock LAPI. `test/serverops/replay.sh` replays the daily list-pull pattern that exposed the 2026-12-14 same-timeout refresh bug. | n/a |

Notes:

- The timeout refresh is a plain `add`. On Linux 6.12 (Debian 13, our kernel), re-adding an
  existing set element updates its timeout **only if the written timeout differs from the
  element's configured one**; an equal value is a no-op (google/nftables cannot send an explicit
  expiration). The fork therefore never writes the configured value back unchanged. On older kernels, where re-adding does nothing, the
  fork behaves like upstream. Permanent (no-timeout) elements are never touched.
- Overlap caveat (inherited from upstream): an IP held by two origins appears in both sets. When
  one of its decisions is deleted, the stream does not say which set it came from, so the IP is
  removed from every set holding it until another decision for it arrives.
- Ranges are still **not enforced** by the nftables backend. The server-ops coverage check
  excludes them and reports how many there are.
- Only the nftables backend changes. The iptables/ipset backends are as upstream.
- A remaining duration of `0s` from LAPI is treated as already expired and skipped. Permanent
  (no-timeout) elements already in a set are still never rewritten.

## Build

server-ops `web/crowdsec/bouncer-patch/build.sh` clones this fork, checks out one pinned commit of
`serverops/v0.0.38-same-timeout-refresh`, and labels the binary `v0.0.38-serverops-<7-char commit>`
so the fork build is visible in `cscli bouncers list`. After this patch lands, pin the new commit;
the label follows that SHA. The same flags, from a checkout of the pinned commit:

```sh
export GOTOOLCHAIN=go1.25.2 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-buildvcs=false
COMMIT=$(git rev-parse HEAD)
VERSION="v0.0.38-serverops-${COMMIT:0:7}"
STAMP="$(TZ=UTC git log -1 --format=%cd --date=format-local:%F_%T HEAD)"
LDV="-X 'github.com/crowdsecurity/go-cs-lib/version.Version=$VERSION' \
-X 'github.com/crowdsecurity/go-cs-lib/version.BuildDate=$STAMP' \
-X 'github.com/crowdsecurity/go-cs-lib/version.Tag=$(git rev-parse --short=7 HEAD)'"
go build -ldflags "-s -extldflags '-static' $LDV" -trimpath -tags netgo \
    -o crowdsec-firewall-bouncer .
go vet ./...
go test ./...
```

The deployed build before this patch is `v0.0.38-serverops-4a8d188`.

## Tests

```sh
go test ./...                                                            # unit tests, no root
golangci-lint run ./...                                                  # v2.9; 2 pre-existing upstream revive findings in pkg/iptables
sudo NFT_REPRO=1 unshare -n go test ./pkg/nftables -run TestServerops -v # kernel tests in a throwaway netns
sudo unshare -n test/serverops/stream_e2e.sh ./crowdsec-firewall-bouncer # end-to-end against a mock LAPI
sudo unshare -n test/serverops/replay.sh ./crowdsec-firewall-bouncer 200 76 2 # gb140 list-pull replay
```

## When upstream releases a new tag

1. `git fetch upstream --tags` (upstream = https://github.com/crowdsecurity/cs-firewall-bouncer).
2. Read the release notes and the linked issues/PRs above. For every commit here that upstream
   now fixes, **drop** that commit.
3. `git checkout -b serverops/<new tag> <new tag>` and `git cherry-pick` the remaining commits
   (or `git rebase --onto <new tag> <old tag> serverops/<old tag>` on a copy). Resolve conflicts.
4. Run all tests above against the new branch. Run `stream_e2e.sh` against a plain upstream
   build too, to confirm which checks upstream now passes.
5. Push the branch to this fork. Never rewrite an old `serverops/*` branch, because server-ops
   pins commits on it.
6. In server-ops: set the fork commit in `build.sh`, run `build.sh --repro` twice, record the new
   sha256, update the version pin in `common/apt-pending-check.py`, open a PR, then deploy per
   runbook 53 (one restart per host, in a quiet window).
7. **If upstream fixes all five, retire the fork.** Go back to the packaged bouncer
   (`apt-mark unhold`, remove the `20-patched-binary.conf` drop-in and `/usr/local/bin` binary per
   runbook 53), and archive this repository.
