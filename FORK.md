# smpaz7467/cs-firewall-bouncer: server-ops fork

This fork exists only to carry three nftables fixes that upstream has not shipped yet. It is
built and deployed by the server-ops repo (`web/crowdsec/bouncer-patch/build.sh`), which pins an
exact commit of the `serverops/<upstream tag>` branch and checks the binary's sha256.

`main` mirrors upstream and is not used. The working branch is **`serverops/v0.0.38`**: upstream tag
v0.0.38 plus the commits below, one fix per commit.

## What we change, and why

| Commit | Problem | Upstream |
|---|---|---|
| nftables: delete each element only from the set(s) holding it | Each delete batch tried to delete every IP from every origin set. Almost every netlink transaction then failed with ENOENT and was retried in smaller chunks, so a large expiry batch stalled the bouncer for 11-12 minutes, with no new bans applied meanwhile. | [#520](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/520) (open, no maintainer reply) |
| nftables: extend an element's timeout when a longer decision arrives | Any IP already in a set was skipped, so a list refresh never extended the kernel timeout. The element expired while LAPI still held a live 24 h decision. On 2026-12-05 our hosts held about half of each list. | [#243](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/243), [#509](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/509); approach from PR [#521](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/521) (open) |
| nftables: skip range decisions instead of banning only the network address | The sets hold single addresses, and a CIDR decision was cut to its network address, so a /16 blocked one address. Ranges are now skipped, logged, and counted in `fw_bouncer_serverops_skipped_range_decisions_total`, so nothing looks blocked when it is not. | [#396](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/396), [#412](https://github.com/crowdsecurity/cs-firewall-bouncer/issues/412); a full fix needs interval sets, as in PR [#523](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/523) |
| nftables: re-arm an element even when the refresh carries its configured timeout | Linux re-arms an existing element only when the written timeout differs from the configured one (`nft_add_set_elem()`, 6.12). LAPI rounds durations to whole seconds and list rows end 24h after a whole-second timestamp, so a later pull often streams the exact value the element was written with: the "re-add" was a silent no-op and the element expired on its old schedule while LAPI held the decision (gb140, 2026-12-14: web's cruzit set at 0 of 13,157; hub's greensnow missing 578; hub's voipbl due to expire 2 h early). The refresh now writes 1 s more than the configured timeout when the two would be equal. | none (the timeout-refresh approach is ours, after PR [#521](https://github.com/crowdsecurity/cs-firewall-bouncer/pull/521)) |
| test: mock-stream regression harness | `test/serverops/stream_e2e.sh`, which runs the binary end to end against a mock LAPI. | n/a |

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

## Tests

```sh
go test ./...                                                            # unit tests, no root
golangci-lint run ./...                                                  # v2.9; 2 pre-existing upstream revive findings in pkg/iptables
sudo NFT_REPRO=1 unshare -n go test ./pkg/nftables -run TestServerops -v # kernel tests in a throwaway netns
sudo unshare -n test/serverops/stream_e2e.sh ./crowdsec-firewall-bouncer # end-to-end against a mock LAPI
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
7. **If upstream fixes all three, retire the fork.** Go back to the packaged bouncer
   (`apt-mark unhold`, remove the `20-patched-binary.conf` drop-in and `/usr/local/bin` binary per
   runbook 53), and archive this repository.
