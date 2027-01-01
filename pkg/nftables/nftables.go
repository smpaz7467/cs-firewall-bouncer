//go:build linux

package nftables

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	log "github.com/sirupsen/logrus"

	"github.com/crowdsecurity/crowdsec/pkg/models"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

const (
	chunkSize      = 200
	defaultTimeout = "4h"
	// refreshSlack keeps a decision that outlasts the element by only a few seconds (the same
	// decision streamed again, clock jitter) from causing a re-add.
	refreshSlack = time.Minute
)

type nft struct {
	v4                *nftContext
	v6                *nftContext
	decisionsToAdd    []*models.Decision
	decisionsToDelete []*models.Decision
	DenyAction        string
	DenyLog           bool
	DenyLogPrefix     string
	Hooks             []string
	skippedRanges     int
	skippedExpired    int
	clampedTimeouts   int
}

func NewNFTables(config *cfg.BouncerConfig) (*nft, error) {
	registerRangeMetrics()

	ret := &nft{
		v4:            NewNFTV4Context(config),
		v6:            NewNFTV6Context(config),
		DenyAction:    config.DenyAction,
		DenyLog:       config.DenyLog,
		DenyLogPrefix: config.DenyLogPrefix,
		Hooks:         config.NftablesHooks,
	}

	return ret, nil
}

func (n *nft) Init() error {
	log.Debug("nftables: Init()")

	if err := n.v4.init(n.Hooks); err != nil {
		return err
	}

	if err := n.v6.init(n.Hooks); err != nil {
		return err
	}

	log.Infof("nftables initiated")

	return nil
}

func (n *nft) Add(decision *models.Decision) error {
	value, ipType, ok := singleAddress(decision)
	if !ok {
		log.Debugf("not adding range %s (%s): nftables sets hold single addresses", *decision.Value, *decision.Origin)
		skippedRangeDecisions.WithLabelValues(*decision.Origin, ipType).Inc()

		n.skippedRanges++

		return nil
	}

	*decision.Value = value
	n.decisionsToAdd = append(n.decisionsToAdd, decision)

	return nil
}

func (n *nft) reset() {
	if n.skippedRanges > 0 {
		log.Infof("%d range decisions skipped: nftables sets hold single addresses, so these ranges are not enforced", n.skippedRanges)
	}

	n.decisionsToAdd = make([]*models.Decision, 0)
	n.decisionsToDelete = make([]*models.Decision, 0)
	n.skippedRanges = 0
	n.skippedExpired = 0
	n.clampedTimeouts = 0
}

func (n *nft) commitDeletedDecisions() error {
	// Map every banned IP to the set(s) that actually hold it, so each element is deleted only
	// from its own (origin) set. Deleting from every set made almost every netlink transaction
	// fail with ENOENT and stalled the bouncer for minutes (cs-firewall-bouncer#520).
	members := make(map[string][]*nftables.Set)
	if err := n.v4.setMembership(members); err != nil {
		return fmt.Errorf("failed to get current state: %w", err)
	}

	if err := n.v6.setMembership(members); err != nil {
		return fmt.Errorf("failed to get current state: %w", err)
	}

	ip4 := make(map[*nftables.Set][]nftables.SetElement)
	ip6 := make(map[*nftables.Set][]nftables.SetElement)

	n.decisionsToDelete = normalizedDecisions(n.decisionsToDelete)

	for _, decision := range n.decisionsToDelete {
		ip := net.ParseIP(*decision.Value)

		sets, ok := members[ip.String()]
		if !ok {
			log.Debugf("not deleting %s since it's not in the set", ip)
			continue
		}

		for _, set := range sets {
			log.Tracef("adding %s to buffer for set %s", ip, set.Name)

			if strings.Contains(ip.String(), ":") {
				ip6[set] = append(ip6[set], nftables.SetElement{Key: ip.To16()})
			} else {
				ip4[set] = append(ip4[set], nftables.SetElement{Key: ip.To4()})
			}
		}
	}

	for set, els := range ip4 {
		if err := n.v4.deleteElements(set, els); err != nil {
			return err
		}
	}

	for set, els := range ip6 {
		if err := n.v6.deleteElements(set, els); err != nil {
			return err
		}
	}

	return nil
}

func (n *nft) createSetAndRuleForOrigin(ctx *nftContext, origin string) error {
	if _, ok := ctx.sets[origin]; !ok {
		// First time we see this origin, create the rule/set for all hooks
		set := &nftables.Set{
			Name:         fmt.Sprintf("%s-%s", ctx.blacklists, origin),
			Table:        ctx.table,
			KeyType:      ctx.typeIPAddr,
			KeyByteOrder: binaryutil.BigEndian,
			HasTimeout:   true,
		}

		ctx.sets[origin] = set

		if err := ctx.conn.AddSet(set, []nftables.SetElement{}); err != nil {
			return err
		}

		for _, chain := range ctx.chains {
			rule, err := ctx.createRule(chain, set, n.DenyLog, n.DenyLogPrefix, n.DenyAction)
			if err != nil {
				return err
			}

			ctx.conn.AddRule(rule)
			log.Infof("Created set and rule for origin %s and type %s in chain %s", origin, ctx.typeIPAddr.Name, chain.Name)
		}
	}

	return nil
}

// shouldAdd reports whether a decision lasting t must be written for ip, and whether that write
// refreshes an IP the sets already hold. An IP already held is written again only when the new
// decision outlasts every element holding it; permanent (no-timeout) elements are never touched.
// A plain add of an existing element updates its timeout on Linux 6.12+, and in another origin's
// set it creates the element there, so no delete is needed and the IP is never unenforced.
func shouldAdd(lifetimes map[string]elemLifetime, ip net.IP, t time.Duration) (bool, bool) {
	cur, ok := lifetimes[ip.String()]

	switch {
	case !ok:
		return true, false
	case cur.permanent:
		log.Debugf("not adding %s: a permanent element already bans it", ip)
		return false, false
	case t <= 0 || t <= cur.remaining+refreshSlack:
		log.Debugf("not adding %s: already banned for %s, the new decision lasts %s", ip, cur.remaining, t)
		return false, false
	}

	log.Debugf("refreshing %s: banned for %s, the new decision lasts %s", ip, cur.remaining, t)

	return true, true
}

// refreshTimeout returns the timeout to write for an IP whose element in the target set is
// configured with stored (0: no element there). Linux re-arms an existing element only when the
// written timeout differs from the configured one: nft_add_set_elem() in nf_tables_api.c compares
// them and, when they are equal and no expiration is sent (google/nftables cannot send one), queues
// no update at all. LAPI rounds durations to whole seconds and a list row ends exactly 24h after
// a whole-second timestamp, so the same list streamed a day (or a pull) later often carries the
// very value the element was written with; the "refresh" is then silently dropped and the element
// expires on its old schedule while LAPI still holds the decision. Writing one second more than the
// configured timeout always differs from it, and bans for one extra second at most.
func refreshTimeout(t, stored time.Duration) time.Duration {
	if stored == 0 {
		return t
	}

	if diff := t - stored; diff > -time.Second && diff < time.Second {
		return stored + time.Second
	}

	return t
}

func (n *nft) commitAddedDecisions() error {
	// An IP that is already in a set is only skipped when the kernel will enforce it at least as
	// long as the new decision. Skipping it unconditionally (upstream v0.0.38) never extends the
	// element's timeout, so the IP silently drops out of every set when the older, shorter
	// element expires while LAPI still holds the longer decision (cs-firewall-bouncer#243, #509).
	lifetimes := make(map[string]elemLifetime)
	if err := n.v4.setLifetimes(lifetimes); err != nil {
		return fmt.Errorf("failed to get current state: %w", err)
	}

	if err := n.v6.setLifetimes(lifetimes); err != nil {
		return fmt.Errorf("failed to get current state: %w", err)
	}

	ip4 := make(map[string][]nftables.SetElement, 0)
	ip6 := make(map[string][]nftables.SetElement, 0)

	n.decisionsToAdd = normalizedDecisions(n.decisionsToAdd)

	refreshed := 0

	for _, decision := range n.decisionsToAdd {
		ip := net.ParseIP(*decision.Value)

		t, ok := n.timeoutForAdd(decision, ip)
		if !ok {
			continue
		}

		add, refresh := shouldAdd(lifetimes, ip, t)
		if !add {
			continue
		}

		if refresh {
			refreshed++
		}

		origin := originForDecision(decision)

		if strings.Contains(ip.String(), ":") {
			if n.v6.conn != nil {
				if n.v6.setOnly {
					origin = n.v6.blacklists
				}

				log.Tracef("adding %s to buffer", ip)

				if _, ok := ip6[origin]; !ok {
					ip6[origin] = make([]nftables.SetElement, 0)
				}

				timeout := refreshTimeout(t, lifetimes[ip.String()].timeouts[n.v6.setName(origin)])
				ip6[origin] = append(ip6[origin], nftables.SetElement{Timeout: timeout, Key: ip.To16()})

				if !n.v6.setOnly {
					err := n.createSetAndRuleForOrigin(n.v6, origin)
					if err != nil {
						return err
					}
				}
			}

			continue
		}

		if n.v4.conn != nil {
			if n.v4.setOnly {
				origin = n.v4.blacklists
			}

			log.Tracef("adding %s to buffer", ip)

			if _, ok := ip4[origin]; !ok {
				ip4[origin] = make([]nftables.SetElement, 0)
			}

			timeout := refreshTimeout(t, lifetimes[ip.String()].timeouts[n.v4.setName(origin)])
			ip4[origin] = append(ip4[origin], nftables.SetElement{Timeout: timeout, Key: ip.To4()})

			if !n.v4.setOnly {
				err := n.createSetAndRuleForOrigin(n.v4, origin)
				if err != nil {
					return err
				}
			}
		}
	}

	if err := n.v4.addElements(ip4); err != nil {
		return err
	}

	if err := n.v6.addElements(ip6); err != nil {
		return err
	}

	n.logAddedDecisionSummary(refreshed)

	return nil
}

func (n *nft) logAddedDecisionSummary(refreshed int) {
	if refreshed > 0 {
		log.Infof("%d banned IPs re-added with a longer timeout", refreshed)
	}

	if n.skippedExpired > 0 {
		log.Infof("%d decisions skipped: duration already expired", n.skippedExpired)
	}

	if n.clampedTimeouts > 0 {
		log.Infof("%d decision timeouts clamped to %s", n.clampedTimeouts, nftMaxSetTimeout)
	}
}

func (n *nft) Commit() error {
	defer n.reset()

	if err := n.commitDeletedDecisions(); err != nil {
		return err
	}

	return n.commitAddedDecisions()
}

func originForDecision(decision *models.Decision) string {
	if *decision.Origin == "lists" {
		return *decision.Origin + "-" + *decision.Scenario
	}

	return *decision.Origin
}

// timeoutForAdd returns the set timeout to write for decision. ok is false when
// the decision is already expired or its duration cannot be parsed.
func (n *nft) timeoutForAdd(decision *models.Decision, ip net.IP) (time.Duration, bool) {
	parsed, err := time.ParseDuration(*decision.Duration)
	if err != nil {
		log.Debugf("not adding %s: duration %q is not a valid timeout", ip, *decision.Duration)
		n.skippedExpired++

		return 0, false
	}

	t, skip, clamped := sanitizeNftTimeout(parsed)
	if skip {
		// LAPI reports remaining duration at send time. A decision that
		// expires during the startup pull arrives as <= 0. google/nftables
		// casts Timeout.Milliseconds() to uint64, so a negative value becomes
		// a huge timeout the kernel rejects with ERANGE, aborting the chunk.
		log.Debugf("not adding %s: duration %s is already expired", ip, parsed)
		n.skippedExpired++

		return 0, false
	}

	if clamped {
		log.Debugf("clamping timeout for %s from %s to %s: kernel nft set timeout limit", ip, parsed, t)
		n.clampedTimeouts++
	}

	return t, true
}

type tmpDecisions struct {
	duration time.Duration
	origin   string
	scenario string
}

// remove duplicates, normalize decision timeouts, keep the longest decision when dups are present.
func normalizedDecisions(decisions []*models.Decision) []*models.Decision {
	vals := make(map[string]tmpDecisions)
	finalDecisions := make([]*models.Decision, 0)

	for _, d := range decisions {
		t, err := time.ParseDuration(*d.Duration)
		if err != nil {
			t, _ = time.ParseDuration(defaultTimeout)
		}

		if longest, ok := vals[*d.Value]; !ok || t > longest.duration {
			vals[*d.Value] = tmpDecisions{
				duration: t,
				origin:   *d.Origin,
				scenario: *d.Scenario,
			}
		}
	}

	for ip, decision := range vals {
		d := decision.duration.String()
		i := ip // copy it because we don't same value for all decisions as `ip` is same pointer :)
		origin := decision.origin
		scenario := decision.scenario

		finalDecisions = append(finalDecisions, &models.Decision{
			Duration: &d,
			Value:    &i,
			Origin:   &origin,
			Scenario: &scenario,
		})
	}

	return finalDecisions
}

func (n *nft) Delete(decision *models.Decision) error {
	value, _, ok := singleAddress(decision)
	if !ok {
		// Never added (see Add), so there is nothing to delete. Deleting the network address
		// would remove an unrelated single-IP ban.
		return nil
	}

	*decision.Value = value
	n.decisionsToDelete = append(n.decisionsToDelete, decision)

	return nil
}

func (n *nft) ShutDown() error {
	if err := n.v4.shutDown(); err != nil {
		return err
	}

	return n.v6.shutDown()
}
